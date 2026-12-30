// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Windows and Linux services in the console (contracts §26 and §52, docs/design/windows-service-hardening.md,
// docs/design/linux-systemd-units.md): the picker that adds one `windows.service@1` or
// `linux.systemd_unit@1` setting per service (x-editor "services"), what
// the catalogue says about the service a setting changes, a device's services from its inventory
// with the setting that manages each, and the fleet view with its tile on the Compliance page, with
// links to the devices and groups that have a service and Add to policy.
import { Fragment, useEffect, useMemo, useState } from "react";
import { AlertTriangle, Boxes, ChevronDown, ChevronRight, Cog, FileSliders, Laptop, Lock, Plus, RotateCcw, Search, ShieldAlert, ShieldCheck, TimerReset, X } from "lucide-react";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { api, ApiError, type PolicyDraft, type Report, type Setting } from "./api";
import { Empty, InnerLink, LinkStat, nice, Note, ObjLink, platformLabel, Platforms, Section, Status } from "./ui";
import { devicesHref, servicesLabel } from "./deviceFilters";
import { t, tn } from "./i18n";
import { useKept, useKeptText } from "./place";

/** One entry of `GET /api/v1/service-catalog`. */
export interface CatalogEntry {
  name: string;
  display_name: string;
  kind?: string;
  flags: string[];
  min_build?: number;
  max_build?: number;
  cis?: string;
  what_breaks: string;
  /** Other names of the same service (Linux). */
  also?: string[];
}

/** Whose services: the setting type and the words differ, the pages are the same. */
export type ServiceOs = "windows" | "linux"; // i18n-ignore

const SERVICE_TYPES: Record<ServiceOs, string> = { windows: "windows.service@1", linux: "linux.systemd_unit@1" }; // i18n-ignore: setting types

/** The system a service setting is for; null for every other setting type. */
export function serviceOs(type: string): ServiceOs | null {
  const of = (os: ServiceOs) => type.startsWith(SERVICE_TYPES[os].split("@")[0] + "@");
  return of("windows") ? "windows" : of("linux") ? "linux" : null; // i18n-ignore
}

/** Windows' service names ignore case; systemd's don't. */
const keyOf = (os: ServiceOs, name: string) => (os === "linux" ? name.trim() : name.trim().toLowerCase());

/** What the catalogue says about a service, by any of its names; an instance (`getty@tty1.service`)
 * without an entry of its own takes its template's. */
export function catalogEntry(services: CatalogEntry[] | undefined, name: string): CatalogEntry | undefined {
  const find = (n: string) => services?.find((s) => [s.name, ...(s.also ?? [])].some((x) => x.toLowerCase() === n.toLowerCase()));
  return find(name) ?? (name.includes("@") ? find(name.replace(/@.*(\.[a-z]+)$/, "@$1")) : undefined);
}

/** A device group with devices that have a service. */
interface ServiceGroup {
  id: string;
  name: string;
  devices: number;
}

/** One service of `GET /api/v1/services` (contract §26.4 plus the flat counts). */
interface FleetItem {
  name: string;
  display_name?: string;
  devices: number;
  automatic: number;
  manual: number;
  disabled: number;
  masked?: number;
  failed?: number;
  running: number;
  stopped: number;
  unquoted_path: number;
  writable: number;
  managed_by: { policy_id: string; name: string }[];
  groups?: ServiceGroup[];
}

interface Fleet {
  total: number;
  items: FleetItem[];
  summary?: { devices_reporting: number; devices_with_findings: number; devices_failed: number; devices_rolled_back: number; devices_pending_reboot: number };
}

/** One service in a device's `services` inventory section. */
interface ServiceItem {
  name: string;
  display_name?: string;
  kind?: string;
  startup?: string;
  state?: string;
  account?: string;
  binary_path?: string;
  findings?: string[];
}

/** One unit in a Linux device's `systemd_units` inventory section. */
interface UnitItem {
  name: string;
  description?: string;
  startup?: string;
  state?: string;
  user?: string;
  triggered_by?: string[];
  findings?: string[];
}

/** Ready-made values for the services picked at once. */
const PRESETS: Record<ServiceOs, { id: string; label: () => string; value: Record<string, unknown> }[]> = {
  windows: [
    { id: "off", label: () => t("Turn off (disabled and stopped)"), value: { startup: "disabled", state: "stopped" } },
    { id: "on", label: () => t("Keep on (automatic and running)"), value: { startup: "automatic", state: "running" } },
    { id: "lock", label: () => t("Lock permissions (only SYSTEM may stop or change it)"), value: { permissions: { preset: "locked" } } },
  ],
  linux: [
    { id: "block", label: () => t("Block (stopped, and nothing can start it)"), value: { startup: "masked", state: "stopped" } },
    { id: "off", label: () => t("Turn off (disabled and stopped)"), value: { startup: "disabled", state: "stopped" } },
    { id: "on", label: () => t("Keep on (starts at boot and running)"), value: { startup: "enabled", state: "running" } },
  ],
};

/** A start type or state in words; systemd's own words where they say enough. */
function serviceWord(os: ServiceOs, v: string | undefined): string {
  if (!v) return "—";
  if (os === "windows") return nice(v);
  switch (v) {
    case "enabled":
      return t("On at boot");
    case "disabled":
      return t("Off at boot");
    case "masked":
      return t("Blocked");
    case "static":
    case "indirect":
      return t("Started by other services");
    case "oneshot":
      return t("Runs once and ends");
    case "on_demand":
      return t("Starts when needed");
    default:
      return nice(v);
  }
}

const FLAG_LABELS: Record<string, () => string> = {
  critical: () => t("Critical: can't be turned off"),
  warn: () => t("Turning it off breaks something"),
  protected: () => t("Protected: changes at the next restart"),
};

function Flags({ flags }: { flags: string[] }) {
  return (
    <>
      {flags
        .filter((f) => FLAG_LABELS[f])
        .map((f) => (
          <span key={f} className={`tag${f === "critical" ? " tag-bad" : f === "warn" ? " tag-warn" : ""}`}>
            {FLAG_LABELS[f]()}
          </span>
        ))}
    </>
  );
}

export function isServiceSetting(type: string): boolean {
  return serviceOs(type) !== null;
}

/** A service setting's id follows its service name (Windows: in lower case, contract §26.1; Linux: as it
 * is, §52.1). */
export function serviceSettingId(type: string, value: unknown): string | null {
  const name = (value as { name?: unknown } | null)?.name;
  return typeof name === "string" && name.trim() ? keyOf(serviceOs(type) ?? "windows", name) : null;
}

/** What the catalogue says about the service a setting changes, above its form. */
export function ServiceSettingInfo({ type, value }: { type: string; value: unknown }) {
  const os = serviceOs(type) ?? "windows";
  const [cat] = useLoad<{ services: CatalogEntry[] }>(`/service-catalog?platform=${os}`);
  const id = serviceSettingId(type, value);
  const e = id ? catalogEntry(cat?.services, id) : undefined;
  const v = (value ?? {}) as { startup?: string };
  if (!id) return <Note>{os === "linux" ? t("Enter the unit's full name (as in systemctl), for example cups.service. The setting's id follows it.") : t("Enter the service's short name (as in sc query), for example Spooler. The setting's id follows it.")}</Note>;
  if (!e) return <p className="hint">{t("Not in MyDM's service catalogue: check what depends on it before you turn it off.")}</p>;
  return (
    <div className="service-info">
      <p>
        <strong>{e.display_name}</strong> <Flags flags={e.flags} />
      </p>
      <p className="hint">
        {t("Without it:")} {e.what_breaks}
      </p>
      {e.flags.includes("critical") && (v.startup === "disabled" || v.startup === "masked") && <Note tone="bad">{t("This service is critical: the server refuses to publish a policy that turns it off.")}</Note>}
    </div>
  );
}

/** The picker's rows: what the fleet has, under the names it has there, then the catalogue's services
 * no device reports. Templates can't be picked, only their instances. */
export function pickerRows(catalog: CatalogEntry[], fleet: Pick<FleetItem, "name" | "display_name" | "devices">[], q: string): { name: string; display: string; entry?: CatalogEntry; devices?: number }[] {
  const seen = new Set<CatalogEntry>();
  const rows = fleet.map((f) => {
    const entry = catalogEntry(catalog, f.name);
    if (entry) seen.add(entry);
    const main = entry?.name.toLowerCase() === f.name.toLowerCase();
    return { name: f.name, display: (main && entry?.display_name) || f.display_name || f.name, entry, devices: f.devices as number | undefined };
  });
  for (const e of catalog) if (!seen.has(e) && !e.name.includes("@.")) rows.push({ name: e.name, display: e.display_name, entry: e, devices: undefined });
  const needle = q.trim().toLowerCase();
  return rows.filter((r) => !needle || r.name.toLowerCase().includes(needle) || r.display.toLowerCase().includes(needle)).sort((a, b) => a.display.localeCompare(b.display) || a.name.localeCompare(b.name));
}

/**
 * x-editor "services": pick several services at once, from the catalogue and from what the fleet
 * reports, and add one setting per service with a preset.
 */
export function ServicePicker({ os, existing, onAdd, onClose }: { os: ServiceOs; existing: Setting[]; onAdd: (settings: Setting[]) => void; onClose: () => void }) {
  const [cat] = useLoad<{ services: CatalogEntry[] }>(`/service-catalog?platform=${os}`);
  const [fleet] = useLoad<Fleet>(`/services?platform=${os}&limit=500`);
  const [q, setQ] = useState("");
  const [preset, setPreset] = useState(PRESETS[os][0].id);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const taken = new Set(existing.filter((s) => serviceOs(s.type) === os).map((s) => keyOf(os, s.id ?? "")));
  const rows = useMemo(() => pickerRows(cat?.services ?? [], fleet?.items ?? [], q), [cat, fleet, q]);
  const turningOff = preset === "off" || preset === "block";
  const toggle = (k: string) => {
    const next = new Set(picked);
    if (next.has(k)) next.delete(k);
    else next.add(k);
    setPicked(next);
  };
  const add = () => {
    const value = PRESETS[os].find((p) => p.id === preset)?.value ?? {};
    onAdd(
      rows
        .filter((r) => picked.has(keyOf(os, r.name)))
        .map((r) => ({ type: SERVICE_TYPES[os], id: keyOf(os, r.name), platforms: [os], value: { name: r.name, ...structuredClone(value) } }) as Setting),
    );
  };
  return (
    <div className="service-picker">
      <div className="row">
        <strong>{os === "linux" ? t("Add Linux services") : t("Add Windows services")}</strong>
        <button className="icon-only" title={t("Close")} onClick={onClose}>
          <X aria-hidden="true" />
        </button>
      </div>
      <p className="hint">{t("One setting per service, so a group can override a single service with a higher-priority policy. Try changes on a test group first.")}</p>
      <div className="row">
        <label className="field">
          <span className="label">{t("What to do")}</span>
          <select value={preset} onChange={(e) => setPreset(e.target.value)}>
            {PRESETS[os].map((p) => (
              <option key={p.id} value={p.id}>
                {p.label()}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="label">
            <Search size={14} aria-hidden="true" /> {t("Find a service")}
          </span>
          <input value={q} onChange={(e) => setQ(e.target.value)} aria-label={t("Find a service")} />
        </label>
      </div>
      <div className="service-list">
        <table>
          <thead>
            <tr>
              <th />
              <th>{t("Service")}</th>
              <th>{t("On devices")}</th>
              <th>{t("Without it")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => {
              const k = keyOf(os, r.name);
              const critical = !!r.entry?.flags.includes("critical");
              const blocked = taken.has(k) || (turningOff && critical);
              return (
                <tr key={k} className={blocked ? "muted" : ""}>
                  <td>
                    <input
                      type="checkbox"
                      aria-label={r.display}
                      disabled={blocked}
                      title={taken.has(k) ? t("Already in this policy") : blocked ? t("Critical services can't be turned off") : undefined}
                      checked={picked.has(k)}
                      onChange={() => toggle(k)}
                    />
                  </td>
                  <td>
                    <strong>{r.display}</strong> <span className="mono muted">{r.name}</span>
                    <div>{r.entry && <Flags flags={r.entry.flags} />}</div>
                  </td>
                  <td>{r.devices ?? "—"}</td>
                  <td className="small-text">{r.entry?.what_breaks ?? t("Not in the catalogue")}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="row">
        <button className="primary" disabled={picked.size === 0} onClick={add}>
          <Plus aria-hidden="true" />
          {tn(picked.size, "Add {n} service", "Add {n} services")}
        </button>
      </div>
    </div>
  );
}

/** How the setting that manages a service did on this device (its latest report). */
function managedState(os: ServiceOs, report: Report | undefined, name: string) {
  return report?.settings.find((s) => serviceOs(s.type) === os && keyOf(os, s.id) === keyOf(os, name));
}

/**
 * A device's services from its `services` or `systemd_units` inventory section, with the setting that
 * manages each and its state; filters by start type, state, managed or not, and findings.
 */
export function DeviceServices({ os, section, report }: { os: ServiceOs; section: unknown; report?: Report }) {
  const [q, setQ] = useKeptText("deviceServices");
  const [startup, setStartup] = useKept("deviceServices.start", "");
  const [state, setState] = useKept("deviceServices.state", "");
  const [only, setOnly] = useKept("deviceServices.show", "", ["", "managed", "findings"]);
  if (section === undefined) return null;
  const listed = (section as { items?: (ServiceItem & UnitItem)[] } | null)?.items ?? [];
  const items: ServiceItem[] = os === "linux" ? listed.map((u) => ({ ...u, display_name: u.description || u.name, account: u.user })) : listed;
  if (items.length === 0) return <Empty icon={Cog}>{t("No services reported.")}</Empty>;
  const needle = q.trim().toLowerCase();
  const shown = items.filter((s) => {
    if (needle && !s.name.toLowerCase().includes(needle) && !(s.display_name ?? "").toLowerCase().includes(needle)) return false;
    if (startup && s.startup !== startup) return false;
    if (state && s.state !== state) return false;
    if (only === "managed" && !managedState(os, report, s.name)) return false;
    if (only === "findings" && !(s.findings ?? []).length) return false;
    return true;
  });
  const startups = [...new Set(items.map((s) => s.startup).filter(Boolean))] as string[];
  const states = [...new Set(items.map((s) => s.state).filter(Boolean))] as string[];
  return (
    <>
      <div className="row filters">
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("Find a service")} aria-label={t("Find a service")} />
        <select value={startup} onChange={(e) => setStartup(e.target.value)} aria-label={t("Start type")}>
          <option value="">{t("Any start type")}</option>
          {startups.map((s) => (
            <option key={s} value={s}>
              {serviceWord(os, s)}
            </option>
          ))}
        </select>
        <select value={state} onChange={(e) => setState(e.target.value)} aria-label={t("State")}>
          <option value="">{t("Any state")}</option>
          {states.map((s) => (
            <option key={s} value={s}>
              {serviceWord(os, s)}
            </option>
          ))}
        </select>
        <select value={only} onChange={(e) => setOnly(e.target.value)} aria-label={t("Show")}>
          <option value="">{t("All services")}</option>
          <option value="managed">{t("Managed by a policy")}</option>
          <option value="findings">{t("With findings")}</option>
        </select>
      </div>
      <table>
        <thead>
          <tr>
            <th>{t("Service")}</th>
            <th>{t("Start type")}</th>
            <th>{t("State")}</th>
            <th>{t("Account")}</th>
            <th>{t("Policy")}</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((s) => {
            const m = managedState(os, report, s.name);
            return (
              <tr key={s.name}>
                <td>
                  <strong>{s.display_name ?? s.name}</strong> <span className="mono muted">{s.name}</span>
                  {(s.findings ?? []).map((f) => (
                    <span key={f} className="tag tag-warn" title={s.binary_path}>
                      {findingLabel(f)}
                    </span>
                  ))}
                </td>
                <td>{serviceWord(os, s.startup)}</td>
                <td>{serviceWord(os, s.state)}</td>
                <td className="small-text">{s.account ?? "—"}</td>
                <td>{m ? <Status value={m.state} label={m.detail ? `${nice(m.state)}: ${m.detail}` : undefined} /> : <span className="muted">{t("Not managed")}</span>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {shown.length === 0 && <p className="muted">{t("No service matches.")}</p>}
    </>
  );
}

function findingLabel(f: string): string {
  switch (f) {
    case "unquoted_path":
      return t("Unquoted path");
    case "writable_binary":
      return t("Program users can overwrite");
    case "writable_folder":
      return t("Folder users can write to");
    case "writable_unit":
      return t("Unit file others can change");
    case "writable_program":
      return t("Program others can change");
    default:
      return nice(f);
  }
}

/** What Add to policy sets on a service; "" leaves that part as it is on each PC. */
export interface ServiceChange {
  startup: string;
  state: string;
  permissions: string;
}

/** What a policy's settings already say about a service, or undefined when they don't name it. */
export function serviceChangeOf(os: ServiceOs, settings: Setting[], name: string): ServiceChange | undefined {
  const s = settings.find((x) => serviceOs(x.type) === os && serviceSettingId(x.type, x.value) === keyOf(os, name));
  if (!s) return undefined;
  const v = s.value as { startup?: string; state?: string; permissions?: { preset?: string } };
  return { startup: v.startup ?? "", state: v.state ?? "", permissions: v.permissions?.preset ?? "" };
}

/** The settings with the service in them: its one setting changed (the other options kept), or a new
 * one, for its own system only. */
export function withService(os: ServiceOs, settings: Setting[], name: string, c: ServiceChange): Setting[] {
  const apply = (old: Record<string, unknown>) => {
    const v: Record<string, unknown> = { ...old };
    for (const k of ["startup", "state"] as const) {
      if (c[k]) v[k] = c[k];
      else delete v[k];
    }
    if (!c.permissions) delete v.permissions;
    else if (c.permissions !== (old.permissions as { preset?: string } | undefined)?.preset) v.permissions = { preset: c.permissions };
    return v;
  };
  const id = keyOf(os, name);
  const at = settings.findIndex((x) => serviceOs(x.type) === os && serviceSettingId(x.type, x.value) === id);
  if (at >= 0) return settings.map((s, i) => (i === at ? { ...s, value: apply(s.value as Record<string, unknown>) } : s));
  return [...settings, { type: SERVICE_TYPES[os], id, platforms: [os], value: apply({ name }) }];
}

interface PolicyBase {
  settings: Setting[];
  base_version: number | null;
  etag?: string;
}

/** What the policy editor would open: the policy's draft, else its latest version. Only a missing draft
 * counts as none; any other error stops, so someone's draft is never overwritten. */
async function policyBase(id: string): Promise<PolicyBase> {
  try {
    return await api.get<PolicyDraft>(`/policies/${id}/draft`);
  } catch (e) {
    if (!(e instanceof ApiError) || e.status !== 404) throw e;
  }
  const p = await api.get<{ latest_version?: number | null }>(`/policies/${id}`);
  if (!p.latest_version) return { settings: [], base_version: null };
  const v = await api.get<{ policy: { settings: Setting[] } }>(`/policies/${id}/versions/${p.latest_version}`);
  return { settings: v.policy.settings, base_version: p.latest_version };
}

const NEW_POLICY = "new"; // i18n-ignore
const NO_CHANGE: ServiceChange = { startup: "", state: "", permissions: "" };

/** Put a service into a policy's draft with its start type, state and permissions; the policy page has
 * the rest of the setting, Publish and the device groups. Nothing reaches a PC before that. */
export function AddServiceToPolicy({ os, service, go, onClose }: { os: ServiceOs; service: { name: string; display_name?: string; managed_by: { policy_id: string }[] }; go: (route: string) => void; onClose: () => void }) {
  const label = service.display_name ?? service.name;
  const [policies, err, reload] = useLoad<{ id: string; name: string; managed_group_id?: string | null }[]>("/policies");
  const [cat] = useLoad<{ services: CatalogEntry[] }>(`/service-catalog?platform=${os}`);
  const entry = catalogEntry(cat?.services, service.name);
  const critical = !!entry?.flags.includes("critical");
  const [policy, setPolicy] = useState("");
  const [newName, setNewName] = useState("");
  const [change, setChange] = useState<ServiceChange>(NO_CHANGE);
  const [had, setHad] = useState<ServiceChange | undefined>();
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const [problems, setProblems] = useState<string[]>([]);
  const [added, setAdded] = useState<{ id: string; name: string } | null>(null);
  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose(); // i18n-ignore
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onClose]);
  // A policy that names the service already: start from what it says.
  const choose = async (id: string) => {
    setPolicy(id);
    setMsg(null);
    setProblems([]);
    setAdded(null);
    setHad(undefined);
    if (!id || id === NEW_POLICY) return;
    setBusy(true);
    try {
      const now = serviceChangeOf(os, (await policyBase(id)).settings, service.name);
      setHad(now);
      if (now) setChange(now);
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const save = async () => {
    setBusy(true);
    setMsg(null);
    try {
      let target = { id: policy, name: policies?.find((p) => p.id === policy)?.name ?? policy };
      if (policy === NEW_POLICY) {
        const p = await api.post<{ id: string }>("/policies", { name: newName.trim() });
        target = { id: p.id, name: newName.trim() };
        setPolicy(p.id);
        reload();
      }
      const base = await policyBase(target.id);
      const d = await api.putWith<PolicyDraft>(
        `/policies/${target.id}/draft`,
        { settings: withService(os, base.settings, service.name, change), base_version: base.base_version },
        base.etag ? { "If-Match": `"${base.etag}"` } : {},
      );
      setAdded(target);
      setHad(change);
      setProblems(d.problems);
      setMsg(t("{name} is in the draft of {policy}. Open the policy to check it, publish it and assign it to groups; devices get nothing until then.", { name: label, policy: target.name }));
    } catch (e) {
      setMsg(e instanceof ApiError && e.status === 412 ? { error: t("Someone else saved this policy's draft just now. Try again.") } : fail(e));
    } finally {
      setBusy(false);
    }
  };
  const used = new Set(service.managed_by.map((m) => m.policy_id));
  const set = (k: keyof ServiceChange) => (e: { target: { value: string } }) => setChange({ ...change, [k]: e.target.value });
  const refused = critical && (change.startup === "disabled" || change.startup === "masked" || change.state === "stopped");
  const clash = change.startup === "masked" && change.state === "running";
  const nothing = !change.startup && !change.state && !change.permissions;
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={t("Add {name} to a policy", { name: label })} onClick={(e) => e.stopPropagation()}>
        <header className="row">
          <h2>{t("Add {name} to a policy", { name: label })}</h2>
          <button className="icon-only" aria-label={t("Close")} onClick={onClose}>
            <X size={16} aria-hidden="true" />
          </button>
        </header>
        <p>
          <Platforms list={[os]} /> <span className="mono">{service.name}</span> {entry && <Flags flags={entry.flags} />}
        </p>
        {entry ? (
          <p className="hint">
            {t("Without it:")} {entry.what_breaks}
          </p>
        ) : (
          cat && <p className="hint">{t("Not in MyDM's service catalogue: check what depends on it before you turn it off.")}</p>
        )}
        {err && <Note tone="bad">{err}</Note>}
        <label className="field">
          <span className="label">{t("Policy")}</span>
          <select value={policy} disabled={busy} onChange={(e) => void choose(e.target.value)} autoFocus>
            <option value="">{t("Choose a policy…")}</option>
            <option value={NEW_POLICY}>{t("New policy…")}</option>
            {(policies ?? [])
              .filter((p) => !p.managed_group_id)
              .map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                  {used.has(p.id) ? ` (${t("has it already")})` : ""}
                </option>
              ))}
          </select>
        </label>
        {policy === NEW_POLICY && (
          <label className="field">
            <span className="label">{t("Name")}</span>
            <input value={newName} maxLength={200} onChange={(e) => setNewName(e.target.value)} />
          </label>
        )}
        {had && !added && <Note>{t("This policy has the service already: this changes its setting.")}</Note>}
        <label className="field">
          <span className="label">{t("Start type")}</span>
          <select value={change.startup} onChange={set("startup")}>
            <option value="">{t("Leave as it is")}</option>
            {os === "linux" ? (
              <>
                <option value="enabled">{t("On: starts at boot")}</option>
                <option value="disabled" disabled={critical}>
                  {t("Off: doesn't start at boot, but other programs can start it")}
                </option>
                <option value="masked" disabled={critical}>
                  {t("Blocked: nothing can start it")}
                </option>
              </>
            ) : (
              <>
                <option value="automatic">{t("Automatic: starts with Windows")}</option>
                <option value="automatic_delayed">{t("Automatic (delayed start)")}</option>
                <option value="manual">{t("Manual: starts only when something asks for it")}</option>
                <option value="disabled" disabled={critical}>
                  {t("Disabled: never starts")}
                </option>
              </>
            )}
          </select>
        </label>
        <label className="field">
          <span className="label">{t("Keep it")}</span>
          <select value={change.state} onChange={set("state")}>
            <option value="">{t("Leave as it is")}</option>
            <option value="running">{t("Running")}</option>
            <option value="stopped" disabled={critical}>
              {t("Stopped")}
            </option>
          </select>
        </label>
        {os === "windows" && (
          <label className="field">
            <span className="label">{t("Permissions")}</span>
            <select value={change.permissions} onChange={set("permissions")}>
              <option value="">{t("Leave as it is")}</option>
              <option value="default">{t("Windows' default: administrators may stop and change it")}</option>
              <option value="locked">{t("Locked: only SYSTEM may stop or change it")}</option>
              {had?.permissions === "custom" && <option value="custom">{t("Custom, as in the policy")}</option>}
            </select>
          </label>
        )}
        {clash && <Note tone="bad">{t("A blocked service can't be kept running.")}</Note>}
        {refused && <Note tone="bad">{t("This service is critical: the server refuses to publish a policy that turns it off.")}</Note>}
        <p className="hint">{os === "linux" ? t("The sockets and timers that start it are turned off with it. This and the other options are on the policy's page.") : t("Recovery after a failure, Windows versions and the other options are on the policy's page.")}</p>
        <div className="row">
          <button className="primary" disabled={busy || refused || clash || nothing || !policy || (policy === NEW_POLICY && !newName.trim())} onClick={() => void save()}>
            <Plus size={16} aria-hidden="true" /> {had ? t("Change in policy") : t("Add to policy")}
          </button>
          {added && (
            <button onClick={() => go(`policy/${added.id}`)}>
              <FileSliders size={16} aria-hidden="true" /> {t("Open {policy}", { policy: added.name })}
            </button>
          )}
        </div>
        <Msg msg={msg} />
        {problems.length > 0 && (
          <Note tone="bad">
            {t("The draft can't be published yet:")} {problems.join(" ")}
          </Note>
        )}
      </div>
    </div>
  );
}

/** The device groups whose devices have a service, each a link to the group. `max`: show only the first. */
function ServiceGroups({ groups, max }: { groups: ServiceGroup[]; max?: number }) {
  const shown = max ? groups.slice(0, max) : groups;
  if (groups.length === 0) return <span className="muted">—</span>;
  return (
    <>
      {shown.map((g) => (
        <InnerLink key={g.id} className="tag" title={tn(g.devices, "{n} device in this group has it", "{n} devices in this group have it")} href={`#/groups/${g.id}`}>
          <Boxes size={12} aria-hidden="true" /> {g.name} ({g.devices})
        </InnerLink>
      ))}
      {groups.length > shown.length && <span className="muted">{t("and {n} more", { n: String(groups.length - shown.length) })}</span>}
    </>
  );
}

/** One service's devices (`GET /api/v1/services/{name}/devices`), each linking to its services and group. */
function ServiceDevices({ os, name }: { os: ServiceOs; name: string }) {
  const [rows, err] = useLoad<{ device_id: string; hostname?: string; group_id?: string | null; group_name?: string | null; startup?: string; state?: string; account?: string; findings: string[] }[]>(`/services/${encodeURIComponent(name)}/devices?platform=${os}`);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!rows) return <p className="muted">…</p>;
  return (
    <table>
      <thead>
        <tr>
          <th>{t("Device")}</th>
          <th>{t("Group")}</th>
          <th>{t("Start type")}</th>
          <th>{t("State")}</th>
          <th>{t("Account")}</th>
          <th>{t("Findings")}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.device_id}>
            <td>
              <InnerLink href={`#/device/${r.device_id}/services`}>{r.hostname ?? r.device_id}</InnerLink>
            </td>
            <td>
              {r.group_name ? (
                <ObjLink kind="group" id={r.group_id}>
                  {r.group_name}
                </ObjLink>
              ) : (
                <span className="muted">—</span>
              )}
            </td>
            <td>{serviceWord(os, r.startup)}</td>
            <td>{serviceWord(os, r.state)}</td>
            <td className="small-text">{r.account ?? "—"}</td>
            <td>
              {(r.findings ?? []).map((f) => (
                <span key={f} className="tag tag-warn">
                  {findingLabel(f)}
                </span>
              ))}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/**
 * Compliance page, part Services, for Windows or Linux: the tile (devices with failed, rolled-back or
 * waiting service settings and with privilege-escalation findings) and the fleet's services.
 */
export function ServicesFleet({ go, canEdit }: { go: (route: string) => void; canEdit: boolean }) {
  const [os, setOs] = useKept<ServiceOs>("fleetServices.os", "windows", ["windows", "linux"]);
  const [q, setQ] = useKeptText("fleetServices");
  const [finding, setFinding] = useKept("fleetServices.finding", "");
  const [open, setOpen] = useState<string | null>(null);
  const [adding, setAdding] = useState<FleetItem | null>(null);
  const linux = os === "linux";
  const qs = new URLSearchParams({ platform: os, limit: "200" });
  if (q.trim()) qs.set("q", q.trim());
  if (finding) qs.set("finding", finding);
  const [fleet, err] = useLoad<Fleet>(`/services?${qs}`, [os, q, finding]);
  const s = fleet?.summary;
  // The device list's services filter means Windows unless the platform says Linux.
  const only = linux ? { platform: os } : {};
  return (
    <>
      <div className="segmented" role="group" aria-label={t("Operating system")}>
        {(["windows", "linux"] as const).map((x) => (
          <button
            key={x}
            className={os === x ? "sel" : ""}
            aria-pressed={os === x}
            onClick={() => {
              setOs(x);
              setFinding("");
              setOpen(null);
            }}
          >
            {platformLabel(x)}
          </button>
        ))}
      </div>
      <Section title={linux ? t("Linux services") : t("Windows services")} icon={Cog}>
        <div className="stats">
          <LinkStat href={devicesHref({ ...only, services: "reporting" })} icon={Laptop} label={servicesLabel("reporting")} value={s ? s.devices_reporting : "…"} />
          <LinkStat href={devicesHref({ ...only, services: "finding" })} icon={ShieldAlert} label={servicesLabel("finding")} value={s ? s.devices_with_findings : "…"} tone={s && s.devices_with_findings > 0 ? "warn" : "ok"} />
          <LinkStat href={devicesHref({ ...only, services: "failed" })} icon={AlertTriangle} label={servicesLabel("failed")} value={s ? s.devices_failed : "…"} tone={s && s.devices_failed > 0 ? "bad" : "ok"} />
          <LinkStat href={devicesHref({ ...only, services: "rolled_back" })} icon={RotateCcw} label={servicesLabel("rolled_back")} value={s ? s.devices_rolled_back : "…"} tone={s && s.devices_rolled_back > 0 ? "bad" : "ok"} />
          {!linux && <LinkStat href={devicesHref({ ...only, services: "pending_reboot" })} icon={TimerReset} label={servicesLabel("pending_reboot")} value={s ? s.devices_pending_reboot : "…"} tone={s && s.devices_pending_reboot > 0 ? "warn" : "ok"} />}
        </div>
        <p className="hint">{linux ? t("Findings are report-only: a service that failed, or a unit file or program of a service running as root that someone else can change, which is a way to become root. Fix the owner and permissions of the file and its folder.") : t("Findings are report-only: an unquoted service path with spaces, or a service program or folder that ordinary users can change, are classic ways to gain administrator rights. Fix them by reinstalling or repairing the program.")}</p>
      </Section>
      <Section title={t("Services across the fleet")} icon={ShieldCheck}>
        <div className="row filters">
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("Find a service")} aria-label={t("Find a service")} />
          <select value={finding} onChange={(e) => setFinding(e.target.value)} aria-label={t("Findings")}>
            <option value="">{t("Any service")}</option>
            {(linux ? ["failed", "writable_unit", "writable_program"] : ["unquoted_path", "writable_binary", "writable_folder"]).map((f) => (
              <option key={f} value={f}>
                {findingLabel(f)}
              </option>
            ))}
          </select>
        </div>
        {err && <Note tone="bad">{err}</Note>}
        {fleet && fleet.items.length === 0 && <Empty icon={Cog}>{q.trim() || finding ? t("No service matches.") : linux ? t("No Linux device has reported its services yet. Agents report them from the release that adds Linux services, on devices that run systemd; other devices are left out, never counted as failing.") : t("No Windows PC has reported its services yet. Agents report them from the release that adds service hardening; older agents are left out, never counted as failing.")}</Empty>}
        {fleet && fleet.items.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>{t("Service")}</th>
                <th>{t("Devices")}</th>
                <th>{linux ? t("On at boot") : t("Automatic")}</th>
                <th>{linux ? t("Off at boot") : t("Manual")}</th>
                <th>{linux ? t("Blocked") : t("Disabled")}</th>
                <th>{t("Running")}</th>
                <th>{t("Groups")}</th>
                <th>{t("Managed by")}</th>
                {canEdit && <th />}
              </tr>
            </thead>
            <tbody>
              {fleet.items.map((r) => (
                <Fragment key={r.name}>
                  <tr className="clickable" onClick={() => setOpen(open === r.name ? null : r.name)}>
                    <td>
                      <strong>{r.display_name ?? r.name}</strong>
                      <div className="mono muted small-text">{r.name}</div>
                      {r.unquoted_path > 0 && <span className="tag tag-warn">{tn(r.unquoted_path, "{n} unquoted path", "{n} unquoted paths")}</span>}
                      {(r.failed ?? 0) > 0 && <span className="tag tag-bad">{tn(r.failed!, "{n} failed", "{n} failed")}</span>}
                      {r.writable > 0 && <span className="tag tag-warn">{tn(r.writable, "{n} writable", "{n} writable")}</span>}
                    </td>
                    <td className="nowrap">
                      <button
                        className="link"
                        aria-expanded={open === r.name}
                        title={t("Show the devices that have it")}
                        onClick={(e) => {
                          e.stopPropagation();
                          setOpen(open === r.name ? null : r.name);
                        }}
                      >
                        {open === r.name ? <ChevronDown size={14} aria-hidden="true" /> : <ChevronRight size={14} aria-hidden="true" />} {r.devices}
                      </button>
                    </td>
                    <td>{r.automatic}</td>
                    <td>{linux ? r.disabled : r.manual}</td>
                    <td>{linux ? r.masked : r.disabled}</td>
                    <td>{r.running}</td>
                    <td>
                      <ServiceGroups groups={r.groups ?? []} max={2} />
                    </td>
                    <td>
                      {r.managed_by.length === 0 ? (
                        <span className="muted">—</span>
                      ) : (
                        r.managed_by.map((m) => (
                          <InnerLink key={m.policy_id} className="tag" href={`#/policy/${m.policy_id}`}>
                            <Lock size={12} aria-hidden="true" /> {m.name}
                          </InnerLink>
                        ))
                      )}
                    </td>
                    {canEdit && (
                      <td className="nowrap">
                        <button
                          title={t("Set its start type and state in a policy")}
                          onClick={(e) => {
                            e.stopPropagation();
                            setAdding(r);
                          }}
                        >
                          <Plus size={16} aria-hidden="true" /> {t("Add to policy")}
                        </button>
                      </td>
                    )}
                  </tr>
                  {open === r.name && (
                    <tr>
                      <td colSpan={canEdit ? 9 : 8}>
                        {(r.groups?.length ?? 0) > 2 && (
                          <p>
                            {t("Groups")}: <ServiceGroups groups={r.groups!} />
                          </p>
                        )}
                        <ServiceDevices os={os} name={r.name} />
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        )}
        {fleet && fleet.total > fleet.items.length && <p className="muted">{t("Showing the first {n} services: narrow the search to see others.", { n: String(fleet.items.length) })}</p>}
      </Section>
      {adding && <AddServiceToPolicy os={os} service={adding} go={go} onClose={() => setAdding(null)} />}
    </>
  );
}
