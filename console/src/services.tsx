// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Windows service hardening in the console (contract §26, docs/design/windows-service-hardening.md):
// the picker that adds one `windows.service@1` setting per service (x-editor "services"), what
// the catalogue says about the service a setting changes, a device's services from its inventory
// with the setting that manages each, and the fleet view with its tile on the Compliance page, with
// links to the devices and groups that have a service and Add to policy.
import { Fragment, useEffect, useMemo, useState } from "react";
import { AlertTriangle, Boxes, ChevronDown, ChevronRight, Cog, FileSliders, Laptop, Lock, Plus, RotateCcw, Search, ShieldAlert, ShieldCheck, TimerReset, X } from "lucide-react";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { api, ApiError, type PolicyDraft, type Report, type Setting } from "./api";
import { Empty, InnerLink, LinkStat, nice, Note, ObjLink, Platforms, Section, Status } from "./ui";
import { devicesHref, servicesLabel } from "./deviceFilters";
import { t, tn } from "./i18n";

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
}

/** A device group with PCs that have a service. */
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

const SERVICE_TYPE = "windows.service@1"; // i18n-ignore: setting type

/** Ready-made values for the services picked at once. */
const PRESETS: { id: string; label: () => string; value: Record<string, unknown> }[] = [
  { id: "off", label: () => t("Turn off (disabled and stopped)"), value: { startup: "disabled", state: "stopped" } },
  { id: "on", label: () => t("Keep on (automatic and running)"), value: { startup: "automatic", state: "running" } },
  { id: "lock", label: () => t("Lock permissions (only SYSTEM may stop or change it)"), value: { permissions: { preset: "locked" } } },
];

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
  return type.startsWith("windows.service@"); // i18n-ignore
}

/** A `windows.service@1` setting's id follows its service name (lower case, contract §26.1). */
export function serviceSettingId(value: unknown): string | null {
  const name = (value as { name?: unknown } | null)?.name;
  return typeof name === "string" && name.trim() ? name.trim().toLowerCase() : null;
}

/** What the catalogue says about the service a setting changes, above its form. */
export function ServiceSettingInfo({ value }: { value: unknown }) {
  const [cat] = useLoad<{ services: CatalogEntry[] }>("/service-catalog");
  const id = serviceSettingId(value);
  const e = id ? cat?.services.find((s) => s.name.toLowerCase() === id) : undefined;
  const v = (value ?? {}) as { startup?: string };
  if (!id) return <Note>{t("Enter the service's short name (as in sc query), for example Spooler. The setting's id follows it.")}</Note>;
  if (!e) return <p className="hint">{t("Not in MyDM's service catalogue: check what depends on it before you turn it off.")}</p>;
  return (
    <div className="service-info">
      <p>
        <strong>{e.display_name}</strong> <Flags flags={e.flags} />
      </p>
      <p className="hint">
        {t("Without it:")} {e.what_breaks}
      </p>
      {e.flags.includes("critical") && v.startup === "disabled" && <Note tone="bad">{t("This service is critical: the server refuses to publish a policy that turns it off.")}</Note>}
    </div>
  );
}

/**
 * x-editor "services": pick several services at once, from the catalogue and from what the fleet
 * reports, and add one `windows.service@1` setting per service with a preset.
 */
export function ServicePicker({ existing, onAdd, onClose }: { existing: Setting[]; onAdd: (settings: Setting[]) => void; onClose: () => void }) {
  const [cat] = useLoad<{ services: CatalogEntry[] }>("/service-catalog");
  const [fleet] = useLoad<Fleet>("/services?limit=500");
  const [q, setQ] = useState("");
  const [preset, setPreset] = useState("off");
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const taken = new Set(existing.filter((s) => isServiceSetting(s.type)).map((s) => (s.id ?? "").toLowerCase()));
  const rows = useMemo(() => {
    const byName = new Map<string, { name: string; display: string; entry?: CatalogEntry; devices?: number }>();
    for (const e of cat?.services ?? []) byName.set(e.name.toLowerCase(), { name: e.name, display: e.display_name, entry: e });
    for (const f of fleet?.items ?? []) {
      const k = f.name.toLowerCase();
      const r = byName.get(k);
      if (r) r.devices = f.devices;
      else byName.set(k, { name: f.name, display: f.display_name ?? f.name, devices: f.devices });
    }
    const needle = q.trim().toLowerCase();
    return [...byName.values()]
      .filter((r) => !needle || r.name.toLowerCase().includes(needle) || r.display.toLowerCase().includes(needle))
      .sort((a, b) => a.display.localeCompare(b.display));
  }, [cat, fleet, q]);
  const turningOff = preset === "off";
  const toggle = (k: string) => {
    const next = new Set(picked);
    if (next.has(k)) next.delete(k);
    else next.add(k);
    setPicked(next);
  };
  const add = () => {
    const value = PRESETS.find((p) => p.id === preset)?.value ?? {};
    onAdd(
      rows
        .filter((r) => picked.has(r.name.toLowerCase()))
        .map((r) => ({ type: SERVICE_TYPE, id: r.name.toLowerCase(), platforms: ["windows"], value: { name: r.name, ...structuredClone(value) } }) as Setting),
    );
  };
  return (
    <div className="service-picker">
      <div className="row">
        <strong>{t("Add Windows services")}</strong>
        <button className="icon-only" title={t("Close")} onClick={onClose}>
          <X aria-hidden="true" />
        </button>
      </div>
      <p className="hint">{t("One setting per service, so a group can override a single service with a higher-priority policy. Try changes on a test group first.")}</p>
      <div className="row">
        <label className="field">
          <span className="label">{t("What to do")}</span>
          <select value={preset} onChange={(e) => setPreset(e.target.value)}>
            {PRESETS.map((p) => (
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
              const k = r.name.toLowerCase();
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
function managedState(report: Report | undefined, name: string) {
  return report?.settings.find((s) => isServiceSetting(s.type) && s.id.toLowerCase() === name.toLowerCase());
}

/**
 * A device's services from its `services` inventory section, with the setting that manages each
 * and its state; filters by start type, state, managed or not, and findings.
 */
export function DeviceServices({ section, report }: { section: unknown; report?: Report }) {
  const [q, setQ] = useState("");
  const [startup, setStartup] = useState("");
  const [state, setState] = useState("");
  const [only, setOnly] = useState("");
  if (section === undefined) return null;
  const items = ((section as { items?: ServiceItem[] } | null)?.items ?? []) as ServiceItem[];
  if (items.length === 0) return <Empty icon={Cog}>{t("No services reported.")}</Empty>;
  const needle = q.trim().toLowerCase();
  const shown = items.filter((s) => {
    if (needle && !s.name.toLowerCase().includes(needle) && !(s.display_name ?? "").toLowerCase().includes(needle)) return false;
    if (startup && s.startup !== startup) return false;
    if (state && s.state !== state) return false;
    if (only === "managed" && !managedState(report, s.name)) return false;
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
              {nice(s)}
            </option>
          ))}
        </select>
        <select value={state} onChange={(e) => setState(e.target.value)} aria-label={t("State")}>
          <option value="">{t("Any state")}</option>
          {states.map((s) => (
            <option key={s} value={s}>
              {nice(s)}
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
            const m = managedState(report, s.name);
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
                <td>{s.startup ? nice(s.startup) : "—"}</td>
                <td>{s.state ? nice(s.state) : "—"}</td>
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
export function serviceChangeOf(settings: Setting[], name: string): ServiceChange | undefined {
  const s = settings.find((x) => isServiceSetting(x.type) && serviceSettingId(x.value) === name.toLowerCase());
  if (!s) return undefined;
  const v = s.value as { startup?: string; state?: string; permissions?: { preset?: string } };
  return { startup: v.startup ?? "", state: v.state ?? "", permissions: v.permissions?.preset ?? "" };
}

/** The settings with the service in them: its one `windows.service@1` setting changed (recovery, limits
 * and custom permissions kept), or a new one, for Windows only. */
export function withService(settings: Setting[], name: string, c: ServiceChange): Setting[] {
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
  const id = name.toLowerCase();
  const at = settings.findIndex((x) => isServiceSetting(x.type) && serviceSettingId(x.value) === id);
  if (at >= 0) return settings.map((s, i) => (i === at ? { ...s, value: apply(s.value as Record<string, unknown>) } : s));
  return [...settings, { type: SERVICE_TYPE, id, platforms: ["windows"], value: apply({ name }) }];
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
export function AddServiceToPolicy({ service, go, onClose }: { service: { name: string; display_name?: string; managed_by: { policy_id: string }[] }; go: (route: string) => void; onClose: () => void }) {
  const label = service.display_name ?? service.name;
  const [policies, err, reload] = useLoad<{ id: string; name: string; managed_group_id?: string | null }[]>("/policies");
  const [cat] = useLoad<{ services: CatalogEntry[] }>("/service-catalog");
  const entry = cat?.services.find((s) => s.name.toLowerCase() === service.name.toLowerCase());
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
      const now = serviceChangeOf((await policyBase(id)).settings, service.name);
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
        { settings: withService(base.settings, service.name, change), base_version: base.base_version },
        base.etag ? { "If-Match": `"${base.etag}"` } : {},
      );
      setAdded(target);
      setHad(change);
      setProblems(d.problems);
      setMsg(t("{name} is in the draft of {policy}. Open the policy to check it, publish it and assign it to groups; PCs get nothing until then.", { name: label, policy: target.name }));
    } catch (e) {
      setMsg(e instanceof ApiError && e.status === 412 ? { error: t("Someone else saved this policy's draft just now. Try again.") } : fail(e));
    } finally {
      setBusy(false);
    }
  };
  const used = new Set(service.managed_by.map((m) => m.policy_id));
  const set = (k: keyof ServiceChange) => (e: { target: { value: string } }) => setChange({ ...change, [k]: e.target.value });
  const refused = critical && (change.startup === "disabled" || change.state === "stopped");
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
          <Platforms list={["windows"]} /> <span className="mono">{service.name}</span> {entry && <Flags flags={entry.flags} />}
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
            <option value="automatic">{t("Automatic: starts with Windows")}</option>
            <option value="automatic_delayed">{t("Automatic (delayed start)")}</option>
            <option value="manual">{t("Manual: starts only when something asks for it")}</option>
            <option value="disabled" disabled={critical}>
              {t("Disabled: never starts")}
            </option>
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
        <label className="field">
          <span className="label">{t("Permissions")}</span>
          <select value={change.permissions} onChange={set("permissions")}>
            <option value="">{t("Leave as it is")}</option>
            <option value="default">{t("Windows' default: administrators may stop and change it")}</option>
            <option value="locked">{t("Locked: only SYSTEM may stop or change it")}</option>
            {had?.permissions === "custom" && <option value="custom">{t("Custom, as in the policy")}</option>}
          </select>
        </label>
        {refused && <Note tone="bad">{t("This service is critical: the server refuses to publish a policy that turns it off.")}</Note>}
        <p className="hint">{t("Recovery after a failure, Windows versions and the other options are on the policy's page.")}</p>
        <div className="row">
          <button className="primary" disabled={busy || refused || nothing || !policy || (policy === NEW_POLICY && !newName.trim())} onClick={() => void save()}>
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

/** The device groups whose PCs have a service, each a link to the group. `max`: show only the first. */
function ServiceGroups({ groups, max }: { groups: ServiceGroup[]; max?: number }) {
  const shown = max ? groups.slice(0, max) : groups;
  if (groups.length === 0) return <span className="muted">—</span>;
  return (
    <>
      {shown.map((g) => (
        <InnerLink key={g.id} className="tag" title={tn(g.devices, "{n} PC in this group has it", "{n} PCs in this group have it")} href={`#/groups/${g.id}`}>
          <Boxes size={12} aria-hidden="true" /> {g.name} ({g.devices})
        </InnerLink>
      ))}
      {groups.length > shown.length && <span className="muted">{t("and {n} more", { n: String(groups.length - shown.length) })}</span>}
    </>
  );
}

/** One service's devices (`GET /api/v1/services/{name}/devices`), each linking to its services and group. */
function ServiceDevices({ name }: { name: string }) {
  const [rows, err] = useLoad<{ device_id: string; hostname?: string; group_id?: string | null; group_name?: string | null; startup?: string; state?: string; account?: string; findings: string[] }[]>(`/services/${encodeURIComponent(name)}/devices`);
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
            <td>{r.startup ? nice(r.startup) : "—"}</td>
            <td>{r.state ? nice(r.state) : "—"}</td>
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
 * Compliance page, tab Services: the tile (devices with failed, rolled-back or waiting service
 * settings and with privilege-escalation findings) and the fleet's services.
 */
export function ServicesFleet({ go, canEdit }: { go: (route: string) => void; canEdit: boolean }) {
  const [q, setQ] = useState("");
  const [finding, setFinding] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [adding, setAdding] = useState<FleetItem | null>(null);
  const qs = new URLSearchParams({ limit: "200" });
  if (q.trim()) qs.set("q", q.trim());
  if (finding) qs.set("finding", finding);
  const [fleet, err] = useLoad<Fleet>(`/services?${qs}`, [q, finding]);
  const s = fleet?.summary;
  return (
    <>
      <Section title={t("Windows services")} icon={Cog}>
        <div className="stats">
          <LinkStat href={devicesHref({ services: "reporting" })} icon={Laptop} label={servicesLabel("reporting")} value={s ? s.devices_reporting : "…"} />
          <LinkStat href={devicesHref({ services: "finding" })} icon={ShieldAlert} label={servicesLabel("finding")} value={s ? s.devices_with_findings : "…"} tone={s && s.devices_with_findings > 0 ? "warn" : "ok"} />
          <LinkStat href={devicesHref({ services: "failed" })} icon={AlertTriangle} label={servicesLabel("failed")} value={s ? s.devices_failed : "…"} tone={s && s.devices_failed > 0 ? "bad" : "ok"} />
          <LinkStat href={devicesHref({ services: "rolled_back" })} icon={RotateCcw} label={servicesLabel("rolled_back")} value={s ? s.devices_rolled_back : "…"} tone={s && s.devices_rolled_back > 0 ? "bad" : "ok"} />
          <LinkStat href={devicesHref({ services: "pending_reboot" })} icon={TimerReset} label={servicesLabel("pending_reboot")} value={s ? s.devices_pending_reboot : "…"} tone={s && s.devices_pending_reboot > 0 ? "warn" : "ok"} />
        </div>
        <p className="hint">{t("Findings are report-only: an unquoted service path with spaces, or a service program or folder that ordinary users can change, are classic ways to gain administrator rights. Fix them by reinstalling or repairing the program.")}</p>
      </Section>
      <Section title={t("Services across the fleet")} icon={ShieldCheck}>
        <div className="row filters">
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("Find a service")} aria-label={t("Find a service")} />
          <select value={finding} onChange={(e) => setFinding(e.target.value)} aria-label={t("Findings")}>
            <option value="">{t("Any service")}</option>
            <option value="unquoted_path">{t("Unquoted path")}</option>
            <option value="writable_binary">{t("Program users can overwrite")}</option>
            <option value="writable_folder">{t("Folder users can write to")}</option>
          </select>
        </div>
        {err && <Note tone="bad">{err}</Note>}
        {fleet && fleet.items.length === 0 && <Empty icon={Cog}>{t("No Windows PC has reported its services yet. Agents report them from the release that adds service hardening; older agents are left out, never counted as failing.")}</Empty>}
        {fleet && fleet.items.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>{t("Service")}</th>
                <th>{t("PCs")}</th>
                <th>{t("Automatic")}</th>
                <th>{t("Manual")}</th>
                <th>{t("Disabled")}</th>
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
                      {r.writable > 0 && <span className="tag tag-warn">{tn(r.writable, "{n} writable", "{n} writable")}</span>}
                    </td>
                    <td className="nowrap">
                      <button
                        className="link"
                        aria-expanded={open === r.name}
                        title={t("Show the PCs that have it")}
                        onClick={(e) => {
                          e.stopPropagation();
                          setOpen(open === r.name ? null : r.name);
                        }}
                      >
                        {open === r.name ? <ChevronDown size={14} aria-hidden="true" /> : <ChevronRight size={14} aria-hidden="true" />} {r.devices}
                      </button>
                    </td>
                    <td>{r.automatic}</td>
                    <td>{r.manual}</td>
                    <td>{r.disabled}</td>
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
                        <ServiceDevices name={r.name} />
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
      {adding && <AddServiceToPolicy service={adding} go={go} onClose={() => setAdding(null)} />}
    </>
  );
}
