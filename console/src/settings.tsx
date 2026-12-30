// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Settings page: global server settings, including the console's own sign-in settings (PLAN.md,
// Configurable settings -> Global server settings page). Generated from the registry the server
// sends (GET /api/v1/settings), so a new setting needs no console change. Values set by an
// environment variable are shown locked; secrets are write-only.

import { placement, unusedBecause } from "./updateSource";
import { BreakGlassSection } from "./breakGlass";
import { useEffect, useMemo, useState } from "react";
import { Archive, ArrowLeftRight, Download, Gauge, Globe, History, KeyRound, Languages, LifeBuoy, Lock, LogIn, Palette, RefreshCw, RotateCcw, Save, Server, Settings as SettingsIcon, Timer, Trash2, Boxes, ShieldCheck, ShieldBan, Check, X, Clock, Smartphone, Undo2, Upload, Vault, Cpu, HardDrive, MapPin, Send, type LucideIcon } from "lucide-react";
import { api, ApiError } from "./api";
import { loadBranding } from "./branding";
import { Note, ObjLink, Section } from "./ui";
import { fmtDateTime, LANGUAGES, t, tj, tn } from "./i18n";
import { CleanupReport } from "./cleanup";
import { BackupsPanel } from "./backupsPanel";
import { DeviceStoragePanel, StoragePanel } from "./storagePanel";
import { PassThroughPanel } from "./passThrough";
import { WindowsCatalog } from "./osCatalog";
import { ApprovalFollow } from "./approvalFollow";
import { ApprovalRules, Blocklist } from "./appUpdates";
import { IngestPanel } from "./ingestPanel";
import { SizingSection } from "./sizingPanel";
import { BannedClients } from "./bannedClients";
import { AndroidModeGroups } from "./androidModeGroups";
import { browserLanguages, regionFromLanguages } from "./region";
import { useLoad } from "./pages";
import { Feeds, type Feed } from "./appUpdates";
import { KeyEncryption } from "./keyEncryption";
import { Keys } from "./pages";
import { Access, Sso, Users } from "./access";
import { UpdatesPage } from "./updatesPage";
import { SsoApps } from "./ssoApps";
import { SignInAsPage } from "./impersonate";
import { Sites } from "./sites";
import { WithRoleRequests } from "./roleRequests";
import { Roles } from "./roles";
import { WithKeyRequests } from "./keyRequests";
import { KeySetup } from "./keySetup";
import { CertAuthorities, CertHealth } from "./certAuthorities";
import { CodeSigningSides } from "./codeSigning";
import { EnvironmentKeys } from "./environmentKeys";
import { CompanyAdminReview } from "./companyAdminReview";
import { FixSections } from "./fixSections";
import { CHANGED as BREAK_GLASS_CHANGED } from "./breakGlass";
import { type Check as UpgradeCheck, UpgradeNotes } from "./upgradeWizard";
import { pickNode, pickPart, searchTree, visibleTree, type TreePart } from "./settingsTree";
import { TreeLayout } from "./sideTree";
import { formChanges, type Change } from "./changes";
import { SaveBar } from "./saveBar";
import { SyslogPanel } from "./syslogPanel";
import { isPickSource, KnownPicker } from "./knownPicker";
import { Picker } from "./picker";
import { useKept, useKeptText } from "./place";

const noop = () => {};

interface Kind {
  type: "integer" | "boolean" | "choice" | "text" | "multiline" | "url" | "email" | "color" | "language" | "secret";
  min?: number;
  max?: number;
  unit?: string;
  options?: { value: string; label: string }[];
  /** Text that names something the server knows: offered as a list (knownPicker.tsx). */
  pick?: string;
}

export interface Setting {
  key: string;
  category: string;
  title: string;
  description: string;
  kind: Kind;
  default: unknown;
  value: unknown;
  source: "default" | "database" | "environment";
  version: number;
  updated_by?: string | null;
  updated_at?: string | null;
  can_edit: boolean;
  edit_permission: string;
  public: boolean;
  secret: boolean;
  set?: boolean;
  env?: string | null;
  status: "live" | "planned";
  /** Device-side: delivered to devices and overridable per device group. */
  device?: boolean;
  used_by?: string | null;
}

interface Category {
  id: string;
  title: string;
  description: string;
  icon: string;
}

interface ServerEntry {
  env: string;
  title: string;
  note: string;
  value: string | null;
  secret: boolean;
}

interface SettingsResponse {
  categories: Category[];
  settings: Setting[];
  server: ServerEntry[];
  kek_available: boolean;
}

interface HistoryRow {
  key: string;
  version: number;
  value: unknown;
  secret: boolean;
  reset: boolean;
  changed_by: string;
  changed_at: string;
}

const ICONS: Record<string, LucideIcon> = {
  "log-in": LogIn,
  vault: Vault,
  "key-round": KeyRound,
  smartphone: Smartphone,
  palette: Palette,
  "life-buoy": LifeBuoy,
  languages: Languages,
  globe: Globe,
  "refresh-cw": RefreshCw,
  "shield-check": ShieldCheck,
  "shield-ban": ShieldBan,
  timer: Timer,
  "trash-2": Trash2,
  archive: Archive,
  cpu: Cpu,
  gauge: Gauge,
  "hard-drive": HardDrive,
  send: Send,
};

/** A draft value: what the admin typed. For secrets, `null` clears the stored secret. */
type Drafts = Record<string, unknown>;

/** Client-side check before sending (the server checks again). Returns a message or null. */
export function check(s: Setting, v: unknown): string | null {
  const k = s.kind;
  if (k.type === "integer") {
    if (typeof v !== "number" || !Number.isInteger(v)) return t("Enter a whole number");
    if (k.min !== undefined && v < k.min) return t("At least {min}", { min: k.min });
    if (k.max !== undefined && v > k.max) return t("At most {max}", { max: k.max });
  }
  if (k.type === "color" && typeof v === "string" && v !== "" && !/^#[0-9a-fA-F]{6}$/.test(v)) return t("A color like #1f6feb");
  if (k.type === "url" && typeof v === "string" && v !== "" && !/^https?:\/\/[^\s/@?#]+([/?#]\S*)?$/.test(v)) return t("An http:// or https:// address without a user name");
  if (k.type === "email" && typeof v === "string" && v !== "" && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v)) return t("An e-mail address");
  if (k.type === "language" && typeof v === "string" && !/^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8})*$/.test(v)) return t("A language tag such as en or pt-BR");
  if ((k.type === "text" || k.type === "multiline") && typeof v === "string" && k.max && v.length > k.max) return t("At most {max} characters", { max: k.max });
  return null;
}

function show(v: unknown): string {
  if (v === null || v === undefined || v === "") return t("empty");
  if (typeof v === "boolean") return v ? t("on") : t("off");
  return String(v);
}

/** What the drafts of a settings category change, for the save bar. `names`: what IDs are called. */
export function settingChanges(list: Setting[], drafts: Record<string, unknown>, keys: string[], names: Record<string, string> = {}): Change[] {
  const rows = list.filter((s) => keys.includes(s.key));
  const text = (s: Setting) => (v: unknown) =>
    v === null || v === undefined || v === "" ? undefined : [s.kind.options?.find((o) => o.value === v)?.label ?? (s.kind.pick && names[String(v)]) ?? show(v), s.kind.unit].filter(Boolean).join(" ");
  return formChanges(
    Object.fromEntries(rows.map((s) => [s.key, s.secret ? (s.set ? true : "") : s.value])),
    Object.fromEntries(rows.map((s) => [s.key, drafts[s.key]])),
    Object.fromEntries(rows.map((s) => [s.key, { label: s.title, secret: s.secret, text: text(s) }])),
  );
}

function Control({ s, value, onChange, unused }: { s: Setting; value: unknown; onChange: (v: unknown) => void; unused?: boolean }) {
  const k = s.kind;
  const disabled = !s.can_edit || !!unused;
  const id = `set-${s.key}`;
  switch (k.type) {
    case "integer":
      return (
        <span className="setting-number">
          <input id={id} type="number" min={k.min} max={k.max} step={1} value={typeof value === "number" ? value : ""} disabled={disabled} onChange={(e) => onChange(e.target.value === "" ? "" : Number(e.target.value))} />
          <span className="muted">{k.unit}</span>
        </span>
      );
    case "boolean":
      return <input id={id} type="checkbox" checked={value === true} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />;
    case "choice":
      return (
        <select id={id} value={String(value ?? "")} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
          {k.options?.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      );
    case "language":
      return <Picker id={id} other choices={LANGUAGES.map((l) => ({ value: l.tag, label: l.name, detail: l.tag }))} value={String(value ?? "")} disabled={disabled} onChange={onChange} />;
    case "multiline":
      return <textarea id={id} rows={4} maxLength={k.max} value={String(value ?? "")} disabled={disabled} onChange={(e) => onChange(e.target.value)} />;
    case "color": {
      const v = String(value ?? "");
      return (
        <span className="setting-color">
          <input type="color" aria-label={`${s.title} picker`} value={/^#[0-9a-f]{6}$/i.test(v) ? v : "#2f5bd3"} disabled={disabled} onChange={(e) => onChange(e.target.value)} />
          <input id={id} value={v} placeholder={t("Theme color")} disabled={disabled} onChange={(e) => onChange(e.target.value)} />
          {v && !disabled && (
            <button className="link" onClick={() => onChange("")}>
              {t("Use theme color")}
            </button>
          )}
        </span>
      );
    }
    case "secret":
      return (
        <span className="setting-secret">
          <input id={id} type="password" autoComplete="new-password" value={typeof value === "string" ? value : ""} placeholder={value === null ? t("Will be cleared") : s.set ? t("Set (hidden). Type to replace") : t("Not set")} disabled={disabled} onChange={(e) => onChange(e.target.value)} />
          {s.set && !disabled && value !== null && (
            <button className="link" onClick={() => onChange(null)}>
              {t("Clear")}
            </button>
          )}
        </span>
      );
    default:
      if (isPickSource(k.pick)) return <KnownPicker source={k.pick} id={id} none={s.default === "" ? t("None") : undefined} value={String(value ?? "")} disabled={disabled} onChange={onChange} />;
      return (
        <input
          id={id}
          type={k.type === "url" ? "url" : k.type === "email" ? "email" : "text"}
          maxLength={k.max}
          value={String(value ?? "")}
          disabled={disabled}
          onChange={(e) => onChange(e.target.value)}
        />
      );
  }
}

function Badges({ s }: { s: Setting }) {
  return (
    <span className="setting-badges">
      {s.source === "environment" && (
        <span className="status status-warn" title={t("Change it in the server's environment and restart")}>
          <Lock size={13} aria-hidden="true" /> {t("Set by {variable}", { variable: s.env ?? "" })}
        </span>
      )}
      {s.source === "database" && (
        <span className="status status-ok" title={s.updated_at ? t("By {who}, {when}", { who: s.updated_by, when: fmtDateTime(s.updated_at) }) : undefined}>
          {t("Changed")}
        </span>
      )}
      {s.status === "planned" && (
        <span className="status status-neutral" title={s.used_by ?? undefined}>
          {t("Not in use yet")}
        </span>
      )}
      {!s.can_edit && s.source !== "environment" && s.edit_permission === "setting.edit_security" && <span className="muted small">{t("Owner only")}</span>}
    </span>
  );
}

/** Offers the region this browser's languages point at (region.ts). */
function BrowserRegion({ s, value, pick }: { s: Setting; value: unknown; pick: (v: string) => void }) {
  const offered = (s.kind.options ?? []).map((o) => o.value).filter(Boolean);
  const region = regionFromLanguages(browserLanguages(), offered);
  if (!region || region === value) return null;
  const label = s.kind.options?.find((o) => o.value === region)?.label ?? region;
  return (
    <button className="link" onClick={() => pick(region)}>
      <MapPin size={13} aria-hidden="true" /> {t("Use this browser's region: {region}", { region: label })}
    </button>
  );
}

function CategoryCard({ cat, list, reload, refresh, source }: { cat: Category; list: Setting[]; reload: (r: SettingsResponse) => void; refresh: () => void; source?: unknown }) {
  const [drafts, setDrafts] = useState<Drafts>({});
  // The Windows Update server as it would be saved: a choice not saved yet counts here too.
  const updateSource = "windows_update.source" in drafts ? drafts["windows_update.source"] : source;
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const now = (key: string) => (key in drafts ? drafts[key] : list.find((s) => s.key === key)?.value);
  const place = (key: string) => placement(key, updateSource, now("windows_update.install"));
  // A field the choice hides is neither checked nor saved: nobody could see what is wrong with it.
  const changed = Object.keys(drafts).filter((k) => place(k) !== "hidden");
  const errors = useMemo(() => {
    const e: Record<string, string> = {};
    for (const s of list) {
      if (!changed.includes(s.key) || drafts[s.key] === null) continue;
      if (s.secret && drafts[s.key] === "") continue;
      const m = check(s, drafts[s.key]);
      if (m) e[s.key] = m;
    }
    return e;
  }, [drafts, list, changed.join()]);
  const set = (s: Setting, v: unknown) => {
    const next = { ...drafts };
    if (!s.secret && JSON.stringify(v) === JSON.stringify(s.value)) delete next[s.key];
    else if (s.secret && v === "") delete next[s.key];
    else next[s.key] = v;
    setDrafts(next);
    setMsg(null);
  };
  const send = async (values: Record<string, unknown>) => {
    setBusy(true);
    setMsg(null);
    try {
      const versions = Object.fromEntries(Object.keys(values).map((k) => [k, list.find((s) => s.key === k)?.version ?? 0]));
      const r = await api.patch<SettingsResponse | { request: ChangeRequest }>("/settings", { values, versions });
      setDrafts({});
      if ("request" in r) {
        refresh();
        setMsg({ tone: "ok", text: t("Sent for approval: a different Owner must approve this change under Waiting for approval at the top of the page.") });
      } else {
        reload(r);
        setMsg({ tone: "ok", text: t("Saved. Every server service uses the new values within 10 seconds.") });
        loadBranding();
      }
    } catch (x) {
      const e = x as ApiError;
      setMsg({ tone: "bad", text: e.message });
    } finally {
      setBusy(false);
    }
  };
  const [groups] = useLoad<{ id: string; name: string }[]>(list.some((s) => s.kind.pick?.startsWith("device_group")) ? "/device-groups" : null);
  const names = Object.fromEntries((groups ?? []).map((g) => [g.id, g.name]));
  const save = () => send(Object.fromEntries(changed.map((k) => [k, drafts[k]])));
  const Icon = ICONS[cat.icon] ?? SettingsIcon;
  const advanced = list.filter((s) => place(s.key) === "advanced");
  const row = (s: Setting) => {
    const value = s.key in drafts ? drafts[s.key] : s.secret ? "" : s.value;
    const unused = unusedBecause(s.key, updateSource);
    return (
      <div className="field setting" key={s.key}>
        <label className="label" htmlFor={`set-${s.key}`}>
          <span className="setting-title">{s.title}</span>
          {s.description && <span className="small muted">{s.description}</span>}
        </label>
        <div className="field-body">
          <Control s={s} value={value} onChange={(v) => set(s, v)} unused={!!unused} />
          {unused && <span className="small muted">{unused}</span>}
          {s.key === "locale.region" && s.can_edit && s.source !== "environment" && <BrowserRegion s={s} value={value} pick={(v) => set(s, v)} />}
          {errors[s.key] && <span className="small bad">{errors[s.key]}</span>}
          <span className="setting-meta">
            <Badges s={s} />
            {!s.secret && s.source !== "default" && <span className="small muted">{t("Default: {value}", { value: show(s.default) })}</span>}
            {s.source === "database" && s.can_edit && !(s.key in drafts) && (
              <button className="link" disabled={busy} onClick={() => send({ [s.key]: null })} title={t("Go back to the default")}>
                <RotateCcw size={13} aria-hidden="true" /> {t("Reset")}
              </button>
            )}
          </span>
        </div>
      </div>
    );
  };
  return (
    <Section title={cat.title} icon={Icon}>
      <p className="muted">{cat.description}</p>
      {list.filter((s) => place(s.key) === "shown").map(row)}
      {advanced.length > 0 && (
        // Opens by itself only for saved values, so it never closes while someone types.
        <details open={advanced.some((s) => s.source !== "default") || undefined}>
          <summary>{t("Advanced")}</summary>
          {advanced.map(row)}
        </details>
      )}
      <SaveBar title={cat.title} open={changed.length > 0} changes={settingChanges(list, drafts, changed, names)} onDiscard={() => setDrafts({})} busy={busy} msg={msg} onCloseMsg={() => setMsg(null)}>
        <button className="primary" onClick={save} disabled={busy || Object.keys(errors).length > 0}>
          <Save aria-hidden="true" /> {tn(changed.length, "Save {n} change", "Save {n} changes")}
        </button>
      </SaveBar>
    </Section>
  );
}

function ServerConfig({ list }: { list: ServerEntry[] }) {
  if (list.length === 0) return null;
  return (
    <Section title={t("Server configuration")} icon={Server}>
      <p className="muted">{t("These come from the server's environment and are read when a service starts. They are not editable here: a wrong value could stop the server or lock everyone out. Change them in the environment file and restart. Secrets are never shown.")}</p>
      <table>
        <thead>
          <tr>
            <th>{t("Setting")}</th>
            <th>{t("Variable")}</th>
            <th>{t("Value")}</th>
          </tr>
        </thead>
        <tbody>
          {list.map((e) => (
            <tr key={e.env}>
              <td>
                {e.title}
                {e.note && <div className="small muted">{e.note}</div>}
              </td>
              <td className="mono">{e.env}</td>
              <td className={e.value ? "mono" : "muted"}>{e.value ?? "not set"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Section>
  );
}

function RecentChanges({ titles, stamp }: { titles: Record<string, string>; stamp: number }) {
  const [rows, setRows] = useState<HistoryRow[] | null>(null);
  useEffect(() => {
    api
      .get<{ items: HistoryRow[] }>("/settings/history?limit=25")
      .then((r) => setRows(r.items))
      .catch(() => setRows([]));
  }, [stamp]);
  if (!rows || rows.length === 0) return null;
  return (
    <Section title={t("Recent changes")} icon={History}>
      <table>
        <thead>
          <tr>
            <th>{t("When")}</th>
            <th>{t("Setting")}</th>
            <th>{t("New value")}</th>
            <th>{t("By")}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={`${r.key}-${r.version}`}>
              <td>{fmtDateTime(r.changed_at)}</td>
              <td>{titles[r.key] ?? <span className="mono">{r.key}</span>}</td>
              <td>{r.reset ? <span className="muted">{t("reset to default")}</span> : r.secret ? <span className="muted">{t("secret replaced")}</span> : show(r.value)}</td>
              <td>{r.changed_by}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="small muted">{t("Every change is also in the audit log.")}</p>
    </Section>
  );
}

export interface ChangeRequest {
  id: string;
  summary: { key: string; title: string; old?: unknown; new?: unknown; secret?: boolean; reset?: boolean }[];
  reason?: string | null;
  requested_by: string;
  requested_at: string;
  expires_at: string;
  status: string;
  decided_by?: string | null;
}

/** Settings changes waiting for a second Owner (`settings.two_admin`). */
function PendingChanges({ stamp, canDecide, refresh }: { stamp: number; canDecide: boolean; refresh: () => void }) {
  const [items, setItems] = useState<ChangeRequest[]>([]);
  const [me, setMe] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  useEffect(() => {
    api
      .get<{ items: ChangeRequest[] }>("/settings/requests?open=true")
      .then((r) => setItems(r.items))
      .catch(() => setItems([]));
    api
      .get<{ actor: string }>("/me")
      .then((m) => setMe(m.actor))
      .catch(() => setMe(null));
  }, [stamp]);
  if (items.length === 0) return msg ? <Note tone={msg.tone}>{msg.text}</Note> : null;
  const decide = async (r: ChangeRequest, how: "approve" | "deny") => {
    setMsg(null);
    try {
      await api.post(`/settings/requests/${r.id}/${how}`);
      setMsg({ tone: "ok", text: how === "approve" ? t("Approved and applied.") : r.requested_by === me ? "Withdrawn." : "Denied." });
      refresh();
      if (how === "approve") loadBranding();
    } catch (x) {
      setMsg({ tone: "bad", text: (x as Error).message });
      refresh();
    }
  };
  return (
    <Section title={t("Waiting for approval")} icon={Clock} className="pending-changes">
      <p className="muted">{t("Two-admin approval is on: changes to security settings apply once a different Owner approves them.")}</p>
      {items.map((r) => {
        const mine = r.requested_by === me;
        return (
          <div className="pending-change" key={r.id}>
            <p>
              {tj("{who} asked {when}", { who: <strong>{r.requested_by}</strong>, when: fmtDateTime(r.requested_at) })}
              {r.reason && <> · “{r.reason}”</>}
              <span className="small muted"> · {t("expires {when}", { when: fmtDateTime(r.expires_at) })}</span>
            </p>
            <table>
              <thead>
                <tr>
                  <th>{t("Setting")}</th>
                  <th>{t("Now")}</th>
                  <th>{t("After approval")}</th>
                </tr>
              </thead>
              <tbody>
                {r.summary.map((c) => (
                  <tr key={c.key}>
                    <td>{c.title}</td>
                    <td>{c.secret ? <span className="muted">{t("hidden")}</span> : show(c.old)}</td>
                    <td>{c.secret ? <span className="muted">{c.reset ? t("cleared") : t("new secret")}</span> : c.reset ? <span className="muted">{t("default ({value})", { value: show(c.new) })}</span> : show(c.new)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {canDecide && (
              <div className="row">
                {!mine && (
                  <button className="primary" onClick={() => decide(r, "approve")}>
                    <Check aria-hidden="true" /> {t("Approve")}
                  </button>
                )}
                <button onClick={() => decide(r, "deny")}>
                  <X aria-hidden="true" /> {mine ? t("Withdraw") : t("Deny")}
                </button>
                {mine && <span className="small muted">{t("A different Owner must approve your own request.")}</span>}
              </div>
            )}
          </div>
        );
      })}
      {msg && <Note tone={msg.tone}>{msg.text}</Note>}
    </Section>
  );
}

interface ImportResult {
  changes: { key: string; title: string; old: unknown; new: unknown; reset: boolean }[];
  skipped: { key: string; title?: string; reason: string }[];
  applied: boolean;
  request?: ChangeRequest | null;
}

/** Export the changed settings to a file, or import one: compared first, applied on confirmation. */
function ExportImport({ reload }: { reload: () => void }) {
  const [file, setFile] = useState<{ name: string; body: { settings_format: number; values: Record<string, unknown> } } | null>(null);
  const [preview, setPreview] = useState<ImportResult | null>(null);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  const exportFile = async () => {
    try {
      const r = await api.get<unknown>("/settings/export");
      const url = URL.createObjectURL(new Blob([JSON.stringify(r, null, 2)], { type: "application/json" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `mydm-settings-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (x) {
      setMsg({ tone: "bad", text: (x as Error).message });
    }
  };
  const pick = async (f: File | undefined) => {
    setMsg(null);
    setPreview(null);
    if (!f) return;
    try {
      const body = JSON.parse(await f.text());
      const r = await api.post<ImportResult>("/settings/import", { ...body, dry_run: true });
      setFile({ name: f.name, body });
      setPreview(r);
    } catch (x) {
      setFile(null);
      setMsg({ tone: "bad", text: x instanceof SyntaxError ? t("That file isn't a settings export.") : (x as Error).message });
    }
  };
  const apply = async () => {
    if (!file) return;
    try {
      const r = await api.post<ImportResult>("/settings/import", { settings_format: file.body.settings_format, values: file.body.values });
      setMsg({ tone: "ok", text: r.request ? t("Sent for approval: a different Owner must approve the security settings in this file.") : tn(r.changes.length, "Imported {n} change.", "Imported {n} changes.") });
      setFile(null);
      setPreview(null);
      reload();
      loadBranding();
    } catch (x) {
      setMsg({ tone: "bad", text: (x as Error).message });
    }
  };
  return (
    <Section title={t("Export and import")} icon={ArrowLeftRight}>
      <p className="muted">{t("Copy settings to another installation, or keep a copy. The file holds only the settings changed from their defaults; secrets such as the proxy password are never exported. An import shows what it would change before anything changes.")}</p>
      <div className="row">
        <button onClick={exportFile}>
          <Download aria-hidden="true" /> {t("Export settings")}
        </button>
        <label className="button">
          <Upload aria-hidden="true" /> {t("Import a file…")}
          <input type="file" accept="application/json,.json" hidden onChange={(e) => (pick(e.target.files?.[0]), (e.target.value = ""))} />
        </label>
      </div>
      {preview && file && (
        <>
          <h3>{file.name}</h3>
          {preview.changes.length === 0 ? (
            <Note>{t("Nothing to change: this server already has these values.")}</Note>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>{t("Setting")}</th>
                  <th>{t("Now")}</th>
                  <th>{t("After import")}</th>
                </tr>
              </thead>
              <tbody>
                {preview.changes.map((c) => (
                  <tr key={c.key}>
                    <td>{c.title}</td>
                    <td>{show(c.old)}</td>
                    <td>{c.reset ? <span className="muted">{t("default ({value})", { value: show(c.new) })}</span> : show(c.new)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {preview.skipped.length > 0 && (
            <>
              <p className="small muted">{t("Not imported:")}</p>
              <ul className="small muted">
                {preview.skipped.map((s) => (
                  <li key={s.key}>
                    {s.title ?? <span className="mono">{s.key}</span>}: {s.reason}
                  </li>
                ))}
              </ul>
            </>
          )}
          <div className="row">
            <button onClick={() => (setFile(null), setPreview(null))}>
              <Undo2 aria-hidden="true" /> {t("Cancel")}
            </button>
            {preview.changes.length > 0 && (
              <button className="primary" onClick={apply}>
                <Save aria-hidden="true" /> {tn(preview.changes.length, "Apply {n} change", "Apply {n} changes")}
              </button>
            )}
          </div>
        </>
      )}
      {msg && <Note tone={msg.tone}>{msg.text}</Note>}
    </Section>
  );
}

interface LevelRow extends Setting {
  tenant_value?: unknown;
  override?: { value: unknown; version: number; updated_by: string; updated_at: string } | null;
  effective: unknown;
  level: "default" | "tenant" | "environment" | "group" | "policy";
}

interface LevelView {
  group: { id: string; name: string } | null;
  device?: { id: string; hostname?: string | null; platform: string };
  settings: LevelRow[];
  set_by_policy?: { policy_id: string; name: string; priority: number } | null;
}

const LEVEL_LABEL = (): Record<LevelRow["level"], string> => ({
  default: t("from the default"),
  tenant: t("from everyone"),
  environment: t("from the server environment"),
  group: t("from this group"),
  policy: t("from a policy"),
});

function unitOf(s: Setting): string {
  return s.kind.unit ?? "";
}

/** Values table shared by the group and device views. */
function LevelTable({ view, drafts, setDrafts, editable }: { view: LevelView; drafts?: Record<string, string>; setDrafts?: (d: Record<string, string>) => void; editable: boolean }) {
  return (
    <table>
      <thead>
        <tr>
          <th>{t("Setting")}</th>
          <th>{t("Everyone")}</th>
          {view.group && <th>{editable ? t("This group") : t("Group")}</th>}
          <th>{t("In effect")}</th>
        </tr>
      </thead>
      <tbody>
        {view.settings.map((s) => (
          <tr key={s.key}>
            <td>{s.title}</td>
            <td>
              {show(s.tenant_value ?? s.default)} <span className="muted">{unitOf(s)}</span>
            </td>
            {view.group && (
              <td>
                {editable && drafts && setDrafts ? (
                  s.kind.type === "boolean" ? (
                    <select aria-label={s.title} value={drafts[s.key] ?? ""} onChange={(e) => setDrafts({ ...drafts, [s.key]: e.target.value })}>
                      <option value="">{t("as everyone")}</option>
                      <option value="true">{t("on")}</option>
                      <option value="false">{t("off")}</option>
                    </select>
                  ) : (
                  <span className="setting-number">
                    <input
                      type="number"
                      min={s.kind.min}
                      max={s.kind.max}
                      placeholder={t("as everyone")}
                      value={drafts[s.key] ?? ""}
                      onChange={(e) => setDrafts({ ...drafts, [s.key]: e.target.value })}
                    />
                  </span>
                  )
                ) : s.override ? (
                  show(s.override.value)
                ) : (
                  <span className="muted">{t("same as everyone")}</span>
                )}
              </td>
            )}
            <td>
              <strong>{show(s.effective)}</strong> <span className="muted">{unitOf(s)}</span>{" "}
              <span className={`status status-${s.level === "policy" ? "warn" : "neutral"}`}>{LEVEL_LABEL()[s.level] ?? s.level}</span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Group overrides for the device-side settings, and the values any one device gets. */
function DeviceLevels({ stamp, refresh }: { stamp: number; refresh: () => void }) {
  const [groups, setGroups] = useState<{ id: string; name: string }[]>([]);
  const [gid, setGid] = useKept("groupSettings.group", "");
  const [view, setView] = useState<LevelView | null>(null);
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  const [q, setQ] = useState("");
  const [dev, setDev] = useState<LevelView | null>(null);
  useEffect(() => {
    api
      .get<{ id: string; name: string }[]>("/device-groups")
      .then((g) => {
        setGroups(g);
        if (g[0] && !g.some((x) => x.id === gid)) setGid(g[0].id);
      })
      .catch(() => setGroups([]));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stamp]);
  const fill = (v: LevelView) => {
    setView(v);
    setDrafts(Object.fromEntries(v.settings.filter((s) => s.override).map((s) => [s.key, String(s.override!.value)])));
  };
  useEffect(() => {
    if (!gid) return;
    setMsg(null);
    api
      .get<LevelView>(`/settings/groups/${gid}`)
      .then(fill)
      .catch((x) => setMsg({ tone: "bad", text: (x as Error).message }));
  }, [gid, stamp]);
  const changes = view
    ? Object.fromEntries(
        view.settings
          .map((s) => {
            const was = s.override ? String(s.override.value) : "";
            const now = (drafts[s.key] ?? "").trim();
            return now === was ? null : [s.key, now === "" ? null : s.kind.type === "boolean" ? now === "true" : Number(now)];
          })
          .filter((x): x is [string, number | boolean | null] => x !== null),
      )
    : {};
  const save = async () => {
    setMsg(null);
    try {
      fill(await api.patch<LevelView>(`/settings/groups/${gid}`, { values: changes }));
      setMsg({ tone: "ok", text: t("Saved and published as a new signed version of this group's Settings policy. Devices pick it up at their next sync.") });
      refresh();
    } catch (x) {
      setMsg({ tone: "bad", text: (x as Error).message });
    }
  };
  const lookup = async (id: string) => {
    setQ(id);
    setDev(null);
    if (!id) return;
    try {
      setDev(await api.get<LevelView>(`/settings/devices/${id}`));
    } catch (x) {
      setMsg({ tone: "bad", text: (x as Error).message });
    }
  };
  const editable = !!view?.settings.some((s) => s.can_edit);
  return (
    <Section title={t("Agent timing per device group")} icon={Boxes}>
      <p className="muted">{t("A group can use its own values instead of the ones for everyone above. Leave a box empty to use the value for everyone. Each group gets them in a signed policy named “Settings: group name” on the Policies page.")}</p>
      {groups.length === 0 ? (
        <Note>{t("There are no device groups yet.")}</Note>
      ) : (
        <>
          <label className="field">
            <span className="label">{t("Device group")}</span>
            <select value={gid} onChange={(e) => setGid(e.target.value)}>
              {groups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </label>
          {view?.set_by_policy && (
            <Note>
              {tj("The policy {policy} (priority {priority}) has its own agent timing, so it decides these values for this group. Fields it leaves out use the agent's defaults.", {
                policy: <strong>{view.set_by_policy.name}</strong>,
                priority: String(view.set_by_policy.priority),
              })}
            </Note>
          )}
          {view && <LevelTable view={view} drafts={drafts} setDrafts={setDrafts} editable={editable} />}
        </>
      )}
      <h3>{t("Values for one device")}</h3>
      <KnownPicker source="device" label={t("Values for one device")} placeholder={t("Search name, serial, asset tag, IMEI or user")} none={t("No device")} value={q} onChange={(id) => void lookup(id)} />
      {dev && (
        <>
          <p>
            <strong>
              <ObjLink kind="device" id={dev.device?.id}>
                {dev.device?.hostname || dev.device?.id}
              </ObjLink>
            </strong>{" "}
            {dev.group
              ? tj("is in the group {group}.", {
                  group: (
                    <ObjLink kind="group" id={dev.group.id}>
                      {dev.group.name}
                    </ObjLink>
                  ),
                })
              : t("is in no group: its agent uses its own defaults.")}
          </p>
          <LevelTable view={dev} editable={false} />
        </>
      )}
      <SaveBar
        title={groups.find((g) => g.id === gid)?.name ?? t("Agent timing per device group")}
        open={editable && Object.keys(changes).length > 0}
        changes={(view?.settings ?? [])
          .filter((s) => s.key in changes)
          .map((s) => {
            const text = (v: unknown) => (v === null || v === undefined ? t("same as everyone") : `${show(v)} ${unitOf(s)}`.trim());
            return { label: s.title, from: text(s.override?.value), to: text(changes[s.key]) };
          })}
        onDiscard={() => view && fill(view)}
        msg={msg}
        onCloseMsg={() => setMsg(null)}
      >
        <button className="primary" onClick={save}>
          <Save aria-hidden="true" /> {t("Save for this group")}
        </button>
      </SaveBar>
    </Section>
  );
}

/** Settings > App feeds (moved from App updates): the feeds, their app counts and refreshes. */
function AppFeedsSettings({ go }: { go?: (r: string) => void }) {
  const [feeds, err, reload] = useLoad<Feed[]>("/app-feeds");
  return (
    <div id="app-feeds">
      {err && <Note tone="bad">{err}</Note>}
      <Feeds feeds={feeds} reload={reload} go={go} />
    </div>
  );
}

export function SettingsPage({ section, fix, go, can = () => true, ready = true }: { section?: string; /** The upgrade check whose Fix it section the address names. */ fix?: string; go?: (r: string) => void; can?: (perm: string) => boolean; ready?: boolean } = {}) {
  const [data, setData] = useState<SettingsResponse | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [stamp, setStamp] = useState(0);
  const [q, setQ] = useKeptText("tree.settings");
  // What an upgrade left to do: each part shows its own at its top (fixSections.tsx).
  const [checks, setChecks] = useState<UpgradeCheck[] | null>(null);
  const loadChecks = () =>
    void api.get<{ checks: UpgradeCheck[] }>("/upgrade").then(
      (u) => setChecks(u.checks),
      () => setChecks([]),
    );
  useEffect(() => {
    loadChecks();
    window.addEventListener(BREAK_GLASS_CHANGED, loadChecks);
    return () => window.removeEventListener(BREAK_GLASS_CHANGED, loadChecks);
  }, []);
  useEffect(() => {
    api
      .get<SettingsResponse>("/settings")
      .then(setData)
      .catch((x) => setErr((x as Error).message));
  }, []);
  // An address may name one part of a section: go to it there. The first part is at the top of the
  // section, so it only needs scrolling back to when the page is further down.
  const loaded = !!data && ready;
  const tree = visibleTree(data?.categories ?? [], can);
  const node = pickNode(tree, section);
  const part = pickPart(node, section);
  const showPart = () => {
    const named = fix && document.getElementById(`fix-${fix}`);
    if (named) return named.scrollIntoView({ block: "start" });
    const el = part && document.getElementById(`part-${part.id}`);
    if (!el) return;
    const top = parseFloat(getComputedStyle(el).scrollMarginTop) || 0;
    if (el.previousElementSibling || el.getBoundingClientRect().top < top) el.scrollIntoView({ block: "start" });
  };
  useEffect(showPart, [section, fix, loaded, !!checks]);
  if (err) return <Note tone="bad">{err}</Note>;
  // Until the permissions are here every section looks like one the account may not see, and the first
  // one would show for a moment after a refresh.
  if (!data || !ready) return <p className="muted">{t("Loading…")}</p>;
  const titles = Object.fromEntries(data.settings.map((s) => [s.key, s.title]));
  const reload = (r: SettingsResponse) => {
    setData(r);
    setStamp((n) => n + 1);
  };
  const refresh = () =>
    api
      .get<SettingsResponse>("/settings")
      .then(reload)
      .catch((x) => setErr((x as Error).message));
  const canDecide = data.settings.some((s) => s.edit_permission === "setting.edit_security" && s.can_edit);
  const canEdit = data.settings.some((s) => s.edit_permission === "setting.edit" && s.can_edit);
  const shown = searchTree(tree, q, data.settings);
  const partBody = (part: TreePart) => {
    switch (part.page) {
      case "accounts":
        return (
          <WithRoleRequests canDecide={can("role.manage")}>
            <Users />
            {can("user.break_glass") && (
              <div id="emergency-account" className="anchor">
                <BreakGlassSection />
              </div>
            )}
          </WithRoleRequests>
        );
      case "sign-in-as":
        return <SignInAsPage />;
      case "roles":
        return (
          <WithRoleRequests canDecide={can("role.manage")}>
            <Roles />
          </WithRoleRequests>
        );
      case "api-tokens":
        return (
          <WithRoleRequests canDecide={can("role.manage")}>
            <Access />
          </WithRoleRequests>
        );
      case "sso":
        return (
          <WithRoleRequests canDecide={can("role.manage")}>
            <Sso />
          </WithRoleRequests>
        );
      case "sso-apps":
        return <SsoApps can={can} go={go && ((r) => (r === `settings/${section}` ? showPart() : go(r)))} />;
      case "key-setup":
        return (
          <div id="key-setup" className="anchor">
            <WithKeyRequests canDecide={can("key.manage")}>
              <KeySetup canManage={can("key.manage")} />
            </WithKeyRequests>
          </div>
        );
      case "upgrade":
        return <UpgradeNotes canAcknowledge={can("setting.edit")} can={can} />;
      case "company-admin":
        return <CompanyAdminReview canPublish={can("policy.publish")} canDecide={can("setting.edit")} />;
      case "signing-keys":
        return (
          <>
            <WithKeyRequests canDecide={can("key.manage")}>
              <Keys />
            </WithKeyRequests>
            <KeyEncryption />
            <EnvironmentKeys />
          </>
        );
      case "cert-authorities":
        return (
          <WithKeyRequests canDecide={can("key.manage")}>
            <CertHealth />
            <CertAuthorities canManage={can("key.manage")} />
          </WithKeyRequests>
        );
      case "app-feeds":
        return <AppFeedsSettings go={go} />;
      case "agent-server-updates":
        return <UpdatesPage />;
      case "sites":
        return <Sites canManage={can("site.manage")} />;
      case "export":
        return data.settings.some((s) => s.can_edit) ? <ExportImport reload={refresh} /> : <Note>{t("Your role can view settings but not change them, so it can't import them either.")}</Note>;
      case "server-config":
        return <ServerConfig list={data.server} />;
      case "history":
        return <RecentChanges titles={titles} stamp={stamp} />;
    }
    const c = data.categories.find((x) => x.id === part.id);
    const list = data.settings.filter((s) => s.category === part.id);
    if (!c || !list.length) return null;
    const source = data.settings.find((s) => s.key === "windows_update.source")?.value;
    const card = <CategoryCard key={c.id} cat={c} list={list} reload={reload} refresh={refresh} source={source} />;
    // Panels that belong to a category sit right under its settings.
    switch (c.id) {
      case "code_signing":
        return (
          <>
            {card}
            {can("key.view") && (
              <WithKeyRequests canDecide={can("key.manage")}>
                <CodeSigningSides canManage={can("key.manage")} />
              </WithKeyRequests>
            )}
          </>
        );
      case "sizing":
        return (
          <>
            {card}
            <SizingSection values={Object.fromEntries(list.map((s) => [s.key, s.value]))} />
            <IngestPanel canEdit={canEdit} />
          </>
        );
      case "android_groups":
        return (
          <>
            {card}
            {can("group.view") && <AndroidModeGroups list={list} canEdit={canEdit && can("group.edit")} refresh={refresh} />}
          </>
        );
      case "protection":
        return (
          <>
            {card}
            <BannedClients canEdit={canEdit} />
          </>
        );
      case "backup":
        return (
          <>
            {card}
            <BackupsPanel canRun={canDecide} />
          </>
        );
      case "os_catalog":
        return (
          <>
            {card}
            {can("app.view") && (
              <section>
                <WindowsCatalog inSettings onDone={noop} />
              </section>
            )}
            {can("app.view") && <ApprovalRules />}
          </>
        );
      case "updates": {
        const approval = String(list.find((s) => s.key === "updates.approval")?.value ?? "manual");
        return (
          <>
            {card}
            {can("app.view") && <ApprovalFollow approval={approval} key={approval} canChange={can("app.feed.manage")} />}
            {can("app.view") && <Blocklist />}
          </>
        );
      }
      case "drivers":
        return (
          <>
            {source === "wsus" && <Note>{t("PCs get drivers from your own WSUS server, so you approve drivers there, not in MyDM.")}</Note>}
            {card}
          </>
        );
      case "syslog": {
        const now = (key: string) => list.find((s) => s.key === key);
        return (
          <>
            {card}
            <SyslogPanel canSend={!!now("syslog.address")?.can_edit} address={now("syslog.address")?.value} transport={now("syslog.transport")?.value} />
          </>
        );
      }
      case "storage":
        return (
          <>
            {card}
            <StoragePanel canRun={canEdit} />
            {can("device.view") && <DeviceStoragePanel />}
          </>
        );
      case "content":
        return (
          <>
            {card}
            {can("app.view") && <PassThroughPanel canStore={can("content.upload")} />}
          </>
        );
      case "cleanup":
        return (
          <>
            {card}
            <CleanupReport canRun={list.some((s) => s.can_edit)} />
          </>
        );
      case "agent_timing":
        return (
          <>
            {card}
            <DeviceLevels stamp={stamp} refresh={refresh} />
          </>
        );
      default:
        return card;
    }
  };
  return (
    <>
      {!data.kek_available && <Note>{t("Secret settings (such as the proxy password) can't be saved: the server has no key-encryption key (MDM_KEK).")}</Note>}
      <PendingChanges stamp={stamp} canDecide={canDecide} refresh={refresh} />
      <TreeLayout
        label={t("Settings sections")}
        active={node?.id}
        part={part?.id}
        onAgain={showPart}
        search={{ label: t("Find a setting"), value: q, onChange: setQ }}
        empty={t("No setting matches.")}
        groups={shown.map((g) => ({
          id: g.id,
          label: g.label,
          nodes: g.nodes.map((n) => ({
            id: n.id,
            label: n.label,
            route: `settings/${n.id}`,
            children: n.parts.length > 1 || (q.trim() && n.parts[0].id !== n.id) ? n.parts.map((p) => ({ id: p.id, label: p.label, route: `settings/${p.id}` })) : undefined,
          })),
        }))}
      >
        {node?.parts.map((p) => (
          <div key={p.id} id={`part-${p.id}`} className="anchor">
            <FixSections
              part={p.id}
              at={fix}
              checks={checks ?? []}
              can={can}
              owner={canDecide}
              onFixed={() => {
                refresh();
                loadChecks();
              }}
            />
            {partBody(p)}
          </div>
        ))}
      </TreeLayout>
    </>
  );
}
