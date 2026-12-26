// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// First-run setup (docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md,
// "Choice 1: new server"): on a new installation the console shows this wizard instead of the
// sign-in page. Setup code from the server's log, the Owner (and an optional second
// administrator), the organization (name, region and time zone from this browser, language),
// the local administrator and MyDM sign-in on devices, two-step sign-in, the app feeds to keep and the proxy, the first device groups, where Windows PCs
// get updates (as they are, MyDM's WSUS function or an own WSUS server), then a review
// before anything is written (POST /api/v1/setup/wizard).
// The routes exist only while the server waits for setup; afterwards they answer 404.

import { useEffect, useState } from "react";
import { Boxes, Building2, CheckCircle2, ClipboardCheck, Download, Globe, KeyRound, ShieldCheck, UserCog, UserPlus } from "lucide-react";
import { accountName, nameProblems } from "./companyAdmin";
import { Brand } from "./signin";
import { LANGUAGES, locale, t } from "./i18n";
import { browserLanguages, regionFromLanguages } from "./region";
import { KnownPicker } from "./knownPicker";

export interface WizardInfo {
  open: boolean;
  /** The code is MDM_SETUP_CODE, so it is not in the log (absent on older servers). */
  code_preset?: boolean;
  regions: { code: string; name: string }[];
  /** MDM_REGION fixes the region; the form shows it read-only. */
  region_locked?: string | null;
  password_min_length: number;
  /** False when MDM_KEK is missing: accounts can't be made yet. */
  kek: boolean;
  /** Feeds the first start added from the presets (absent on servers without this step). */
  feeds?: { id: string; name: string; kind: string }[];
  /** MDM_STAGING: feeds are only read when "connected". */
  staging?: string;
  /** MDM_PROXY fixes the proxy. */
  proxy_locked?: boolean;
  /** Platforms the wizard can make a first device group for. */
  platforms?: { platform: string; group: string }[];
  /** MyDM's WSUS function needs MDM_PUBLIC_URL. */
  windows_updates?: { sources: string[]; mydm_available: boolean };
  /** Names the administrator on devices can't have. */
  reserved_accounts?: string[];
}

export type UpdateSource = "unmanaged" | "mydm" | "wsus";

export interface AccountForm {
  username: string;
  display: string;
  password: string;
  confirm: string;
}

export interface WizardForm {
  code: string;
  owner: AccountForm;
  second: AccountForm | null;
  organization: { name: string; region: string; time_zone: string; language: string };
  require_second_factor: boolean;
  /** Feed ids to switch off. */
  feeds_off: string[];
  proxy_url: string;
  no_proxy: string;
  /** Platforms to make a device group for. */
  groups: string[];
  windows_updates: { source: UpdateSource; wsus_url: string; catalog: boolean; drivers: boolean };
  /** The local administrator and MyDM sign-in in the default policies; `name` null: made from the organization's name. */
  device_admin: { admin: boolean; name: string | null; disable_builtin: boolean; signin: boolean };
}

const emptyAccount = (): AccountForm => ({ username: "", display: "", password: "", confirm: "" });

/** Whether the server waits for first-run setup (null: it doesn't, or is too old to have it). */
export async function wizardInfo(): Promise<WizardInfo | null> {
  try {
    const r = await fetch("/api/v1/setup/wizard", { headers: { Accept: "application/json" } });
    if (!r.ok) return null;
    const v = (await r.json()) as WizardInfo;
    return v.open ? v : null;
  } catch {
    return null;
  }
}

/** This browser's time zone (IANA name), or "". */
export function browserTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone ?? "";
  } catch {
    return "";
  }
}

/** A region code shown in the console's language ("SG" -> "Singapore"), falling back to the server's name. */
export function regionName(code: string, fallback: string): string {
  try {
    return new Intl.DisplayNames([locale()], { type: "region" }).of(code) ?? fallback;
  } catch {
    return fallback;
  }
}

/** Whether staging reached the feeds; null: nothing to check. */
export type Internet = "waiting" | "reached" | "failed" | null;

/** The shape of a setup code, as a placeholder. */
const CODE_SHAPE = "XXXX-XXXX-XXXX"; // i18n-ignore
const PROXY_EXAMPLE = "http://proxy.example:3128"; // i18n-ignore
const NO_PROXY_EXAMPLE = ".corp.lan, feeds.internal"; // i18n-ignore

const WSUS_EXAMPLE = "https://wsus.example:8531"; // i18n-ignore

const USERNAME = /^[a-z0-9._@-]{2,64}$/;

/** What is wrong with one account's fields ([] when it is fine). */
export function accountProblems(a: AccountForm, min: number): string[] {
  const out: string[] = [];
  if (!USERNAME.test(a.username.trim().toLowerCase())) out.push(t("Usernames have 2 to 64 of a-z, 0-9 and . _ - @"));
  if ([...a.password].length < min) out.push(t("Passwords need at least {n} characters", { n: min }));
  else if (a.password !== a.confirm) out.push(t("The passwords don't match"));
  else if (a.password.trim().toLowerCase() === a.username.trim().toLowerCase()) out.push(t("The password must not be the username"));
  return out;
}

/** The administrator's account name on devices: typed, or made from the organization's name. */
export function deviceAdminName(f: WizardForm, reserved: string[] = []): string {
  return f.device_admin.name?.trim() ?? accountName(f.organization.name, reserved);
}

/** What blocks each step: index 0 the code, 1 the accounts, 2 the organization, 3 the administrator on devices, 5 the feeds and proxy, 7 Windows updates. */
export function stepProblems(f: WizardForm, min: number, reserved: string[] = []): string[][] {
  const accounts = accountProblems(f.owner, min);
  if (f.second) {
    accounts.push(...accountProblems(f.second, min));
    if (f.second.username.trim().toLowerCase() === f.owner.username.trim().toLowerCase()) accounts.push(t("The second administrator needs another username"));
  }
  return [f.code.replace(/[^A-Za-z0-9]/g, "").length >= 12 ? [] : [t("Enter the setup code")], accounts, f.organization.name.length > 100 ? [t("At most 100 characters")] : [], f.device_admin.admin ? nameProblems(deviceAdminName(f, reserved), reserved) : [], [], proxyProblems(f.proxy_url), [], wsusProblems(f.windows_updates)];
}

/** The proxy address: empty, or http(s):// without a user name or password. */
export function proxyProblems(url: string): string[] {
  const u = url.trim();
  if (!u) return [];
  try {
    const p = new URL(u);
    if ((p.protocol === "http:" || p.protocol === "https:") && !p.username && !p.password) return [];
  } catch {
    // Not a URL.
  }
  return [t("The proxy needs an http:// or https:// address without user name or password")];
}

/** An own WSUS server needs its http(s):// address. */
export function wsusProblems(w: WizardForm["windows_updates"]): string[] {
  if (w.source !== "wsus") return [];
  try {
    const u = new URL(w.wsus_url.trim());
    if ((u.protocol === "http:" || u.protocol === "https:") && u.hostname && !u.username && !u.password) return [];
  } catch {
    // Not a URL.
  }
  return [t("Your WSUS server needs an http:// or https:// address, e.g. {example}", { example: WSUS_EXAMPLE })];
}

/** The request body for POST /api/v1/setup/wizard. */
export function applyBody(f: WizardForm, reserved: string[] = []) {
  const da = f.device_admin;
  const acc = (a: AccountForm) => ({ username: a.username.trim().toLowerCase(), display: a.display.trim() || null, password: a.password });
  return {
    code: f.code,
    owner: acc(f.owner),
    second_admin: f.second ? acc(f.second) : null,
    organization: { ...f.organization, name: f.organization.name.trim() },
    require_second_factor: f.require_second_factor,
    feeds_off: f.feeds_off,
    proxy_url: f.proxy_url.trim(),
    no_proxy: f.no_proxy.trim(),
    groups: f.groups,
    windows_updates: { ...f.windows_updates, wsus_url: f.windows_updates.source === "wsus" ? f.windows_updates.wsus_url.trim() : "" },
    device_admin: { admin: da.admin, name: da.admin ? deviceAdminName(f, reserved) : "", disable_builtin: da.admin && da.disable_builtin, signin: da.signin },
  };
}

/** What the feeds step says about the server's internet access; null: nothing to say. */
export function internetNote(info: Pick<WizardInfo, "staging" | "proxy_locked"> & { internet: Internet }): { text: string; bad: boolean } | null {
  if (info.staging !== "connected") return null;
  switch (info.internet) {
    case "waiting":
      return { text: t("Checking whether the server reaches the internet. This can take some minutes; you can go on."), bad: false };
    case "reached":
      return { text: t("The server reaches the internet and reads the feeds."), bad: false };
    case "failed":
      return {
        text: info.proxy_locked
          ? t("No feed answered through the proxy that MDM_PROXY names. Check it on the server. Without internet access, app packages and updates can be brought in from another machine.")
          : t("No feed answered. If the server needs a proxy, enter it below: the check then runs again. Without internet access, app packages and updates can be brought in from another machine."),
        bad: true,
      };
    default:
      return null;
  }
}

async function post(path: string, body: unknown): Promise<unknown> {
  const r = await fetch(`/api/v1${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const v = await r.json().catch(() => ({}));
  if (r.status === 401) throw new Error(t("That setup code is not right. Check it and try again; a code from the server's log changes at each restart."));
  if (r.status === 404) throw new Error(t("This server no longer waits for setup. Reload the page to sign in."));
  if (!r.ok) throw new Error(v?.error?.message ?? t("HTTP {status}", { status: r.status }));
  return v;
}

function AccountFields({ a, set, min, first }: { a: AccountForm; set: (a: AccountForm) => void; min: number; first?: boolean }) {
  return (
    <>
      <input autoFocus={first} autoComplete="off" placeholder={t("Username")} value={a.username} onChange={(e) => set({ ...a, username: e.target.value })} />
      <input placeholder={t("Display name (optional)")} value={a.display} onChange={(e) => set({ ...a, display: e.target.value })} />
      <input type="password" autoComplete="new-password" placeholder={t("Password ({n} characters or more)", { n: min })} value={a.password} onChange={(e) => set({ ...a, password: e.target.value })} />
      <input type="password" autoComplete="new-password" placeholder={t("Password again")} value={a.confirm} onChange={(e) => set({ ...a, confirm: e.target.value })} />
    </>
  );
}

const STEPS = [
  { icon: KeyRound, title: () => t("Setup code") },
  { icon: UserPlus, title: () => t("Administrator") },
  { icon: Building2, title: () => t("Organization") },
  { icon: UserCog, title: () => t("Device administrator and sign-in") },
  { icon: ShieldCheck, title: () => t("Sign-in security") },
  { icon: Globe, title: () => t("App feeds") },
  { icon: Boxes, title: () => t("Device groups") },
  { icon: Download, title: () => t("Windows updates") },
  { icon: ClipboardCheck, title: () => t("Review") },
];

const UPDATE_SOURCES: { source: UpdateSource; title: () => string; hint: () => string }[] = [
  { source: "unmanaged", title: () => t("Leave Windows Update as it is"), hint: () => t("PCs keep the update settings they have.") },
  { source: "mydm", title: () => t("Use MyDM's WSUS function"), hint: () => t("PCs get only the updates you approve in MyDM. Until you approve some, they get none.") },
  { source: "wsus", title: () => t("Use your own WSUS server"), hint: () => t("MyDM points PCs at your WSUS server. You approve updates there.") },
];

export function FirstRunWizard({ info, onDone }: { info: WizardInfo; onDone: (username: string) => void }) {
  const [internet, setInternet] = useState<Internet>(null);
  const [step, setStep] = useState(0);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<string | null>(null);
  const [madeGroups, setMadeGroups] = useState<string[]>([]);
  const [f, setF] = useState<WizardForm>(() => ({
    code: "",
    owner: emptyAccount(),
    second: null,
    organization: {
      name: "",
      region: info.region_locked ?? regionFromLanguages(browserLanguages(), info.regions.map((r) => r.code)),
      time_zone: browserTimeZone(),
      language: locale(),
    },
    require_second_factor: true,
    feeds_off: [],
    proxy_url: "",
    no_proxy: "",
    groups: (info.platforms ?? []).map((p) => p.platform),
    windows_updates: { source: "unmanaged", wsus_url: "", catalog: true, drivers: true },
    device_admin: { admin: true, name: null, disable_builtin: true, signin: true },
  }));
  const feeds = info.feeds ?? [];
  const platforms = info.platforms ?? [];
  useEffect(() => setErr(null), [step]);
  // While the feeds step is open, ask for the internet check's result until there is one.
  const asking = step === 5 && info.staging === "connected" && internet !== "reached" && internet !== "failed";
  const code = f.code;
  useEffect(() => {
    if (!asking) return;
    // Best effort: without an answer the step just says nothing. Stops at the first refusal, since the
    // code changes when the server restarts and wrong ones count as failed sign-ins.
    let timer = 0;
    const ask = () => void post("/setup/wizard/internet", { code }).then((v) => setInternet((v as { internet: Internet }).internet), () => clearInterval(timer));
    timer = window.setInterval(ask, 10_000);
    ask();
    return () => clearInterval(timer);
  }, [asking, code]);
  const note = internetNote({ ...info, internet });
  const min = info.password_min_length;
  const reserved = info.reserved_accounts ?? [];
  const problems = stepProblems(f, min, reserved)[step] ?? [];
  const da = f.device_admin;
  const setDa = (d: Partial<WizardForm["device_admin"]>) => setF({ ...f, device_admin: { ...da, ...d } });
  const org = f.organization;
  const setOrg = (o: Partial<WizardForm["organization"]>) => setF({ ...f, organization: { ...org, ...o } });
  const wu = f.windows_updates;
  // With their own WSUS server, catalog and driver approvals happen there (owner, 13 Dec 2026).
  const own = wu.source === "wsus";
  const setWu = (w: Partial<WizardForm["windows_updates"]>) => setF({ ...f, windows_updates: { ...wu, ...w } });
  const regionLabel = (code: string) => (code ? regionName(code, info.regions.find((r) => r.code === code)?.name ?? code) : t("Not set"));
  const languageLabel = LANGUAGES.find((l) => l.tag === org.language)?.name ?? org.language;

  if (done)
    return (
      <div className="signin wizard">
        <Brand />
        <h2>
          <CheckCircle2 size={20} aria-hidden="true" /> {t("This server is set up")}
        </h2>
        <p>{t("Sign in as {user}.", { user: done })}</p>
        <p className="muted">{f.require_second_factor ? t("The sign-in asks you to set up a second step (an authenticator app or a security key) and shows your recovery codes.") : t("You can set up a second step later under Your account.")}</p>
        {madeGroups.length > 0 && <p>{t("Device groups made: {groups}. After signing in, the Enrollment page makes the install command and QR code for each.", { groups: madeGroups.join(", ") })}</p>}
        <p className="muted">{t("Next, after you sign in: Key setup makes the signing keys and certificates in your browser (the private keys never reach the server), then you can enroll your first devices.")}</p>
        <button
          className="primary"
          onClick={() => {
            // The first page after the sign-in is key setup.
            location.hash = "#/settings/key-setup";
            onDone(done);
          }}
        >
          {t("Sign in")}
        </button>
      </div>
    );

  const next = async () => {
    setErr(null);
    if (problems.length) return setErr(problems.join(" "));
    try {
      setBusy(true);
      if (step === 0) await post("/setup/wizard/code", { code: f.code });
      if (step === STEPS.length - 1) {
        const r = (await post("/setup/wizard", applyBody(f, reserved))) as { groups?: { name: string }[] };
        setMadeGroups((r.groups ?? []).map((g) => g.name));
        setDone(f.owner.username.trim().toLowerCase());
        return;
      }
      setStep(step + 1);
    } catch (x) {
      setErr((x as Error).message);
    } finally {
      setBusy(false);
    }
  };

  let body;
  switch (step) {
    case 0:
      body = (
        <>
          <p>{t("Welcome. This server is new: set it up in a few steps. Nothing is saved until you confirm the review.")}</p>
          <p className="muted">{info.code_preset
            ? t("This server's setup code was set in advance, so it is not in the log. Enter the value of MDM_SETUP_CODE from the container's environment, usually the .env file beside the compose file.")
            : t("Enter the setup code the server printed in its log (Podman Desktop or Docker Desktop: the container's Logs tab), or the MDM_SETUP_CODE you preset.")}</p>
          <input autoFocus autoComplete="off" spellCheck={false} placeholder={CODE_SHAPE} value={f.code} onChange={(e) => setF({ ...f, code: e.target.value })} />
          {!info.kek && <p className="error">{t("MDM_KEK is not set: the server can't keep second factors yet. Set it and restart before you continue.")}</p>}
        </>
      );
      break;
    case 1:
      body = (
        <>
          <p className="muted">{t("The first administrator is an Owner: they can change everything, including other accounts and the keys.")}</p>
          <AccountFields a={f.owner} set={(owner) => setF({ ...f, owner })} min={min} first />
          <label className="check">
            <input type="checkbox" checked={!!f.second} onChange={(e) => setF({ ...f, second: e.target.checked ? emptyAccount() : null })} />
            {t("Add a second administrator now (recommended: someone who can get in if the first is away, and a second person to approve key ceremonies)")}
          </label>
          {f.second && <AccountFields a={f.second} set={(second) => setF({ ...f, second })} min={min} />}
        </>
      );
      break;
    case 2:
      body = (
        <>
          <label className="field">
            <span className="label">{t("Organization name")}</span>
            <input autoFocus value={org.name} maxLength={100} placeholder={t("Shown on the sign-in page and in the console header")} onChange={(e) => setOrg({ name: e.target.value })} />
          </label>
          <label className="field">
            <span className="label">{t("Region")}</span>
            <select value={org.region} disabled={!!info.region_locked} onChange={(e) => setOrg({ region: e.target.value })}>
              <option value="">{t("Not set")}</option>
              {info.regions.map((r) => (
                <option key={r.code} value={r.code}>
                  {regionLabel(r.code)}
                </option>
              ))}
            </select>
          </label>
          <p className="small muted">{info.region_locked ? t("Fixed by MDM_REGION on the server.") : t("Suggested from this browser's language and region settings.")}</p>
          <label className="field">
            <span className="label">{t("Time zone")}</span>
            <KnownPicker source="time_zone" none={t("Not set")} value={org.time_zone} onChange={(z) => setOrg({ time_zone: z })} />
          </label>
          <label className="field">
            <span className="label">{t("Default language")}</span>
            <select value={org.language} onChange={(e) => setOrg({ language: e.target.value })}>
              {LANGUAGES.map((l) => (
                <option key={l.tag} value={l.tag} lang={l.tag}>
                  {l.name}
                </option>
              ))}
            </select>
          </label>
        </>
      );
      break;
    case 3:
      body = (
        <>
          <p className="muted">{t("These go into the default policies, which devices get when they enroll without a group. All of it is optional, and you can change it later in the policies.")}</p>
          <label className="check">
            <input type="checkbox" checked={da.admin} onChange={(e) => setDa({ admin: e.target.checked })} />
            {t("Make a local administrator on every device")}
          </label>
          <p className="small muted">{t("On Windows, Linux and FreeBSD. Each device makes its own password, keeps it in the credential vault and replaces it regularly.")}</p>
          {da.admin && (
            <>
              <label className="field">
                <span className="label">{t("Account name")}</span>
                <input value={deviceAdminName(f, reserved)} maxLength={20} spellCheck={false} autoComplete="off" onChange={(e) => setDa({ name: e.target.value.toLowerCase() })} />
              </label>
              {da.name !== null && (
                <button type="button" className="link" onClick={() => setDa({ name: null })}>
                  {t("Use the organization's name again")}
                </button>
              )}
            </>
          )}
          <label className="check">
            <input type="checkbox" checked={da.admin && da.disable_builtin} disabled={!da.admin} onChange={(e) => setDa({ disable_builtin: e.target.checked })} />
            {t("Disable the built-in Windows Administrator")}
          </label>
          <p className="small muted">{t("Only once the new administrator's password is in the vault and it works.")}</p>
          <label className="check">
            <input type="checkbox" checked={da.signin} onChange={(e) => setDa({ signin: e.target.checked })} />
            {t("Let people sign in with their MyDM username")}
          </label>
          <p className="small muted">{t("On Windows and Linux, for the people you add under Device users. Console accounts such as yours can't sign in on devices.")}</p>
        </>
      );
      break;
    case 4:
      body = (
        <>
          <label className="check">
            <input type="checkbox" checked={f.require_second_factor} onChange={(e) => setF({ ...f, require_second_factor: e.target.checked })} />
            {t("Require two-step sign-in for administrators (recommended)")}
          </label>
          <p className="muted">{f.require_second_factor ? t("At their first sign-in each administrator sets up an authenticator app or a security key and gets recovery codes.") : t("Administrators sign in with their password alone until they set up a second step. Only for test servers.")}</p>
        </>
      );
      break;
    case 5:
      body = (
        <>
          <p className="muted">{t("The server added these public app repositories as feeds. Untick the ones you don't need: they are switched off, and you can switch them on again under Settings, App feeds.")}</p>
          {info.staging !== "connected" && <p className="small muted">{t("Staging is not connected (MDM_STAGING), so nothing is downloaded until it is.")}</p>}
          {note && (
            <p className={note.bad ? "error" : "small muted"} role="status">
              {note.text}
            </p>
          )}
          <div className="wizard-list">
            {feeds.map((fd) => (
              <label key={fd.id} className="check">
                <input type="checkbox" checked={!f.feeds_off.includes(fd.id)} onChange={(e) => setF({ ...f, feeds_off: e.target.checked ? f.feeds_off.filter((x) => x !== fd.id) : [...f.feeds_off, fd.id] })} />
                {fd.name}
              </label>
            ))}
            {feeds.length === 0 && <p className="muted">{t("No feeds were added (MDM_DEFAULT_FEEDS=none). Add them later under Settings, App feeds.")}</p>}
          </div>
          {info.proxy_locked ? (
            <p className="small muted">{t("The proxy is fixed by MDM_PROXY on the server.")}</p>
          ) : (
            <>
              <label className="field">
                <span className="label">{t("Proxy (optional)")}</span>
                <input value={f.proxy_url} placeholder={PROXY_EXAMPLE} onChange={(e) => setF({ ...f, proxy_url: e.target.value })} />
              </label>
              <label className="field">
                <span className="label">{t("Bypass the proxy for")}</span>
                <input value={f.no_proxy} placeholder={NO_PROXY_EXAMPLE} onChange={(e) => setF({ ...f, no_proxy: e.target.value })} />
              </label>
              <p className="small muted">{t("Leave the proxy empty if the server reaches the internet directly.")}</p>
            </>
          )}
        </>
      );
      break;
    case 6:
      body = (
        <>
          <p className="muted">{t("Devices are managed in groups. Make an empty group for each platform you will enroll; you can rename them or add more later.")}</p>
          {platforms.map((p) => (
            <label key={p.platform} className="check">
              <input type="checkbox" checked={f.groups.includes(p.platform)} onChange={(e) => setF({ ...f, groups: e.target.checked ? [...f.groups, p.platform] : f.groups.filter((g) => g !== p.platform) })} />
              {p.group}
            </label>
          ))}
        </>
      );
      break;
    case 7:
      body = (
        <>
          <p className="muted">{t("Choose where Windows PCs get Windows updates. You can change it later under Settings, Windows and driver updates.")}</p>
          {UPDATE_SOURCES.map(({ source, title, hint }) => {
            const missing = source === "mydm" && !info.windows_updates?.mydm_available;
            return (
              <div key={source}>
                <label className="check">
                  <input type="radio" name="update-source" checked={wu.source === source} disabled={missing} onChange={() => setWu({ source })} />
                  {title()}
                </label>
                <p className="small muted">{missing ? t("Needs the address devices reach this server at: set MDM_PUBLIC_URL.") : hint()}</p>
              </div>
            );
          })}
          {wu.source === "wsus" && (
            <label className="field">
              <span className="label">{t("Address of your WSUS server")}</span>
              <input autoFocus value={wu.wsus_url} placeholder={WSUS_EXAMPLE} onChange={(e) => setWu({ wsus_url: e.target.value })} />
            </label>
          )}
          <label className="check">
            <input type="checkbox" checked={wu.catalog && !own} disabled={own} onChange={(e) => setWu({ catalog: e.target.checked })} />
            {t("Download Microsoft's Windows update catalog every week (about 700 MB)")}
          </label>
          <p className="small muted">{own ? t("Not used with your own WSUS server") : t("MyDM needs it to list updates for you to approve. The first download starts once a Windows device is enrolled.")}</p>
          <label className="check">
            <input type="checkbox" checked={wu.drivers && !own} disabled={own} onChange={(e) => setWu({ drivers: e.target.checked })} />
            {t("Look up Windows driver updates")}
          </label>
          <p className="small muted">{own ? t("Not used with your own WSUS server") : t("MyDM searches the Microsoft Update Catalog for your PCs' hardware. Drivers install only after you approve them.")}</p>
        </>
      );
      break;
    default:
      body = (
        <>
          <p className="muted">{t("Check what will be saved:")}</p>
          <dl className="kv">
            <dt>{t("Owner")}</dt>
            <dd>{f.owner.username.trim().toLowerCase()}</dd>
            {f.second && (
              <>
                <dt>{t("Second administrator")}</dt>
                <dd>{f.second.username.trim().toLowerCase()}</dd>
              </>
            )}
            <dt>{t("Organization name")}</dt>
            <dd>{org.name.trim() || "—"}</dd>
            <dt>{t("Region")}</dt>
            <dd>{regionLabel(org.region)}</dd>
            <dt>{t("Time zone")}</dt>
            <dd>{org.time_zone || "—"}</dd>
            <dt>{t("Default language")}</dt>
            <dd>{languageLabel}</dd>
            <dt>{t("Local administrator on devices")}</dt>
            <dd>{da.admin ? deviceAdminName(f, reserved) : t("None")}</dd>
            <dt>{t("Built-in Windows Administrator")}</dt>
            <dd>{da.admin && da.disable_builtin ? t("Disabled") : t("Left as it is")}</dd>
            <dt>{t("Sign-in on devices with a MyDM username")}</dt>
            <dd>{da.signin ? t("On") : t("Off")}</dd>
            <dt>{t("Two-step sign-in")}</dt>
            <dd>{f.require_second_factor ? t("Required") : t("Optional")}</dd>
            <dt>{t("App feeds")}</dt>
            <dd>{t("{on} of {all} kept", { on: feeds.length - f.feeds_off.length, all: feeds.length })}</dd>
            {!info.proxy_locked && (
              <>
                <dt>{t("Proxy")}</dt>
                <dd>{f.proxy_url.trim() || t("None: direct")}</dd>
              </>
            )}
            <dt>{t("Device groups")}</dt>
            <dd>{platforms.filter((p) => f.groups.includes(p.platform)).map((p) => p.group).join(", ") || "—"}</dd>
            <dt>{t("Windows updates")}</dt>
            <dd>
              {UPDATE_SOURCES.find((x) => x.source === wu.source)?.title()}
              {wu.source === "wsus" && ` (${wu.wsus_url.trim()})`}
            </dd>
            <dt>{t("Windows update catalog")}</dt>
            <dd>{own ? t("Not used with your own WSUS server") : wu.catalog ? t("Every week") : t("Only when you start it.")}</dd>
            <dt>{t("Driver updates")}</dt>
            <dd>{own ? t("Not used with your own WSUS server") : wu.drivers ? t("On") : t("Off")}</dd>
          </dl>
        </>
      );
  }
  const Icon = STEPS[step].icon;
  return (
    <div className="signin wizard">
      <Brand />
      <ol className="wizard-steps" aria-label={t("Setup steps")}>
        {STEPS.map((s, i) => (
          <li key={i} className={i === step ? "active" : i < step ? "done" : ""} aria-current={i === step ? "step" : undefined}>
            {s.title()}
          </li>
        ))}
      </ol>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void next();
        }}
      >
        <h2>
          <Icon size={20} aria-hidden="true" /> {STEPS[step].title()}
        </h2>
        {body}
        <button className="primary" disabled={busy || (step === 0 && !info.kek)}>
          {step === STEPS.length - 1 ? t("Set up this server") : t("Next")}
        </button>
        {step > 0 && (
          <button type="button" onClick={() => setStep(step - 1)}>
            {t("Back")}
          </button>
        )}
        {err && <p className="error">{err}</p>}
      </form>
    </div>
  );
}
