// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// App updates: feeds (Chocolatey/NuGet, winget, apt repositories), tracked apps, versions in quarantine, approval and
// rollout per group (PLAN.md, "Upstream updates: quarantine, then automatic or manual approval").
import { DurationInput, formatDuration } from "./duration";
import { Fragment, useEffect, useRef, useState } from "react";
import { ArrowDown, ArrowUp, Ban, ChevronDown, ChevronRight, ClipboardList, CircleAlert, FileCode2, Gavel, Trash2, Hourglass, ListFilter, Plus, RefreshCw, Rss, Save, Send, ShieldCheck, Undo2, Users, Zap } from "lucide-react";
import { api } from "./api";
import { AppIcon } from "./appIcon";
import { ruleName, ruleOf } from "./approvalFollow";
import { type InstalledVersion, OnDevices } from "./onDevices";
import { unconfirmed, type AppChoices } from "./appChoices";
import { canLeave, ModeChoice } from "./policyAppRow";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Empty, InnerLink, Note, ObjLink, PlatformIcon, platformLabel, Section, Status } from "./ui";
import { fmtDate, fmtDateTime, fmtNumber, t, tj, tn } from "./i18n";
import { formChanges } from "./changes";
import { ReleaseNotes } from "./releaseNotes";
import { SaveBar } from "./saveBar";
import { approvable, AppsMissingNeeds, MissingLine, NeedsSection, useDependencies, type VersionNeeds } from "./appDependencies";
import { Pager } from "./pager";
import { JsonToggle, Paged, usePageSize } from "./readable";
import { pickRows, SelectionBar, type Picked } from "./selection";
import { batches, coveredBy } from "./versionDecision";
import { DecideDialog, newerText } from "./versionDecisionDialog";
import { distinct, stateCounts, upstreamVersions, versionGroups, type VersionGroup } from "./versionGroups";
import { isGuestTools } from "./virtualMachines";
import { KnownMultiPicker } from "./knownPicker";
import { useKeptFilters, useKeptOffset, useLastPage } from "./place";

export interface Feed {
  id: string;
  name: string;
  kind: string;
  url: string;
  has_credential: boolean;
  options?: { proxy?: string; suite?: string; components?: string[]; architecture?: string; trusted?: boolean; package_signatures?: boolean };
  poll_minutes: number;
  trust_dates: boolean;
  enabled: boolean;
  /** Malware scan: what may go to VirusTotal beyond the hash; null = worked out from the feed. */
  visibility?: "public" | "private" | null;
  /** The feed publishes a list staging reads whole (an index or catalog), so it can be refreshed. */
  refreshable?: boolean;
  platform?: string;
  /** Place among the platform's feeds when several have the same app; none for Linux and FreeBSD. */
  order?: number | null;
  /** What staging read of that list, and a refresh queued or running. */
  index?: FeedIndex | null;
}

export interface FeedIndex {
  packages: number;
  refreshed_at?: string | null;
  requested_at?: string | null;
  started_at?: string | null;
  error?: string | null;
  progress?: RefreshProgress | null;
}

export interface RefreshProgress {
  phase: "download" | "store";
  bytes?: number;
  expected?: number;
  files?: number;
  stored?: number;
  total?: number;
}

/** Where a feed's refresh stands: `running` (with a share done, if known), `queued` (asked for,
 * staging hasn't started), else `idle`. */
export function refreshState(i?: FeedIndex | null): { state: "running" | "queued" | "idle"; percent?: number } {
  if (!i) return { state: "idle" };
  if (i.started_at && (!i.refreshed_at || i.started_at > i.refreshed_at)) {
    const p = i.progress;
    if (p?.phase === "store" && p.total) return { state: "running", percent: 50 + Math.round((50 * (p.stored ?? 0)) / p.total) };
    if (p?.expected && p.bytes !== undefined) return { state: "running", percent: Math.min(50, Math.round((50 * p.bytes) / p.expected)) };
    return { state: "running" };
  }
  if (i.requested_at && (!i.refreshed_at || i.requested_at > i.refreshed_at)) return { state: "queued" };
  return { state: "idle" };
}

/** Bytes as KB/MB/GB. */
export function bytesLabel(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

/** A feed's package count and refresh progress, as the feed list shows it. */
function FeedListState({ f }: { f: Feed }) {
  if (!f.refreshable) return <span className="muted small-text">{t("Searched, no list")}</span>;
  const r = refreshState(f.index);
  const p = f.index?.progress;
  return (
    <div className="small-text">
      {f.index?.refreshed_at ? <strong>{tn(f.index.packages, "{n} app", "{n} apps")}</strong> : <span className="muted">{t("Not read yet")}</span>}
      {r.state === "running" && (
        <div className="refresh-progress">
          <progress max={100} value={r.percent} aria-label={t("Refresh progress")} />
          <span className="muted">
            {p?.phase === "store"
              ? t("Storing {stored} of {total}", { stored: p.stored ?? 0, total: p.total ?? 0 })
              : t("Downloading {size}", { size: bytesLabel(p?.bytes ?? 0) })}
          </span>
        </div>
      )}
      {r.state === "queued" && <div className="muted">{t("Refresh queued…")}</div>}
      {r.state === "idle" && f.index?.refreshed_at && <div className="muted">{t("Read {when}", { when: when(f.index.refreshed_at) })}</div>}
      {f.index?.error && <div className="bad-text">{f.index.error}</div>}
    </div>
  );
}

export interface Source {
  id: string;
  feed_id: string;
  feed_name: string;
  feed_kind: string;
  package_id: string;
  app_id: string;
  name: string;
  description?: string | null;
  icon_sha256?: string | null;
  sync_details: boolean;
  /** The rule in force: the app's own, or the setting `updates.approval`. */
  approval: string;
  /** It follows the setting: a change there reaches it. */
  approval_follows?: boolean;
  history_min_approvals: number;
  quarantine_days: number;
  min_watch_hours: number;
  include_prerelease: boolean;
  prefs: Record<string, unknown>;
  halted_reason?: string;
  last_poll_at?: string;
  last_error?: string;
  approved_version?: string;
  /** Its versions are a zip file or a single program, without an installer. */
  portable?: boolean;
  /** The version in use is an MSIX package: like a portable app, it can only be added to install. */
  msix?: boolean;
  /** The newest waiting version can't be downloaded from the feed: why (staging tries again every hour). */
  download_error?: string | null;
  pending: number;
  /** Approved versions the nightly cleanup keeps besides the current one; null = server setting. */
  keep_previous_approved?: number | null;
  /** Malware scan mode for this app; null = the setting scan.mode. */
  scan_mode?: "off" | "warn" | "block" | null;
  /** How many things its current version needs that aren't tracked and approved. */
  dependencies_missing?: number;
}

interface Upstream {
  version: string;
  status: string;
  status_reason?: string;
  published_at?: string;
  first_seen_at: string;
  ready_at?: string;
  baseline: boolean;
  listed: boolean;
  review: string[];
  convert_error?: string;
  resolved?: { script?: string; dropped?: string[]; installer?: { url?: string; embedded?: string; nested?: string; installer_type?: string; checksum?: { algorithm: string }; archive?: ArchivePlan }; signer?: Signer };
  setting?: Record<string, unknown>;
  approved_by?: string;
  approval_rule?: string;
  /** Newest malware scan result per scanner. */
  scans?: ScanResult[];
}

/** Who signed the installer as downloaded; absent = not known. */
export interface Signer {
  state: string;
  name?: string;
  issuer?: string;
  reason?: string;
}

/** The signer in one line; nothing where it isn't known. */
export function signerLine(s?: Signer): string | undefined {
  if (s?.state === "signed") return t("Signed by {name} (certificate from {issuer})", { name: s.name, issuer: s.issuer });
  if (s?.state === "unsigned") return t("Installer is not signed");
  if (s?.state === "unverified") return t("Signature could not be verified: {reason}", { reason: s.reason });
  return undefined;
}

/** A zip file or single program, as staging read it. */
export interface ArchivePlan {
  kind: "zip" | "program";
  root?: string | null;
  commands?: { path: string; name: string }[];
  shortcuts?: { path: string; name: string; args?: string }[];
  programs?: { path: string; signer?: string | null }[];
}

export interface ScanResult {
  scanner: string;
  verdict: "clean" | "detected" | "unknown" | "error" | "pending";
  names: string[];
  detections?: number | null;
  engines?: number | null;
  signature_version?: string | null;
  report_url?: string | null;
  detail?: string | null;
  scanned_at: string;
}

const SCANNER: Record<string, string> = { clamav: "ClamAV", virustotal: "VirusTotal" }; // i18n-ignore

/** One line per scanner: verdict, what was found, and the VirusTotal report. */
export function scanLine(r: Omit<ScanResult, "scanned_at">): string {
  const who = SCANNER[r.scanner] ?? r.scanner;
  const verdict =
    r.verdict === "clean"
      ? t("clean")
      : r.verdict === "detected"
        ? t("detected: {names}", { names: r.names.join(", ") || "?" })
        : r.verdict === "unknown"
          ? t("not known to the scanner")
          : r.verdict === "pending"
            ? t("waiting for a result")
            : t("scan failed");
  const engines = r.scanner === "virustotal" && r.engines ? ` (${r.detections ?? 0}/${r.engines})` : "";
  return `${who}: ${verdict}${engines}`;
}

interface GroupState {
  group_id: string;
  group_name: string;
  policy_id: string;
  policy_version: number;
  current_version?: string;
  target_version?: string;
  rollout: string;
  extra_days: number;
  pinned_version?: string;
  update_available: boolean;
}

interface Rollout {
  group_id: string;
  version: string;
  policy_version: number;
  rolled_by: string;
  rolled_at: string;
}

const KINDS: [string, string, string][] = [
  ["nuget_v2", t("Chocolatey or NuGet v2 feed"), "https://community.chocolatey.org/api/v2/"],
  ["nuget_v3", t("NuGet v3 feed (index.json)"), "https://pkgs.dev.azure.com/<org>/_packaging/<feed>/nuget/v3/index.json"],
  ["winget_github", t("winget community repository"), "https://github.com/microsoft/winget-pkgs"],
  ["winget_rest", t("Private winget REST source"), "https://winget.example.com/api/"],
  ["apt", t("apt repository (Debian, Ubuntu, vendor)"), "https://deb.debian.org/debian"],
  ["rpm", t("RPM repository (yum/dnf: Rocky, RHEL, Fedora, EPEL)"), "https://dl.rockylinux.org/pub/rocky/9/AppStream/x86_64/os/"],
  ["alpine", t("Alpine repository (apk)"), "https://dl-cdn.alpinelinux.org/alpine/v3.23/main"],
  ["freebsd", t("FreeBSD repository (pkg)"), "https://pkg.freebsd.org/${ABI}/quarterly"],
  ["fdroid", t("F-Droid repository (Android apps)"), "https://f-droid.org/repo"],
  ["helm", t("Helm chart repository (Kubernetes apps)"), "https://charts.gitlab.io"],
];

/** A ready-made feed (`GET /api/v1/app-feeds/presets`), its signing keys filled in. */
interface Preset {
  id: string;
  category: string;
  name: string;
  kind: string;
  url: string;
  description: string;
  options: { suite?: string; components?: string[]; architecture?: string; signed_by?: string; trusted?: boolean; package_signatures?: boolean; fingerprint?: string; index?: string; abi?: string; fingerprints?: string[] };
  fingerprints: string[];
}

/** f-droid.org's repository signing key, as F-Droid publishes it (f-droid.org/docs, the F-Droid client). */
export const FDROID_FINGERPRINT = "43238D512C1E5EB2D6569F4A3AFBF5523418B82E0A3ED1552770ABB9A9C9CCAB";

/** Whether a version's policy value is a zip file or a single program (it has no installer). */
export const isArchive = (value?: Record<string, unknown>) => typeof value?.folder === "string" && typeof value?.kind === "string";

/** Whether a version's policy value is an MSIX package's (docs/design/msix-apps.md). */
export const isMsix = (value?: Record<string, unknown>) => typeof value?.package_family_name === "string";

/** The setting type a tracked app's versions go into policies as. */
export const settingTypeOf = (kind: string, value?: Record<string, unknown>) =>
  isArchive(value) ? "windows.archive_app@1" : isMsix(value) ? "windows.msix_app@1" : ({ fdroid: "android.applications@1", alpine: "linux.apk_package@1", freebsd: "freebsd.pkg_package@1", helm: "linux.helm_release@1", oci: "linux.container_update@1" })[kind] ?? "desktop.applications@1"; // i18n-ignore

/** The platform a feed's packages are for. */
export const feedPlatform = (kind: string) => ({ fdroid: "android", freebsd: "freebsd", alpine: "linux", apt: "linux", yum: "linux", rpm: "linux", helm: "linux" })[kind] ?? "windows"; // i18n-ignore

/** Feeds whose packages only go into policies to install: no app store and no upgrade-only setting. */
export const installOnlyKind = (kind?: string) => kind === "alpine" || kind === "freebsd";
/** Apps that only `mode: install` takes (`app_discovery::check_mode`): Alpine and FreeBSD packages, zip files, single programs and MSIX packages. */
/** A waiting version whose package never downloaded: the feed's link fails (TechPowerUp.GPU-Z 2.72.0 answered 404). */
export const broken = (v: { status: string; convert_error?: string; setting?: unknown }) =>
  !!v.convert_error && !v.setting && ["quarantined", "ready", "needs_review"].includes(v.status);
export const installOnlySource = (src?: Pick<Source, "feed_kind" | "portable" | "msix">) => installOnlyKind(src?.feed_kind) || !!src?.portable || !!src?.msix;

/** The release and processor a new FreeBSD feed starts with. */
export const FREEBSD_ABI = "FreeBSD:14:amd64"; // i18n-ignore

/** SHA-256 of the key that signs pkg.freebsd.org, as FreeBSD ships it in /usr/share/keys/pkg/trusted. */
export const FREEBSD_FINGERPRINT = "b0170035af3acc5f3f3ae1859dc717101b4e6c1d0a794ad554928ca0cbb2f438";

/** Android ABIs a tracked F-Droid app may prefer, in the default order. */
const ABIS = ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"];

export const kindLabel = (k: string) => KINDS.find((x) => x[0] === k)?.[1] ?? k;

function when(t?: string) {
  return fmtDateTime(t);
}

const STATUS_LABEL: Record<string, string> = {
  quarantined: t("In quarantine"),
  ready: t("Ready for approval"),
  approved: t("Approved"),
  rejected: t("Rejected"),
  withdrawn: t("Withdrawn upstream"),
  needs_review: t("Needs review"),
};

/** Which feed goes first when several of one platform have the same app. Saved at once, like Pause. */
function FeedOrder({ feeds, reload, onMsg }: { feeds: Feed[]; reload: () => void; onMsg: (m: Flash) => void }) {
  const [busy, setBusy] = useState(false);
  const save = async (platform: string, ids: string[]) => {
    setBusy(true);
    try {
      await api.put("/app-feeds/order", { platform, feeds: ids });
      reload();
    } catch (e) {
      onMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const lists = ["windows", "android"]
    .map((p) => ({ platform: p, list: feeds.filter((f) => f.platform === p && f.order).sort((a, b) => a.order! - b.order!) }))
    .filter((x) => x.list.length > 1);
  if (!lists.length) return null;
  const swap = (l: Feed[], i: number) => l.map((f, n) => (n === i ? l[i + 1] : n === i + 1 ? l[i] : f).id);
  return (
    <fieldset>
      <legend>{t("Order of feeds")}</legend>
      <p className="hint">{t("When several feeds surely have the same app, MyDM suggests the package of the feed that comes first. Apps you track already stay with their feed.")}</p>
      {lists.map(({ platform, list }) => (
        <div key={platform}>
          <strong>{platformLabel(platform)}</strong>
          <ol>
            {list.map((f, i) => (
              <li key={f.id}>
                <span className="row">
                  <button className="icon-only" disabled={busy || i === 0} aria-label={t("Move {name} up", { name: f.name })} onClick={() => save(platform, swap(list, i - 1))}>
                    <ArrowUp size={16} aria-hidden="true" />
                  </button>
                  <button className="icon-only" disabled={busy || i === list.length - 1} aria-label={t("Move {name} down", { name: f.name })} onClick={() => save(platform, swap(list, i))}>
                    <ArrowDown size={16} aria-hidden="true" />
                  </button>
                  <span>{f.name}</span>
                  {!f.enabled && <span className="muted">{t("Paused")}</span>}
                </span>
              </li>
            ))}
          </ol>
        </div>
      ))}
    </fieldset>
  );
}

/** Settings > App feeds: where apps and their new versions come from, each with how many apps it
 * provides and a Refresh that reads its list again in the background. */
export function Feeds({ feeds, reload, go }: { feeds: Feed[] | null; reload: () => void; go?: (r: string) => void }) {
  const [form, setForm] = useState({ name: t("Chocolatey community"), kind: "nuget_v2", url: KINDS[0][2], credential: "", poll_minutes: 360, proxy: "" });
  const [apt, setApt] = useState({ suite: "bookworm", components: "main", architecture: "amd64", signed_by: "", trusted: false });
  const [rpm, setRpm] = useState({ architecture: "x86_64", signed_by: "", trusted: false, package_signatures: false });
  const [alpine, setAlpine] = useState({ architecture: "x86_64", signed_by: "", trusted: false, index: "v2" });
  const [freebsd, setFreebsd] = useState({ abi: FREEBSD_ABI, fingerprints: FREEBSD_FINGERPRINT, signed_by: "", trusted: false });
  const [fingerprint, setFingerprint] = useState(FDROID_FINGERPRINT);
  const [msg, setMsg] = useState<Flash>(null);
  const [presets] = useLoad<Preset[]>("/app-feeds/presets");
  const [preset, setPreset] = useState<Preset | null>(null);
  const applyPreset = (id: string) => {
    const p = presets?.find((x) => x.id === id) ?? null;
    setPreset(p);
    if (!p) return;
    const o = p.options;
    setForm({ ...form, kind: p.kind, url: p.url, name: p.name });
    if (p.kind === "apt")
      setApt({ suite: o.suite ?? "", components: (o.components ?? []).join(" "), architecture: o.architecture ?? "amd64", signed_by: o.signed_by ?? "", trusted: !!o.trusted });
    if (p.kind === "rpm")
      setRpm({ architecture: o.architecture ?? "x86_64", signed_by: o.signed_by ?? "", trusted: !!o.trusted, package_signatures: !!o.package_signatures });
    if (p.kind === "alpine") setAlpine({ architecture: o.architecture ?? "x86_64", signed_by: o.signed_by ?? "", trusted: !!o.trusted, index: o.index ?? "v2" });
    if (p.kind === "freebsd")
      setFreebsd({ abi: o.abi ?? FREEBSD_ABI, fingerprints: (o.fingerprints ?? []).join("\n"), signed_by: o.signed_by ?? "", trusted: !!o.trusted });
    if (p.kind === "fdroid" && o.fingerprint) setFingerprint(o.fingerprint);
  };
  const add = async () => {
    try {
      const { proxy, ...rest } = form;
      const options: Record<string, unknown> = proxy ? { proxy } : {};
      if (form.kind === "apt") {
        Object.assign(options, {
          suite: apt.suite.trim(),
          components: apt.components.split(/[\s,]+/).filter(Boolean),
          architecture: apt.architecture.trim() || "amd64",
          signed_by: apt.signed_by.trim() || undefined,
          trusted: apt.trusted || undefined,
        });
      }
      if (form.kind === "rpm") {
        Object.assign(options, {
          architecture: rpm.architecture.trim() || "x86_64",
          signed_by: rpm.signed_by.trim() || undefined,
          trusted: rpm.trusted || undefined,
          package_signatures: rpm.package_signatures || undefined,
        });
      }
      if (form.kind === "alpine") {
        Object.assign(options, {
          architecture: alpine.architecture.trim() || "x86_64",
          signed_by: alpine.signed_by.trim() || undefined,
          trusted: alpine.trusted || undefined,
          index: alpine.index === "v3" ? "v3" : undefined,
        });
      }
      if (form.kind === "freebsd") {
        const prints = freebsd.fingerprints.split(/[\s,]+/).filter(Boolean);
        Object.assign(options, {
          abi: freebsd.abi.trim() || FREEBSD_ABI,
          fingerprints: prints.length ? prints : undefined,
          signed_by: freebsd.signed_by.trim() || undefined,
          trusted: freebsd.trusted || undefined,
        });
      }
      if (form.kind === "fdroid") options.fingerprint = fingerprint.trim();
      // A preset is a public repository (the malware scan may send its files).
      await api.post("/app-feeds", { ...rest, credential: form.credential || undefined, options: Object.keys(options).length ? options : undefined, visibility: preset && !form.credential ? "public" : undefined });
      setMsg(t("Feed {name} added.", { name: form.name }));
      setForm({ ...form, credential: "" });
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const visibility = async (f: Feed, v: string) => {
    try {
      await api.patch(`/app-feeds/${f.id}`, { visibility: v });
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const busy = feeds?.some((f) => refreshState(f.index).state !== "idle") ?? false;
  // While a refresh is queued or running, ask again every 2 seconds.
  useEffect(() => {
    if (!busy) return;
    const timer = setInterval(reload, 2000);
    return () => clearInterval(timer);
  }, [busy, reload]);
  const refresh = async (f: Feed) => {
    try {
      await api.post(`/app-feeds/${f.id}/refresh`);
      setMsg(t("Refreshing {name} in the background.", { name: f.name }));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const toggle = async (f: Feed) => {
    try {
      await api.patch(`/app-feeds/${f.id}`, { enabled: !f.enabled });
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section
      title={t("App feeds")}
      icon={Rss}
      actions={
        go && (
          <button onClick={() => go("apps/add")}>
            <Plus size={16} aria-hidden="true" /> {t("Add apps from feeds")}
          </button>
        )
      }
    >
      <p className="hint">
        {t("Where apps and their new versions come from. Only the staging service talks to feeds; devices never see Chocolatey or winget. Refresh reads a feed's list again in the background; its apps then show under Apps, Add apps. Credentials are encrypted and never shown again.")}
      </p>
      {feeds && feeds.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Feed")}</th>
              <th>{t("Type")}</th>
              <th>{t("Address")}</th>
              <th>{t("Apps")}</th>
              <th>{t("Checked every")}</th>
              <th>{t("Malware scan")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {feeds.map((f) => (
              <tr key={f.id}>
                <td>
                  <strong>{f.name}</strong>
                  {f.has_credential && <div className="muted small-text">{t("with credential")}</div>}
                </td>
                <td>{kindLabel(f.kind)}</td>
                <td className="mono small-text feed-address">
                  {f.url}
                  {f.kind === "apt" && f.options?.suite && (
                    <div className="muted">
                      {f.options.suite} {(f.options.components ?? []).join(" ")} {f.options.architecture ?? "amd64"}
                      {f.options.trusted ? ` · ${t("unsigned (trusted)")}` : ""}
                    </div>
                  )}
                  {(f.kind === "rpm" || f.kind === "alpine") && (
                    <div className="muted">
                      {f.options?.architecture ?? "x86_64"}
                      {f.options?.package_signatures ? ` · ${t("package signatures checked")}` : ""}
                      {f.options?.trusted ? ` · ${t("unsigned (trusted)")}` : ""}
                    </div>
                  )}
                  {typeof f.options?.proxy === "string" && <div className="muted">{t("Proxy: {proxy}", { proxy: f.options.proxy })}</div>}
                </td>
                <td>
                  <FeedListState f={f} />
                </td>
                <td>{f.poll_minutes >= 60 ? `${Math.round(f.poll_minutes / 60)} h` : `${f.poll_minutes} min`}</td>
                <td>
                  <select
                    className="cell-select"
                    aria-label={t("What the malware scan may send VirusTotal")}
                    title={t("What the malware scan may send VirusTotal: private feeds only ever send a file's hash")}
                    value={f.visibility ?? "auto"}
                    onChange={(e) => visibility(f, e.target.value)}
                  >
                    <option value="auto">{t("Public or private: worked out")}</option>
                    <option value="public">{t("Public feed")}</option>
                    <option value="private">{t("Private feed")}</option>
                  </select>
                </td>
                <td>
                  <div className="row">
                    {f.refreshable && f.enabled && (
                      <button disabled={refreshState(f.index).state !== "idle"} onClick={() => refresh(f)}>
                        <RefreshCw size={16} aria-hidden="true" /> {t("Refresh")}
                      </button>
                    )}
                    <button onClick={() => toggle(f)}>{f.enabled ? t("Pause") : t("Resume")}</button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {feeds && <FeedOrder feeds={feeds} reload={reload} onMsg={setMsg} />}
      {presets && presets.length > 0 && (
        <>
          <label className="field">
            <span className="label">{t("Start from a preset")}</span>
            <select value={preset?.id ?? ""} onChange={(e) => applyPreset(e.target.value)}>
              <option value="">{t("None: fill in the fields below")}</option>
              {[...new Set(presets.map((p) => p.category))].map((c) => (
                <optgroup key={c} label={c}>
                  {presets
                    .filter((p) => p.category === c)
                    .map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                </optgroup>
              ))}
            </select>
          </label>
          {preset && (
            <p className="hint">
              {preset.description}
              {preset.fingerprints.length > 0 && (
                <>
                  {" "}
                  {t("Signing key fingerprints: {list}", { list: preset.fingerprints.join(", ") })}
                </>
              )}
            </p>
          )}
        </>
      )}
      <div className="row">
        <label className="field">
          <span className="label">{t("Type")}</span>
          <select
            value={form.kind}
            onChange={(e) => {
              const k = KINDS.find((x) => x[0] === e.target.value)!;
              setForm({ ...form, kind: k[0], url: k[2], name: k[0] === "winget_github" ? t("winget community") : k[0] === "apt" ? t("Debian") : k[0] === "rpm" ? "Rocky Linux AppStream" : k[0] === "alpine" ? "Alpine main" : k[0] === "freebsd" ? "FreeBSD 14" : k[0] === "fdroid" ? "F-Droid" : form.name }); // i18n-ignore
            }}
          >
            {KINDS.map(([k, label]) => (
              <option key={k} value={k}>
                {label}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="label">{t("Name")}</span>
          <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
        </label>
      </div>
      <label className="field">
        <span className="label">{t("Address")}</span>
        <input value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} />
      </label>
      {form.kind === "apt" && (
        <>
          <p className="hint">
            {t("As a sources.list line names it: deb {url} {suite} {components}. For a flat repository (deb {url} ./) give ./ as the suite and no components. Only https:// addresses.", {
              url: form.url || "https://…",
              suite: apt.suite || "…",
              components: apt.components || "…",
            })}
          </p>
          <div className="row">
            <label className="field">
              <span className="label">{t("Suite")}</span>
              <input value={apt.suite} placeholder="bookworm, noble, stable, ./" onChange={(e) => setApt({ ...apt, suite: e.target.value })} /> {/* i18n-ignore */}
            </label>
            <label className="field">
              <span className="label">{t("Components")}</span>
              <input value={apt.components} placeholder="main contrib" onChange={(e) => setApt({ ...apt, components: e.target.value })} /> {/* i18n-ignore */}
            </label>
            <label className="field">
              <span className="label">{t("Architecture")}</span>
              <input value={apt.architecture} placeholder="amd64" onChange={(e) => setApt({ ...apt, architecture: e.target.value })} /> {/* i18n-ignore */}
            </label>
          </div>
          <label className="field">
            <span className="label">{t("Repository signing key")}</span>
            <textarea
              rows={5}
              className="mono"
              value={apt.signed_by}
              placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----" /* i18n-ignore */
              onChange={(e) => setApt({ ...apt, signed_by: e.target.value })}
            />
          </label>
          <p className="hint">{t("The repository's public key, armored (its .asc file, or gpg --armor --export). Staging reads the index only when its Release file carries a valid signature from this key, and checks every package against the SHA-256 the index gives.")}</p>
          <label className="check">
            <input type="checkbox" checked={apt.trusted} onChange={(e) => setApt({ ...apt, trusted: e.target.checked })} />{" "}
            {t("Unsigned repository: read it without a signature (every version then needs review)")}
          </label>
        </>
      )}
      {form.kind === "rpm" && (
        <>
          <p className="hint">{t("The repository's baseurl as its .repo file names it: the folder that holds repodata/. Only https:// addresses.")}</p>
          <label className="field">
            <span className="label">{t("Architecture")}</span>
            <input value={rpm.architecture} placeholder="x86_64" onChange={(e) => setRpm({ ...rpm, architecture: e.target.value })} /> {/* i18n-ignore */}
          </label>
          <label className="field">
            <span className="label">{t("Repository signing key")}</span>
            <textarea
              rows={5}
              className="mono"
              value={rpm.signed_by}
              placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----" /* i18n-ignore */
              onChange={(e) => setRpm({ ...rpm, signed_by: e.target.value })}
            />
          </label>
          <p className="hint">{t("The repository's public key, armored (its gpgkey file, as in /etc/pki/rpm-gpg). Staging reads the package list only when repodata/repomd.xml carries a valid signature from this key (repomd.xml.asc), and checks every package against the SHA-256 the list gives. Repositories that sign only their packages need the box below.")}</p>
          <label className="check">
            <input
              type="checkbox"
              checked={rpm.package_signatures}
              onChange={(e) => setRpm({ ...rpm, package_signatures: e.target.checked })}
            />{" "}
            {t("Check each package's signature instead: repomd.xml may be unsigned, every downloaded package must be signed by this key")}
          </label>
          <label className="check">
            <input type="checkbox" checked={rpm.trusted} onChange={(e) => setRpm({ ...rpm, trusted: e.target.checked })} />{" "}
            {t("Unsigned repository: read it without a signature (every version then needs review)")}
          </label>
        </>
      )}
      {form.kind === "alpine" && (
        <>
          <p className="hint">{t("As a line of /etc/apk/repositories names it: the repository folder above the architecture folders, or the address of a packages.adb index itself. Only https:// addresses.")}</p>
          <div className="row">
            <label className="field">
              <span className="label">{t("Architecture")}</span>
              <input value={alpine.architecture} placeholder="x86_64" onChange={(e) => setAlpine({ ...alpine, architecture: e.target.value })} /> {/* i18n-ignore */}
            </label>
            <label className="field">
              <span className="label">{t("Index format")}</span>
              <select value={alpine.index} onChange={(e) => setAlpine({ ...alpine, index: e.target.value })}>
                <option value="v2">{t("APKINDEX.tar.gz (every Alpine release)")}</option>
                <option value="v3">{t("packages.adb (apk-tools 3)")}</option>
              </select>
            </label>
          </div>
          <label className="field">
            <span className="label">{t("Repository signing keys")}</span>
            <textarea
              rows={5}
              className="mono"
              value={alpine.signed_by}
              placeholder="-----BEGIN PUBLIC KEY-----" /* i18n-ignore */
              onChange={(e) => setAlpine({ ...alpine, signed_by: e.target.value })}
            />
          </label>
          <p className="hint">{t("The repository's public keys, one or more PEM blocks (the .rsa.pub files of /etc/apk/keys). Staging reads the index only when it carries a valid signature from one of them, and checks every package against the index and its own signature. Packages go into policies as linux.apk_package@1 settings.")}</p>
          <label className="check">
            <input type="checkbox" checked={alpine.trusted} onChange={(e) => setAlpine({ ...alpine, trusted: e.target.checked })} />{" "}
            {t("Unsigned repository: read it without a signature (every version then needs review)")}
          </label>
        </>
      )}
      {form.kind === "freebsd" && (
        <>
          <p className="hint">{t("The url of the repository's configuration without pkg+ in front, e.g. from /etc/pkg/FreeBSD.conf; {abi} stands for the release below. Only https:// addresses. Add one feed for each release and processor your devices run.", { abi: "${ABI}" })}</p>
          <label className="field">
            <span className="label">{t("Release and processor (ABI)")}</span>
            <input value={freebsd.abi} placeholder={FREEBSD_ABI} onChange={(e) => setFreebsd({ ...freebsd, abi: e.target.value })} />
          </label>
          <label className="field">
            <span className="label">{t("Fingerprints of the signing keys (SHA-256)")}</span>
            <textarea rows={2} className="mono" value={freebsd.fingerprints} onChange={(e) => setFreebsd({ ...freebsd, fingerprints: e.target.value })} />
          </label>
          <label className="field">
            <span className="label">{t("Repository public key, when it has no fingerprints")}</span>
            <textarea
              rows={4}
              className="mono"
              value={freebsd.signed_by}
              placeholder="-----BEGIN PUBLIC KEY-----" /* i18n-ignore */
              onChange={(e) => setFreebsd({ ...freebsd, signed_by: e.target.value })}
            />
          </label>
          <p className="hint">{t("Filled in for pkg.freebsd.org. A repository of your own has one of the two: signature_type fingerprints (the fingerprint line of its file in trusted/) or pubkey (the key file). Staging reads the catalogue only when it is signed by one of these keys, and checks every package against the checksum the catalogue gives. Packages go into policies as freebsd.pkg_package@1 settings.")}</p>
          <label className="check">
            <input type="checkbox" checked={freebsd.trusted} onChange={(e) => setFreebsd({ ...freebsd, trusted: e.target.checked })} />{" "}
            {t("Unsigned repository: read it without a signature (every version then needs review)")}
          </label>
        </>
      )}
      {form.kind === "fdroid" && (
        <>
          <label className="field">
            <span className="label">{t("Repository key fingerprint (SHA-256)")}</span>
            <input className="mono" value={fingerprint} onChange={(e) => setFingerprint(e.target.value)} />
          </label>
          <p className="hint">
            {t(
              "The SHA-256 fingerprint of the key that signs the repository, as the repository publishes it (filled in for f-droid.org). Staging reads the index only when its entry.jar is signed by this key, and checks every APK against the SHA-256 and the signing certificate the index gives. Apps then go into policies as android.applications@1 settings.",
            )}
          </p>
        </>
      )}
      <div className="row">
        <label className="field">
          <span className="label">{t("API key or token (optional)")}</span>
          <input type="password" autoComplete="off" value={form.credential} onChange={(e) => setForm({ ...form, credential: e.target.value })} />
        </label>
        <label className="field">
          <span className="label">{t("Proxy")}</span>
          <input value={form.proxy} placeholder={t("default (staging's MDM_PROXY), none, or http://proxy:3128")} onChange={(e) => setForm({ ...form, proxy: e.target.value.trim() })} />
        </label>
        <label className="field">
          <span className="label">{t("Check every")}</span>
          <DurationInput base="minutes" min={15} max={10080} value={form.poll_minutes} aria-label={t("Check every")} onChange={(v) => setForm({ ...form, poll_minutes: v ?? 15 })} />
        </label>
      </div>
      <button className="primary" onClick={add} disabled={!form.name.trim() || !form.url.trim()}>
        <Plus size={16} aria-hidden="true" /> {t("Add feed")}
      </button>
      <Msg msg={msg} />
    </Section>
  );
}

/** Apps > Catalog, "Rollout paused": the apps that no group moves to by itself, and why. */
export function PausedRollouts({ sources }: { sources: Source[] | null }) {
  const halted = sources?.filter((s) => s.halted_reason) ?? [];
  return (
    <Section title={t("Rollouts halted")} icon={CircleAlert}>
      {sources && halted.length === 0 && <Empty icon={ShieldCheck}>{t("No rollout is paused.")}</Empty>}
      {halted.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("App")}</th>
              <th>{t("Reason")}</th>
            </tr>
          </thead>
          <tbody>
            {halted.map((s) => (
              <tr key={s.id}>
                <td>
                  <InnerLink href={`#/app/${s.app_id}`}>{s.name}</InnerLink>
                </td>
                <td>{s.halted_reason}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}

/** Apps > Catalog, "Waiting for approval": the versions of every tracked app, first those that wait for a
 * decision. Each app's own versions, approval and rollout are on its page. */
export function WaitingVersions({ onChanged }: { onChanged: () => void }) {
  const [feeds] = useLoad<Feed[]>("/app-feeds");
  const [sources, err, reload] = useLoad<Source[]>("/app-updates/sources");
  const changed = () => {
    reload();
    onChanged();
  };
  return (
    <>
      {err && <Note tone="bad">{err}</Note>}
      <p className="hint">
        {t("New versions wait out a quarantine after their upstream release, while staging keeps checking that the feed still offers them. Then they are approved automatically or by you, and each device group moves to them automatically or when you roll them out. Open an app in the catalog for its own versions, rules and rollout.")}
      </p>
      <AppsMissingNeeds sources={sources} />
      <VersionList sources={sources} feeds={feeds} onChanged={changed} />
    </>
  );
}

/** Track a package by its ID, for feeds that can only be searched (NuGet v3, winget REST) or a
 * package the lists don't show. */
export function TrackById({ feeds, go }: { feeds: Feed[] | null; go: (r: string) => void }) {
  const [form, setForm] = useState({ feed_id: "", package_id: "", name: "", approval: "", quarantine_days: 7, track_dependencies: true });
  const [msg, setMsg] = useState<Flash>(null);
  const enabled = feeds?.filter((f) => f.enabled) ?? [];
  if (!enabled.length) return null;
  const track = async () => {
    try {
      const s = await api.post<Source>("/app-updates/sources", {
        ...form,
        feed_id: form.feed_id || enabled[0].id,
        // It follows the setting (updates.approval) unless one is picked.
        approval: form.approval || undefined,
        name: form.name || undefined,
      });
      go(`app/${s.app_id}`);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section title={t("Add by package ID")} icon={Plus}>
      <p className="hint">{t("For feeds that can only be searched, or a package you know the ID of. The newest version is fetched on the next feed check.")}</p>
      <div className="row">
        <label className="field">
          <span className="label">{t("Feed")}</span>
          <select value={form.feed_id || enabled[0].id} onChange={(e) => setForm({ ...form, feed_id: e.target.value })}>
            {enabled.map((f) => (
              <option key={f.id} value={f.id}>
                {f.name}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="label">{t("Package ID")}</span>
          <input value={form.package_id} placeholder={t("7zip.install or 7zip.7zip")} onChange={(e) => setForm({ ...form, package_id: e.target.value })} />
        </label>
        <label className="field">
          <span className="label">{t("Name in the console")}</span>
          <input value={form.name} placeholder={t("7-Zip")} onChange={(e) => setForm({ ...form, name: e.target.value })} />
        </label>
      </div>
      <div className="row">
        <label className="field">
          <span className="label">{t("Approval of new versions")}</span>
          <select value={form.approval} onChange={(e) => setForm({ ...form, approval: e.target.value })}>
            <option value="">{t("Server setting")}</option>
            <option value="manual">{t("Manual: wait for an admin after the quarantine")}</option>
            <option value="automatic">{t("Automatic: approve when the quarantine ends")}</option>
            <option value="after_history">{t("Automatic once I have approved 3 versions and none was rejected or pulled")}</option>
          </select>
        </label>
        <label className="field">
          <span className="label">{t("Quarantine (after release)")}</span>
          <DurationInput base="days" min={0} max={90} value={form.quarantine_days} aria-label={t("Quarantine after release")} onChange={(v) => setForm({ ...form, quarantine_days: v ?? 0 })} />
        </label>
      </div>
      <label className="check">
        <input type="checkbox" checked={form.track_dependencies} onChange={(e) => setForm({ ...form, track_dependencies: e.target.checked })} /> <span>{t("Also track what it needs")}</span>
      </label>
      <button className="primary" onClick={track} disabled={!form.package_id.trim()}>
        <Plus size={16} aria-hidden="true" /> {t("Add to tracked apps")}
      </button>
      <Msg msg={msg} />
    </Section>
  );
}

function VersionRow({ sid, v, needs, onDone, kind }: { sid: string; v: Upstream; needs?: VersionNeeds; onDone: (m: Flash) => void; kind: string }) {
  const [script, setScript] = useState(false);
  const together = approvable(needs);
  const decide = async (what: "approve" | "reject", withNeeds = false) => {
    const early = what === "approve" && (v.status !== "ready" || (withNeeds && together.some((n) => n.pending_status !== "ready")));
    const reason = early || what === "reject" ? window.prompt(early ? t("Approve before the quarantine ends or despite review notes: why?") : t("Reason for rejecting (optional)")) : "";
    if (reason === null) return;
    try {
      const r = await api.post<{ dependencies_approved?: unknown[]; dependencies_missing?: string[] }>(`/app-updates/sources/${sid}/versions/${encodeURIComponent(v.version)}/${what}`, { reason: reason || undefined, with_dependencies: withNeeds || undefined });
      const also = r.dependencies_approved?.length ?? 0;
      onDone(
        [
          what === "approve" ? t("{version} approved.", { version: v.version }) : t("{version} rejected.", { version: v.version }),
          also > 0 && tn(also, "{n} app it needs was approved with it.", "{n} apps it needs were approved with it."),
          r.dependencies_missing?.length && t("Still missing: {packages}", { packages: r.dependencies_missing.join(", ") }),
        ]
          .filter(Boolean)
          .join(" "),
      );
    } catch (e) {
      onDone(fail(e));
    }
  };
  const open = ["quarantined", "ready", "needs_review"].includes(v.status);
  const detected = v.status === "rejected" && (v.status_reason ?? "").startsWith("malware:");
  const approveAnyway = async () => {
    const reason = window.prompt(t("The malware scan detected {version}. Only an Owner can approve it. Why approve it anyway?", { version: v.version }));
    if (!reason) return;
    try {
      await api.post(`/app-updates/sources/${sid}/versions/${encodeURIComponent(v.version)}/approve`, { reason });
      onDone(t("{version} approved despite the detection.", { version: v.version }));
    } catch (e) {
      onDone(fail(e));
    }
  };
  // Urgent patch: approve now (skipping the rest of the quarantine) and move every group with
  // the app to it now, except groups pinned to a version.
  const urgent = async () => {
    const reason = window.prompt(t("Urgent release of {version}: it is approved now, skipping the rest of its quarantine, and every group with this app moves to it at once (groups pinned to a version stay). Why can't it wait?", { version: v.version }));
    if (!reason || !reason.trim()) return;
    try {
      const r = await api.post<{ moved: unknown[]; skipped_pinned: unknown[] }>(`/app-updates/sources/${sid}/versions/${encodeURIComponent(v.version)}/urgent`, { reason });
      onDone(t("{version} released urgently: {moved} group(s) moved now, {pinned} pinned group(s) left as they are.", { version: v.version, moved: r.moved.length, pinned: r.skipped_pinned.length }));
    } catch (e) {
      onDone(fail(e));
    }
  };
  const rollback = async () => {
    const reason = window.prompt(t("Roll back {version}: every group on it returns to the previous approved version, {version} is rejected and automatic rollout pauses. Why?", { version: v.version }));
    if (reason === null) return;
    try {
      const r = await api.post<{ to?: string | null; moved: unknown[]; stayed: unknown[] }>(`/app-updates/sources/${sid}/versions/${encodeURIComponent(v.version)}/rollback`, { reason: reason || undefined });
      onDone(
        r.to
          ? t("{version} rolled back: {moved} group(s) back on {to}, {stayed} with no earlier version left as they are. Automatic rollout is paused.", { version: v.version, moved: r.moved.length, to: r.to, stayed: r.stayed.length })
          : t("{version} rejected and rollout paused. No earlier approved version: groups on it stay until you roll them to another.", { version: v.version }),
      );
    } catch (e) {
      onDone(fail(e));
    }
  };
  return (
    <>
      <tr>
        <td>
          <strong>{v.version}</strong>
          {v.baseline && <div className="muted small-text">{t("current when tracking began")}</div>}
        </td>
        <td>
          {broken(v) ? (
            <Status value="failed" label={t("Download failing")} />
          ) : (
            <Status value={v.status === "quarantined" ? "pending" : v.status === "needs_review" ? "unsupported" : v.status === "withdrawn" ? "failed" : v.status} label={STATUS_LABEL[v.status] ?? v.status} />
          )}
          {v.status_reason && <div className="small-text muted">{v.status_reason}</div>}
          {v.approval_rule && <div className="small-text muted">{v.approval_rule}</div>}
        </td>
        <td>{when(v.published_at)}</td>
        <td>{when(v.first_seen_at)}</td>
        <td>{v.status === "quarantined" ? when(v.ready_at) : "—"}</td>
        <td>
          {v.review.map((r) => (
            <div key={r} className="small-text bad-text">
              {r}
            </div>
          ))}
          {open && <MissingLine v={needs} />}
          {v.convert_error && <div className="small-text bad-text">{t("Retrying:")} {v.convert_error}</div>}
          {(v.scans ?? []).map((r) => (
            <div key={r.scanner} className={`small-text ${r.verdict === "clean" ? "muted" : "bad-text"}`} title={r.detail ?? undefined}>
              {scanLine(r)}
              {r.report_url && (
                <>
                  {" "}
                  <a href={r.report_url} target="_blank" rel="noreferrer noopener">
                    {t("report")}
                  </a>
                </>
              )}
            </div>
          ))}
          {v.resolved?.dropped && v.resolved.dropped.length > 0 && (
            <div className="small-text muted" title={v.resolved.dropped.join(" · ")}>
              {tn(v.resolved.dropped.length, "{n} script step left out (shims, messages, checks)", "{n} script steps left out (shims, messages, checks)")}
            </div>
          )}
          {signerLine(v.resolved?.signer) && <div className="small-text muted">{signerLine(v.resolved?.signer)}</div>}
          {v.resolved?.installer && (
            <div className="small-text muted">
              {v.resolved.installer.embedded
                ? t("{type} inside the package", { type: v.resolved.installer.installer_type?.toUpperCase() })
                : t("{type} from the vendor", { type: v.resolved.installer.installer_type?.toUpperCase() })}
              {v.resolved.installer.checksum && `, ${v.resolved.installer.checksum.algorithm} checked`}
            </div>
          )}
          {v.resolved?.installer?.archive && <ArchiveLines a={v.resolved.installer.archive} />}
        </td>
        <td className="nowrap">
          {(v.resolved?.script || v.setting) && (
            <button className="icon-only" title={t("Install script and policy value")} onClick={() => setScript(!script)}>
              <FileCode2 size={16} aria-hidden="true" />
            </button>
          )}
          {open && together.length > 0 && (
            <button className="primary" title={t("Also approves {apps}", { apps: together.map((n) => `${n.name} ${n.pending_version}`).join(", ") })} onClick={() => decide("approve", true)}>
              <ShieldCheck size={16} aria-hidden="true" /> {t("Approve with what it needs")}
            </button>
          )}
          {open && (
            <button className={together.length > 0 ? undefined : "primary"} onClick={() => decide("approve")}>
              <ShieldCheck size={16} aria-hidden="true" /> {t("Approve")}
            </button>
          )}
          {(open || v.status === "approved") && v.setting && (
            <button className="danger" title={t("Approve now, skipping the rest of the quarantine, and move every group with this app to this version at once")} onClick={urgent}>
              <Zap size={16} aria-hidden="true" /> {t("Urgent release")}
            </button>
          )}
          {open && <button onClick={() => decide("reject")}>{t("Reject")}</button>}
          {detected && (
            <button className="danger" title={t("Only an Owner can approve a version the malware scan detected")} onClick={approveAnyway}>
              {t("Approve anyway")}
            </button>
          )}
          {v.status === "approved" && (
            <button title={t("Move every group on this version back to the previous approved one, and pause")} onClick={rollback}>
              <Undo2 size={16} aria-hidden="true" /> {t("Roll back")}
            </button>
          )}
        </td>
      </tr>
      {script && (
        <tr>
          <td colSpan={7}>
            {v.setting && (
              <>
                <p className="small-text">
                  {tj("Policy value ({type}):", { type: <span className="mono">{settingTypeOf(kind, v.setting)}</span> })}
                </p>
                <JsonToggle value={v.setting} name="setting" pageKey="appUpdateSetting" />
              </>
            )}
            {v.resolved?.script && (
              <>
                <p className="small-text">{t("Chocolatey install script (read, never run):")}</p>
                <pre>{v.resolved.script}</pre>
              </>
            )}
            {v.resolved?.dropped && v.resolved.dropped.length > 0 && (
              <>
                <p className="small-text">{t("Left out on devices:")}</p>
                <ul className="small-text">
                  {v.resolved.dropped.map((d, i) => (
                    <li key={i} className="mono">
                      {d}
                    </li>
                  ))}
                </ul>
              </>
            )}
          </td>
        </tr>
      )}
    </>
  );
}

/** What an app without an installer puts on a PC: its commands, Start menu entries and who signed its programs. */
function ArchiveLines({ a }: { a: ArchivePlan }) {
  const signer = (path: string) => a.programs?.find((p) => p.path === path)?.signer;
  const signed = (path: string) => {
    const s = signer(path);
    return s ? t("signed by {signer}", { signer: s }) : t("not signed");
  };
  return (
    <>
      {(a.commands ?? []).map((c) => (
        <div key={`c-${c.name}`} className="small-text muted">
          {t("Command {name}", { name: c.name })} ({signed(c.path)})
        </div>
      ))}
      {(a.shortcuts ?? []).map((s) => (
        <div key={`s-${s.name}`} className="small-text muted">
          {t("Start menu entry {name}", { name: s.name })} ({signed(s.path)})
        </div>
      ))}
    </>
  );
}

function GroupRow({ sid, g, approved, onDone }: { sid: string; g: GroupState; approved: string[]; onDone: (m: Flash) => void }) {
  const [rule, setRule] = useState({ rollout: g.rollout, extra_days: g.extra_days, pinned_version: g.pinned_version ?? "" });
  const dirty = rule.rollout !== g.rollout || rule.extra_days !== g.extra_days || rule.pinned_version !== (g.pinned_version ?? "");
  const save = async () => {
    try {
      await api.put(`/app-updates/sources/${sid}/rules/${g.group_id}`, { ...rule, pinned_version: rule.pinned_version || undefined });
      onDone(t("Rule for {group_name} saved.", { group_name: g.group_name }));
    } catch (e) {
      onDone(fail(e));
    }
  };
  const roll = async (version?: string) => {
    try {
      const r = await api.post<{ moved: unknown[] }>(`/app-updates/sources/${sid}/rollout`, { group_ids: [g.group_id], version });
      onDone(r.moved.length
          ? t("{group} moved to {version}.", { group: g.group_name, version: version ?? g.target_version })
          : t("{group} already has it.", { group: g.group_name }));
    } catch (e) {
      onDone(fail(e));
    }
  };
  return (
    <tr>
      <td>
        <strong>
          <ObjLink kind="group" id={g.group_id}>
            {g.group_name}
          </ObjLink>
        </strong>
        <div className="muted small-text">{t("policy version {version}", { version: g.policy_version })}</div>
      </td>
      <td>{g.current_version ?? "—"}</td>
      <td>
        {g.target_version ?? "—"}
        {g.update_available && <Status value="pending" label={t("Update available")} />}
      </td>
      <td>
        <select value={rule.rollout} onChange={(e) => setRule({ ...rule, rollout: e.target.value })}>
          <option value="automatic">{t("Automatic")}</option>
          <option value="manual">{t("Manual")}</option>
        </select>
      </td>
      <td>
        <DurationInput base="days" min={0} max={90} value={rule.extra_days} aria-label={t("Extra delay")} onChange={(v) => setRule({ ...rule, extra_days: v ?? 0 })} />
      </td>
      <td>
        <select value={rule.pinned_version} onChange={(e) => setRule({ ...rule, pinned_version: e.target.value })}>
          <option value="">{t("Not pinned")}</option>
          {approved.map((v) => (
            <option key={v} value={v}>
              {v}
            </option>
          ))}
        </select>
      </td>
      <td className="nowrap">
        {dirty && (
          <button className="icon-only" title={t("Save rule")} onClick={save}>
            <Save size={16} aria-hidden="true" />
          </button>
        )}
        {g.update_available && (
          <button className="primary" onClick={() => roll()}>
            <Send size={16} aria-hidden="true" /> {t("Roll out")}
          </button>
        )}
        {approved.filter((v) => v !== g.current_version).length > 0 && (
          <select
            value=""
            title={t("Move this group to another approved version (roll back)")}
            onChange={(e) => e.target.value && roll(e.target.value)}
          >
            <option value="">{t("Move to…")}</option>
            {approved
              .filter((v) => v !== g.current_version)
              .map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
          </select>
        )}
      </td>
    </tr>
  );
}

export function AppUpdateDetail({ id, embedded, go }: { id: string; embedded?: boolean; go?: (r: string) => void }) {
  const [d, err, reload] = useLoad<{ source: Source; versions: Upstream[]; groups: GroupState[]; rollouts: Rollout[]; installed?: InstalledVersion[]; approval_default?: string }>(`/app-updates/sources/${id}`);
  const [deps, reloadDeps] = useDependencies(id);
  const [msg, setMsg] = useState<Flash>(null);
  const [edit, setEdit] = useState<Partial<Source> & { display_name?: string; version_source?: string; installer?: string; abis?: string[] } | null>(null);
  const done = (m: Flash) => {
    setMsg(m);
    reload();
    reloadDeps();
  };
  if (err) return <Note tone="bad">{err}</Note>;
  if (!d) return null;
  const s = d.source;
  const base = { ...s, approval: s.approval_follows ? "default" : s.approval, display_name: (s.prefs.display_name as string) ?? "", version_source: (s.prefs.version_source as string) ?? "", installer: (s.prefs.installer as string | undefined) ?? (s.portable ? "portable" : "msi"), abis: (s.prefs.abis as string[] | undefined) ?? ABIS };
  const e = edit ?? base;
  const followed = d.approval_default ? t("Server setting (now: {rule})", { rule: ruleName(d.approval_default) }) : t("Server setting");
  const changes = formChanges<typeof e>(base, e, {
    approval: {
      label: t("Approval of new versions"),
      text: (v) => (v === "default" ? followed : ruleName(String(v))),
    },
    quarantine_days: { label: t("Quarantine (after release)"), text: (v) => formatDuration(Number(v), "days") },
    history_min_approvals: t("Versions a person must have approved first"),
    min_watch_hours: { label: t("Watched by staging at least"), text: (v) => formatDuration(Number(v), "hours") },
    keep_previous_approved: { label: t("Approved versions kept besides the current one"), text: (v) => (v === null || v === undefined ? t("server setting") : String(v)) },
    scan_mode: { label: t("Malware scan"), text: (v) => (v === "off" ? t("Off") : v === "warn" ? t("Warn: a detection needs review") : v === "block" ? t("Block: reject what is detected") : t("Server setting")) },
    abis: { label: t("APK for the processor (ABI), first that fits"), text: (v) => (v as string[] | undefined)?.[0] },
    display_name: t("Installed name (EXE detection, as Windows lists it)"),
    version_source: {
      label: t("Installed version comes from (EXE)"),
      text: (v) => (v === "display" ? t("The source's Apps-and-features version") : v === "file" ? t("The installer file's version") : v === "upstream" ? t("The package version") : t("Best guess")),
    },
    installer: { label: t("Installer type, where the package has both"), text: (v) => (v === "portable" ? t("Portable (no installer)") : v === "exe" ? "EXE" : "MSI") }, // i18n-ignore
    include_prerelease: t("Include pre-release versions"),
    sync_details: { label: t("Take the icon and description from the feed (untick to keep your own)"), text: (v) => (v === false ? t("No") : t("Yes")) },
  });
  const save = async (resume = false) => {
    const prefs: Record<string, unknown> = { ...s.prefs };
    for (const k of ["display_name", "version_source"] as const) {
      if (e[k]) prefs[k] = e[k];
      else delete prefs[k];
    }
    // Stored once chosen: without a choice, an app that is portable stays so.
    if (e.installer !== base.installer) prefs.installer = e.installer;
    if (s.feed_kind === "fdroid" && e.abis) prefs.abis = e.abis;
    try {
      await api.patch(`/app-updates/sources/${id}`, {
        approval: e.approval,
        history_min_approvals: e.history_min_approvals,
        sync_details: e.sync_details,
        quarantine_days: e.quarantine_days,
        min_watch_hours: e.min_watch_hours,
        include_prerelease: e.include_prerelease,
        prefs,
        resume,
        keep_previous_approved: e.keep_previous_approved ?? -1,
        scan_mode: e.scan_mode ?? "default",
      });
      setEdit(null);
      done(resume ? t("Automatic rollout resumed.") : t("Saved."));
    } catch (x) {
      setMsg(fail(x));
    }
  };
  const approved = d.versions.filter((v) => v.status === "approved").map((v) => v.version);
  const undecided = d.versions.filter((v) => v.status === "ready" || v.status === "needs_review").length;
  const late = new Set(d.groups.filter((g) => g.update_available).map((g) => g.group_id)).size;
  const groupName = (g: string) => d.groups.find((x) => x.group_id === g)?.group_name ?? g.slice(0, 8);
  return (
    <>
      {embedded ? (
        <h2 className="source-head">
          <Rss size={18} aria-hidden="true" /> {t("Kept up to date from {feed}", { feed: s.feed_name })}
        </h2>
      ) : (
      <header className="page-head">
        <span className="page-icon">
          <AppIcon appId={s.app_id} sha={s.icon_sha256} size={32} />
        </span>
        <div>
          <h1>{s.name}</h1>
          {s.description && <p>{s.description}</p>}
          <p>
            {tj("{package} from {feed} ({kind}). App ID for policies: {app}", {
              package: <span className="mono">{s.package_id}</span>,
              feed: s.feed_name,
              kind: kindLabel(s.feed_kind),
              app: <span className="mono">{s.app_id}</span>,
            })}
          </p>
        </div>
      </header>
      )}
      {s.download_error && (
        <Note tone="bad">{t("The newest version can't be downloaded from the feed: {error}. MyDM tries again every hour; it can't be approved before it downloads.", { error: s.download_error })}</Note>
      )}
      {!s.halted_reason && (
        <div className="row">
          <button
            onClick={async () => {
              const reason = window.prompt(t("Pause automatic approval and rollout of {name}? Groups keep what they have. Reason (optional):", { name: s.name }));
              if (reason === null) return;
              try {
                await api.post(`/app-updates/sources/${id}/pause`, { reason: reason || undefined });
                done(t("Rollout paused."));
              } catch (x) {
                done(fail(x));
              }
            }}
          >
            <Hourglass size={16} aria-hidden="true" /> {t("Pause rollout")}
          </button>
        </div>
      )}
      {s.halted_reason && (
        <Note tone="bad">
          {t("Automatic rollout is halted: {reason}. Groups stay on what they have. Move groups back to an earlier approved version below if needed, then resume.", { reason: s.halted_reason })}{" "}
          <button onClick={() => save(true)}>
            <Undo2 size={16} aria-hidden="true" /> {t("Resume automatic rollout")}
          </button>
        </Note>
      )}
      <Msg msg={msg} />
      <Section title={t("Rules")} icon={ShieldCheck} fold={{ id: "app-rules", attention: changes.length > 0, summary: changes.length > 0 ? t("Unsaved changes") : [s.approval_follows ? `${t("Server setting")}: ${ruleOf(s)}` : ruleOf(s), s.quarantine_days > 0 && tn(s.quarantine_days, "quarantine of {n} day", "quarantine of {n} days")].filter(Boolean).join(", ") }}>
        <div className="row">
          <label className="field">
            <span className="label">{t("Approval of new versions")}</span>
            <select value={e.approval} onChange={(x) => setEdit({ ...e, approval: x.target.value })}>
              <option value="default">{followed}</option>
              <option value="manual">{t("Manual")}</option>
              <option value="automatic">{t("Automatic after the quarantine")}</option>
              <option value="after_history">{t("Automatic once enough earlier versions were approved by a person")}</option>
            </select>
          </label>
          <label className="field">
            <span className="label">{t("Quarantine (after release)")}</span>
            <DurationInput base="days" min={0} max={90} value={e.quarantine_days} aria-label={t("Quarantine after release")} onChange={(v) => setEdit({ ...e, quarantine_days: v ?? 0 })} />
          </label>
          {(e.approval === "default" ? d.approval_default : e.approval) === "after_history" && (
            <label className="field">
              <span className="label">{t("Versions a person must have approved first")}</span>
              <input type="number" min={1} max={50} value={e.history_min_approvals} onChange={(x) => setEdit({ ...e, history_min_approvals: Number(x.target.value) })} />
            </label>
          )}
          <label className="field">
            <span className="label">{t("Watched by staging at least")}</span>
            <DurationInput base="hours" min={0} max={720} value={e.min_watch_hours} aria-label={t("Watched by staging at least")} onChange={(v) => setEdit({ ...e, min_watch_hours: v ?? 0 })} />
          </label>
          <label className="field">
            <span className="label">{t("Approved versions kept besides the current one")}</span>
            <input
              type="number"
              min={0}
              max={50}
              value={e.keep_previous_approved ?? ""}
              placeholder={t("server setting")}
              onChange={(x) => setEdit({ ...e, keep_previous_approved: x.target.value === "" ? null : Number(x.target.value) })}
            />
          </label>
          <label className="field">
            <span className="label">{t("Malware scan")}</span>
            <select value={e.scan_mode ?? ""} onChange={(x) => setEdit({ ...e, scan_mode: (x.target.value || null) as Source["scan_mode"] })}>
              <option value="">{t("Server setting")}</option>
              <option value="off">{t("Off")}</option>
              <option value="warn">{t("Warn: a detection needs review")}</option>
              <option value="block">{t("Block: reject what is detected")}</option>
            </select>
          </label>
        </div>
        {s.feed_kind.startsWith("winget") && (
          <label className="field">
            <span className="label">{t("Installer type, where the package has both")}</span>
            <select value={e.installer} onChange={(x) => setEdit({ ...e, installer: x.target.value })}>
              <option value="msi">MSI</option> {/* i18n-ignore */}
              <option value="exe">EXE</option> {/* i18n-ignore */}
              <option value="portable">{t("Portable (no installer)")}</option>
            </select>
            <span className="hint">{t("Choose the type your devices already have: the other type is installed beside it, and the app is then listed twice. Versions not approved yet are fetched again; approved ones stay as they are.")}</span>
          </label>
        )}
        {s.feed_kind === "fdroid" && (
          <div className="row">
            <label className="field">
              <span className="label">{t("APK for the processor (ABI), first that fits")}</span>
              <select
                value={(e.abis ?? ABIS)[0]}
                onChange={(x) => setEdit({ ...e, abis: [x.target.value, ...ABIS.filter((a) => a !== x.target.value)] })}
              >
                {ABIS.map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </select>
            </label>
            <p className="hint">{t("Apps that ship one APK per processor type get the one for this ABI (most phones: arm64-v8a; the emulator: x86_64). An APK for every ABI is always preferred.")}</p>
          </div>
        )}
        <div className="row">
          <label className="field">
            <span className="label">{t("Installed name (EXE detection, as Windows lists it)")}</span>
            <input value={e.display_name} placeholder={t("taken from the package")} onChange={(x) => setEdit({ ...e, display_name: x.target.value })} />
          </label>
          <label className="field">
            <span className="label">{t("Installed version comes from (EXE)")}</span>
            <select value={e.version_source} onChange={(x) => setEdit({ ...e, version_source: x.target.value })}>
              <option value="">{t("Best guess")}</option>
              <option value="display">{t("The source's Apps-and-features version")}</option>
              <option value="file">{t("The installer file's version")}</option>
              <option value="upstream">{t("The package version")}</option>
            </select>
          </label>
          <label className="field checkbox">
            <input type="checkbox" checked={!!e.include_prerelease} onChange={(x) => setEdit({ ...e, include_prerelease: x.target.checked })} />
            <span>{t("Include pre-release versions")}</span>
          </label>
          <label className="field checkbox">
            <input type="checkbox" checked={e.sync_details ?? true} onChange={(x) => setEdit({ ...e, sync_details: x.target.checked })} />
            <span>{t("Take the icon and description from the feed (untick to keep your own)")}</span>
          </label>
        </div>
        <SaveBar title={s.name} open={changes.length > 0} changes={changes} onDiscard={() => setEdit(null)} msg={msg} onCloseMsg={() => setMsg(null)}>
          <button className="primary" onClick={() => save()}>
            <Save size={16} aria-hidden="true" /> {t("Save")}
          </button>
        </SaveBar>
      </Section>
      <Section title={t("Versions")} icon={Hourglass} fold={{ id: "app-versions", attention: undecided > 0, summary: undecided > 0 ? tn(undecided, "{n} waits for your decision", "{n} wait for your decision") : s.approved_version ? t("Approved version: {version}", { version: s.approved_version }) : t("No approved version yet") }}>
        {d.versions.length === 0 ? (
          <Empty icon={Hourglass}>{t("No versions seen yet. Staging fetches the newest one on its next check of {feed}.", { feed: s.feed_name })}</Empty>
        ) : (
          <Paged rows={d.versions} list="appVersions">
{(page) => (
<table>
            <thead>
              <tr>
                <th>{t("Version")}</th>
                <th>{t("Status")}</th>
                <th>{t("Released")}</th>
                <th>{t("First seen")}</th>
                <th>{t("Quarantine ends")}</th>
                <th>{t("Checks")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {page.map((v) => (
                <VersionRow key={v.version} sid={id} v={v} needs={deps?.versions.find((x) => x.version === v.version)} onDone={done} kind={s.feed_kind} />
              ))}
            </tbody>
          </table>
)}
</Paged>
        )}
      </Section>
      <ReleaseNotes key={id} source={id} feed={s.feed_name} statusOf={(version) => d.versions.find((v) => v.version === version)?.status} />
      <Section title={t("Groups")} icon={Users} fold={{ id: "app-groups", summary: late > 0 ? tn(late, "{n} group on an older version", "{n} groups on an older version") : tn(d.groups.length, "{n} group", "{n} groups"), attention: late > 0 }}>
        {d.groups.length === 0 ? (
          <Empty icon={Users}>{t("No group has this app yet. Add it to a policy (with mdm.app_id) and assign the policy to groups.")}</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>{t("Group")}</th>
                <th>{t("Has")}</th>
                <th>{t("Target")}</th>
                <th>{t("Rollout")}</th>
                <th>{t("Extra days")}</th>
                <th>{t("Pin")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {d.groups.map((g) => (
                <GroupRow key={g.group_id + g.policy_id} sid={id} g={g} approved={approved} onDone={done} />
              ))}
            </tbody>
          </table>
        )}
      </Section>
      {s.feed_kind === "helm" ? (
        <p className="hint">{t("A chart updates Helm apps that are already installed: open a device that has the app and choose Manage under Inventory.")}</p>
      ) : (
        <AddToPolicy sourceId={s.id} name={s.name} packageId={s.package_id} onDone={done} android={s.feed_kind === "fdroid"} type={settingTypeOf(s.feed_kind, d.versions.find((v) => v.setting)?.setting)} platform={feedPlatform(s.feed_kind)} installOnly={installOnlyKind(s.feed_kind) || [isArchive, isMsix].some((is) => is(d.versions.find((v) => v.setting)?.setting))} go={go} />
      )}
      {deps && <NeedsSection id={id} name={s.name} d={deps} onDone={done} />}
      {d.installed && d.installed.length > 0 && (
        <Section title={t("On devices")} icon={Users} fold={{ id: "app-devices", closed: true, summary: tn(d.installed.reduce((n, x) => n + x.devices, 0), "{n} device", "{n} devices") }}>
          <OnDevices installed={d.installed} sourceId={id} />
        </Section>
      )}
      {d.rollouts.length > 0 && (
        <Section title={t("Rollout history")} icon={Send} fold={{ id: "app-history", closed: true, summary: `${d.rollouts[0].version} · ${when(d.rollouts[0].rolled_at)}` }}>
          <table>
            <thead>
              <tr>
                <th>{t("When")}</th>
                <th>{t("Group")}</th>
                <th>{t("Version")}</th>
                <th>{t("Policy version")}</th>
                <th>{t("By")}</th>
              </tr>
            </thead>
            <tbody>
              {d.rollouts.map((r, i) => (
                <tr key={i}>
                  <td>{when(r.rolled_at)}</td>
                  <td><ObjLink kind="group" id={r.group_id}>{groupName(r.group_id)}</ObjLink></td>
                  <td>{r.version}</td>
                  <td>{r.policy_version}</td>
                  <td>{r.rolled_by}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}
    </>
  );
}

interface CatalogRow {
  source_id: string;
  name: string;
  package_id: string;
  feed_name: string;
  version: string;
  status: string;
  status_reason?: string;
  published_at?: string;
  first_seen_at: string;
  architecture?: string;
  installer_type?: string;
  format?: string;
  review: string[];
  approved_by?: string;
  approval_rule?: string;
  pinned_by: string[];
  rolled_out_to: number;
  /** Newest malware scan result per scanner. */
  scans?: ScanResult[];
  group?: VersionGroup;
}

/**
 * Versions worth scanning again: converted ones never scanned, and those whose newest ClamAV scan
 * used older signatures than the newest any of them was scanned with (or whose VirusTotal answer
 * is older than a day). Returns their keys.
 */
export function needsRescan<T extends { source_id: string; version: string; format?: string; scans?: ScanResult[] }>(rows: T[], now = Date.now()): string[] {
  const sig = (r: T) => Number(r.scans?.find((x) => x.scanner === "clamav")?.signature_version ?? NaN);
  const newest = Math.max(...rows.map(sig).filter((n) => !Number.isNaN(n)), -Infinity);
  return rows
    .filter((r) => {
      if (!r.format) return false;
      if (!r.scans?.length) return true;
      const s = sig(r);
      if (!Number.isNaN(s) && s < newest) return true;
      const vt = r.scans.find((x) => x.scanner === "virustotal");
      return !!vt && now - Date.parse(vt.scanned_at) > 24 * 3600 * 1000;
    })
    .map((r) => `${r.source_id} ${r.version}`);
}

/** Every version of every tracked app, one row per app that opens to its packages; filtered, paged by app, with bulk approve and reject. */
function VersionList({ sources, feeds, onChanged }: { sources: Source[] | null; feeds: Feed[] | null; onChanged: () => void }) {
  const [f, setF] = useKeptFilters("appVersions", { status: "ready,needs_review", arch: "", pinned: "", feed_id: "", source_id: "", release_in_use: "", q: "", sort: "released" });
  const [limit, setLimit] = usePageSize("appVersions");
  const [offset, setOffset] = useKeptOffset("appVersions", limit);
  const [picked, setPicked] = useState<Picked<CatalogRow>>(new Map());
  const [msg, setMsg] = useState<Flash>(null);
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(f)) if (v) qs.set(k, v);
  qs.set("limit", String(limit));
  qs.set("offset", String(offset));
  const [data, err, reload] = useLoad<{ items: CatalogRow[]; total: number; apps?: number; left_out?: number }>(`/app-updates/versions?${qs}&by=app`);
  const [opened, setOpened] = useState<ReadonlySet<string>>(new Set());
  const [deciding, setDeciding] = useState<"approve" | "reject" | null>(null);
  const key = (r: CatalogRow) => `${r.source_id} ${r.version}`;
  useLastPage(data?.apps ?? data?.total, offset, limit, setOffset);
  const rows = data?.items ?? [];
  // Every ticked version, on whichever page: as it is now where this page shows it.
  const here = new Map(rows.map((r) => [key(r), r]));
  const chosen = [...picked].map(([k, r]) => here.get(k) ?? r);
  const set = (k: keyof typeof f, v: string) => {
    setF({ ...f, [k]: v });
    setOffset(0);
    setPicked(new Map());
  };
  const onPage = rows.filter((r) => picked.has(key(r))).length;
  const pageFull = rows.length > 0 && onPage === rows.length;
  // The filters the list shows now, so a slow "select all" can't tick rows of an earlier filter.
  const shownNow = JSON.stringify(f);
  const filters = useRef(shownNow);
  filters.current = shownNow;
  const pickMatching = async () => {
    try {
      let all: Picked<CatalogRow> = new Map();
      const q = new URLSearchParams(qs);
      q.set("limit", "1000");
      for (let from = 0, of = 1; from < of; from += 1000) {
        q.set("offset", String(from));
        const r = await api.get<{ items: CatalogRow[]; total: number }>(`/app-updates/versions?${q}`);
        if (filters.current !== shownNow) return;
        all = pickRows(all, r.items, key, true);
        of = r.total;
      }
      setPicked(all);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  /** Send ticked versions in batches; those a failed batch didn't reach stay ticked. */
  const send = async (items: CatalogRow[], size: number, post: (b: { source_id: string; version: string }[]) => Promise<void>) => {
    let left = picked;
    try {
      for (const b of batches(items, size)) {
        await post(b.map((r) => ({ source_id: r.source_id, version: r.version })));
        left = pickRows(left, b, key, false);
      }
      setPicked(new Map());
      return true;
    } catch (e) {
      setPicked(left);
      setMsg(fail(e));
      return false;
    }
  };
  const decide = async (decision: "approve" | "reject", items: CatalogRow[], reason: string) => {
    setMsg(null);
    const ok = await send(items, 200, async (b) => void (await api.post("/app-updates/versions/decide", { decision, items: b, reason: reason || undefined })));
    setDeciding(null);
    if (ok) setMsg(decision === "approve" ? tn(items.length, "{n} version approved.", "{n} versions approved.") : tn(items.length, "{n} version rejected.", "{n} versions rejected."));
    reload();
    onChanged();
  };
  // One version that is ready needs no question; anything else first shows what the decision covers.
  const ask = (decision: "approve" | "reject") => (decision === "approve" && chosen.length === 1 && coveredBy(decision, chosen).go.length === 1 ? void decide(decision, chosen, "") : setDeciding(decision));
  const rescan = async () => {
    if (!chosen.length) return;
    let queued = 0;
    let skipped = 0;
    const ok = await send(chosen, 500, async (b) => {
      const r = await api.post<{ queued: number; skipped: number }>("/app-updates/versions/rescan", { items: b });
      queued += r.queued;
      skipped += r.skipped;
    });
    if (!ok) return;
    setMsg(
      skipped
        ? t("{queued} queued for a new malware scan; {skipped} have no package yet.", { queued, skipped })
        : t("{queued} queued for a new malware scan. Results show here when staging has scanned them.", { queued }),
    );
  };
  const total = data?.total ?? 0;
  const apps = data?.apps ?? total;
  const groups = versionGroups(rows);
  const toggle = (k: string) => {
    const next = new Set(opened);
    if (!next.delete(k)) next.add(k);
    setOpened(next);
  };
  const statusTone = (st: string) => (st === "quarantined" ? "pending" : st === "needs_review" ? "unsupported" : st === "withdrawn" ? "failed" : st);
  const versionRow = (r: CatalogRow, member: boolean) => (
    <tr key={key(r)} className={member ? "app-member" : undefined}>
      <td>
        <input
          type="checkbox"
          aria-label={t("Select {name} {version}", { name: r.name, version: r.version })}
          checked={picked.has(key(r))}
          onChange={(e) => setPicked(pickRows(picked, [r], key, e.target.checked))}
        />
      </td>
      <td>
        {member ? (
          <a href={`#/app-update/${r.source_id}`}>{r.feed_name}</a>
        ) : (
          <span className="device-cell">
            {r.group && <PlatformIcon platform={r.group.platform} size={16} />}
            <a href={`#/app-update/${r.source_id}`}>
              <strong>{r.name}</strong>
            </a>
          </span>
        )}
        <div className="mono small-text">{member ? r.package_id : `${r.package_id} · ${r.feed_name}`}</div>
        {r.group?.release_in_use === false && <div className="muted small-text">{t("No device reports this release")}</div>}
      </td>
      <td>
        <span className="mono nowrap">{r.version}</span>
        {r.group?.newer && <div className="muted small-text">{newerText(r.group.newer)}</div>}
      </td>
      <td>
        <Status value={statusTone(r.status)} label={STATUS_LABEL[r.status] ?? r.status} />
        {r.review.length > 0 && (
          <div className="small-text bad-text" title={r.review.join(" · ")}>
            {tn(r.review.length, "{n} review note", "{n} review notes")}
          </div>
        )}
        {r.approval_rule && <div className="small-text muted">{r.approval_rule}</div>}
        {(r.scans ?? []).map((x) => (
          <div key={x.scanner} className={`small-text ${x.verdict === "clean" ? "muted" : "bad-text"}`} title={x.signature_version ? t("Signatures {v}", { v: x.signature_version }) : undefined}>
            {scanLine(x)}
          </div>
        ))}
      </td>
      <td>{r.architecture ?? "—"}</td>
      <td>{r.installer_type ? `${r.installer_type.toUpperCase()}${r.format ? ` → ${r.format.toUpperCase()}` : ""}` : "—"}</td>
      <td title={when(r.published_at ?? r.first_seen_at)}>
        <span className="nowrap">{fmtDate(r.published_at ?? r.first_seen_at)}</span>
      </td>
      <td>{r.pinned_by.length ? r.pinned_by.join(", ") : "—"}</td>
      <td>{r.rolled_out_to || "—"}</td>
    </tr>
  );
  const groupRow = (g: (typeof groups)[number]) => {
    const shown = opened.has(g.key);
    const ticked = g.members.filter((r) => picked.has(key(r))).length;
    const versions = upstreamVersions(g.members);
    const pinned = distinct(g.members.flatMap((r) => r.pinned_by));
    const notes = g.members.reduce((n, r) => n + r.review.length, 0);
    const bad = g.members.filter((r) => r.scans?.some((x) => x.verdict !== "clean")).length;
    const newest = g.members.map((r) => r.published_at ?? r.first_seen_at).reduce((a, b) => (Date.parse(b) > Date.parse(a) ? b : a));
    return (
      <tr className="click" onClick={() => toggle(g.key)}>
        <td onClick={(e) => e.stopPropagation()}>
          <input
            type="checkbox"
            aria-label={t("Select {name}", { name: g.name })}
            ref={(el) => {
              if (el) el.indeterminate = ticked > 0 && ticked < g.members.length;
            }}
            checked={ticked === g.members.length}
            onChange={(e) => setPicked(pickRows(picked, g.members, key, e.target.checked))}
          />
        </td>
        <td>
          <div className="device-cell app-entry">
            <button className="icon-only entry-toggle" aria-expanded={shown} aria-label={t("Show the packages of {name}", { name: g.name })} onClick={(e) => (e.stopPropagation(), toggle(g.key))}>
              {shown ? <ChevronDown size={16} aria-hidden="true" /> : <ChevronRight size={16} aria-hidden="true" />}
            </button>
            <div>
              <strong>{g.name}</strong>
              <div className="muted small-text version-group-about">
                {distinct(g.members.map((r) => r.group?.platform)).map((p) => (
                  <span key={p} title={platformLabel(p)}>
                    <PlatformIcon platform={p} size={14} />
                  </span>
                ))}
                {tn(g.members.length, "{n} version", "{n} versions")}
              </div>
            </div>
          </div>
        </td>
        <td>
          {versions.slice(0, 3).map((v, i, all) => (
            <Fragment key={v}>
              <span className="mono nowrap">{v}</span>
              {i < all.length - 1 && ", "}
            </Fragment>
          ))}
          {versions.length > 3 && <div className="muted small-text">{t("{n} more", { n: versions.length - 3 })}</div>}
        </td>
        <td>
          <div className="chips">
            {stateCounts(g.members).map(([st, n]) => (
              <Status key={st} value={statusTone(st)} label={`${STATUS_LABEL[st] ?? st}: ${fmtNumber(n)}`} />
            ))}
          </div>
          {notes > 0 && <div className="small-text bad-text">{tn(notes, "{n} review note", "{n} review notes")}</div>}
          {bad > 0 && <div className="small-text bad-text">{tn(bad, "{n} malware scan to look at", "{n} malware scans to look at")}</div>}
        </td>
        <td>{distinct(g.members.map((r) => r.architecture)).join(", ") || "—"}</td>
        <td>{distinct(g.members.map((r) => (r.format ?? r.installer_type)?.toUpperCase())).join(", ") || "—"}</td>
        <td title={when(newest)}>
          <span className="nowrap">{fmtDate(newest)}</span>
        </td>
        <td>{pinned.join(", ") || "—"}</td>
        <td>{g.members.reduce((n, r) => n + r.rolled_out_to, 0) || "—"}</td>
      </tr>
    );
  };
  return (
    <Section
      title={t("All versions")}
      icon={ListFilter}
      actions={
        <>
          <button className="primary" disabled={!picked.size} onClick={() => ask("approve")}>
            <ShieldCheck size={16} aria-hidden="true" /> {t("Approve")} {picked.size || ""}
          </button>
          <button disabled={!picked.size} onClick={() => ask("reject")}>
            {t("Reject")} {picked.size || ""}
          </button>
          <button
            title={t("Select the versions on this page never scanned, scanned with older signatures, or looked up on VirusTotal more than a day ago")}
            disabled={!rows.length}
            onClick={() => {
              const old = new Set(needsRescan(rows));
              setPicked(pickRows(picked, rows.filter((r) => old.has(key(r))), key, true));
            }}
          >
            {t("Select older scans")}
          </button>
          <button disabled={!picked.size} onClick={rescan}>
            {t("Rescan")} {picked.size || ""}
          </button>
        </>
      }
    >
      <div className="row filters">
        <label className="field">
          <span className="label">{t("Status")}</span>
          <select value={f.status} onChange={(e) => set("status", e.target.value)}>
            <option value="ready,needs_review">{t("Waiting for a decision")}</option>
            <option value="unapproved">{t("Unapproved (quarantine, ready, review)")}</option>
            <option value="ready">{t("Ready for approval")}</option>
            <option value="needs_review">{t("Needs review")}</option>
            <option value="quarantined">{t("In quarantine")}</option>
            <option value="approved">{t("Approved")}</option>
            <option value="rejected">{t("Rejected")}</option>
            <option value="withdrawn">{t("Withdrawn upstream")}</option>
            <option value="all">{t("All")}</option>
          </select>
        </label>
        <label className="field">
          <span className="label">{t("Architecture")}</span>
          <select value={f.arch} onChange={(e) => set("arch", e.target.value)}>
            <option value="">{t("Any")}</option>
            <option value="x64">x64</option>
            <option value="x86">x86</option>
            <option value="arm64">arm64</option> {/* i18n-ignore */}
            <option value="neutral">{t("Neutral")}</option>
          </select>
        </label>
        <label className="field">
          <span className="label">{t("Pinned")}</span>
          <select value={f.pinned} onChange={(e) => set("pinned", e.target.value)}>
            <option value="">{t("Any")}</option>
            <option value="true">{t("Pinned by a group")}</option>
            <option value="false">{t("Not pinned")}</option>
          </select>
        </label>
        <label className="field">
          <span className="label">{t("Feed")}</span>
          <select value={f.feed_id} onChange={(e) => set("feed_id", e.target.value)}>
            <option value="">{t("Any")}</option>
            {feeds?.map((x) => (
              <option key={x.id} value={x.id}>
                {x.name}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="label">{t("App")}</span>
          <select value={f.source_id} onChange={(e) => set("source_id", e.target.value)}>
            <option value="">{t("Any")}</option>
            {sources?.map((x) => (
              <option key={x.id} value={x.id}>
                {x.name}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="label">{t("Search")}</span>
          <input value={f.q} placeholder={t("name, package or version")} onChange={(e) => set("q", e.target.value)} />
        </label>
        <label className="field">
          <span className="label">{t("Sort")}</span>
          <select value={f.sort} onChange={(e) => set("sort", e.target.value)}>
            <option value="released">{t("Newest release")}</option>
            <option value="seen">{t("Newest seen")}</option>
            <option value="name">{t("Name")}</option>
            <option value="status">{t("Status")}</option>
          </select>
        </label>
        <label className="check version-used">
          <input type="checkbox" checked={f.release_in_use === "true"} onChange={(e) => set("release_in_use", e.target.checked ? "true" : "")} /> {t("Leave out releases no device reports")}
          {data?.left_out !== undefined && <span className="muted">({tn(data.left_out, "{n} version left out", "{n} versions left out")})</span>}
        </label>
      </div>
      {err && <Note tone="bad">{err}</Note>}
      <Msg msg={msg} />
      <SelectionBar count={picked.size} onPage={onPage} onClear={() => setPicked(new Map())} matching={pageFull ? total : undefined} onAll={pickMatching} />
      {rows.length === 0 ? (
        data && <Empty icon={ListFilter}>{t("No versions match these filters.")}</Empty>
      ) : (
        <table className="version-list">
          <thead>
            <tr>
              <th>
                <input
                  type="checkbox"
                  aria-label={t("Select all on this page")}
                  checked={rows.every((r) => picked.has(key(r)))}
                  onChange={(e) => setPicked(pickRows(picked, rows, key, e.target.checked))}
                />
              </th>
              <th>{t("App")}</th>
              <th>{t("Version")}</th>
              <th>{t("Status")}</th>
              <th>{t("Arch")}</th>
              <th>{t("Installer")}</th>
              <th>{t("Released")}</th>
              <th>{t("Pinned by")}</th>
              <th>{t("Rolled out")}</th>
            </tr>
          </thead>
          <tbody>
            {groups.map((g) =>
              g.members.length === 1 ? (
                versionRow(g.members[0], false)
              ) : (
                <Fragment key={g.key}>
                  {groupRow(g)}
                  {opened.has(g.key) && g.members.map((r) => versionRow(r, true))}
                </Fragment>
              ),
            )}
          </tbody>
        </table>
      )}
      <Pager offset={offset} limit={limit} total={apps} onOffset={setOffset} onLimit={setLimit} />
      {deciding && <DecideDialog decision={deciding} chosen={chosen} onDecide={(items, reason) => decide(deciding, items, reason)} onClose={() => setDeciding(null)} />}
    </Section>
  );
}

interface ApprovalRule {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  classifications: string[];
  severities: string[];
  products: string[];
  superseding_only: boolean;
  delay_days: number;
  group_id?: string | null;
  action: string;
  route: string;
  deadline_days?: number | null;
}

const CLASSIFICATIONS = [t("Security Updates"), t("Critical Updates"), t("Update Rollups"), t("Updates"), t("Definition Updates"), t("Feature Packs"), t("Service Packs"), t("Drivers"), t("Tools"), t("Upgrades")];
const SEVERITIES = [t("Critical"), t("Important"), t("Moderate"), t("Low")];
const ROUTE_LABEL: Record<string, string> = { auto: t("WSUS where possible, else the agent"), wsus: t("WSUS only"), agent: t("Agent only") };
/** Standing approval rules for Windows updates (PLAN.md, "App and update management in the console"). */
export function ApprovalRules() {
  const [rules, err, reload] = useLoad<ApprovalRule[]>("/approval-rules");
  const [sync] = useLoad<{ own_wsus?: boolean }>("/os-updates/catalog-sync");
  const own = !!sync?.own_wsus;
  const [groups] = useLoad<{ id: string; name: string }[]>("/device-groups");
  const blank = {
    name: "",
    priority: 100,
    classifications: [t("Security Updates"), t("Critical Updates")] as string[],
    severities: [] as string[],
    products: [] as string[],
    superseding_only: false,
    delay_days: 3,
    group_id: "",
    action: "install",
    route: "auto",
    deadline_days: "7",
  };
  const [f, setF] = useState(blank);
  const [msg, setMsg] = useState<Flash>(null);
  const toggle = (k: "classifications" | "severities", v: string) => setF({ ...f, [k]: f[k].includes(v) ? f[k].filter((x) => x !== v) : [...f[k], v] });
  const add = async () => {
    try {
      await api.post("/approval-rules", {
        name: f.name,
        priority: f.priority,
        classifications: f.classifications,
        severities: f.severities,
        products: f.products,
        superseding_only: f.superseding_only,
        delay_days: f.delay_days,
        group_id: f.group_id || null,
        action: f.action,
        route: f.route,
        deadline_days: f.action === "install" && f.deadline_days !== "" ? Number(f.deadline_days) : null,
      });
      setMsg(t("Rule \"{name}\" added. It applies at the next catalog import.", { name: f.name }));
      setF(blank);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const flip = async (r: ApprovalRule) => {
    try {
      await api.put(`/approval-rules/${r.id}`, { ...r, enabled: !r.enabled });
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const remove = async (r: ApprovalRule) => {
    if (!window.confirm(t("Delete the rule \"{name}\"? Updates it already approved stay approved.", { name: r.name }))) return;
    try {
      await api.del(`/approval-rules/${r.id}`);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const groupName = (g?: string | null) => (g ? (groups?.find((x) => x.id === g)?.name ?? g.slice(0, 8)) : t("Every group"));
  const what = (r: ApprovalRule) =>
    [
      r.superseding_only ? "replaces an approved update" : null,
      r.classifications.length ? r.classifications.join(", ") : "any classification",
      r.severities.length ? `severity ${r.severities.join(", ")}` : null,
      r.products.length ? r.products.join(", ") : null,
    ]
      .filter(Boolean)
      .join(" · ");
  return (
    <Section title={t("Windows update approval rules")} icon={Gavel}>
      <p className="muted">
        {t("After each import of Microsoft's update catalog, the first matching rule (lowest priority number first) approves each new update for its group. Rules never change or repeat an approval a person made or revoked, and every approval names its rule in the audit log.")}
      </p>
      {own && <Note>{t("PCs get Windows updates from your own WSUS server, so you download the catalog and approve updates there, not in MyDM.")}</Note>}
      {err && <Note tone="bad">{err}</Note>}
      {rules && rules.length === 0 && <Empty icon={Gavel}>{t("No rules yet: every Windows update waits for a person.")}</Empty>}
      {rules && rules.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Priority")}</th>
              <th>{t("Rule")}</th>
              <th>{t("Matches")}</th>
              <th>{t("After")}</th>
              <th>{t("For")}</th>
              <th>{t("Delivery")}</th>
              <th>{t("On")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.id}>
                <td>{r.priority}</td>
                <td>
                  <strong>{r.name}</strong>
                </td>
                <td className="small-text">{what(r)}</td>
                <td>{r.delay_days ? `${r.delay_days} days` : "at once"}</td>
                <td><ObjLink kind="group" id={r.group_id}>{groupName(r.group_id)}</ObjLink></td>
                <td className="small-text">
                  {r.action === "install" ? (r.deadline_days != null ? tn(r.deadline_days, "Required, deadline {n} day", "Required, deadline {n} days") : t("Required")) : t("Optional")}
                  <div className="muted">{ROUTE_LABEL[r.route] ?? r.route}</div>
                </td>
                <td>
                  <input type="checkbox" aria-label={t("Rule {name} enabled", { name: r.name })} checked={r.enabled} onChange={() => flip(r)} />
                </td>
                <td>
                  <button aria-label={t("Delete rule {name}", { name: r.name })} onClick={() => remove(r)}>
                    <Trash2 size={16} aria-hidden="true" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>{t("Add a rule")}</h3>
      <fieldset className="form" disabled={own}>
        <label className="field">
          <span className="label">{t("Name")}</span>
          <input value={f.name} placeholder={t("Security updates after 3 days")} onChange={(e) => setF({ ...f, name: e.target.value })} />
        </label>
        <div className="field" style={{ alignItems: "start" }}>
          <span className="label">{t("Classifications (none ticked = any)")}</span>
          <div className="check-list">
            {CLASSIFICATIONS.map((c) => (
              <label key={c} className="check">
                <input type="checkbox" checked={f.classifications.includes(c)} onChange={() => toggle("classifications", c)} /> {c}
              </label>
            ))}
          </div>
        </div>
        <div className="field" style={{ alignItems: "start" }}>
          <span className="label">{t("Severity (none ticked = any)")}</span>
          <div className="check-list">
            {SEVERITIES.map((c) => (
              <label key={c} className="check">
                <input type="checkbox" checked={f.severities.includes(c)} onChange={() => toggle("severities", c)} /> {c}
              </label>
            ))}
          </div>
        </div>
        <label className="field">
          <span className="label">{t("Products")}</span>
          <KnownMultiPicker source="windows_product" none={t("Any product")} value={f.products} onChange={(products) => setF({ ...f, products })} />
        </label>
        <div className="field">
          <span className="label">{t("Replacements")}</span>
          <label className="check">
            <input type="checkbox" checked={f.superseding_only} onChange={(e) => setF({ ...f, superseding_only: e.target.checked })} /> {t("Only updates that replace an update already approved")}
          </label>
        </div>
        <label className="field">
          <span className="label">{t("Days after release")}</span>
          <input type="number" className="narrow" min={0} max={365} value={f.delay_days} onChange={(e) => setF({ ...f, delay_days: Number(e.target.value) })} />
        </label>
        <label className="field">
          <span className="label">{t("For")}</span>
          <select value={f.group_id} onChange={(e) => setF({ ...f, group_id: e.target.value })}>
            <option value="">{t("Every group")}</option>
            {groups?.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="label">{t("Install")}</span>
          <select value={f.action} onChange={(e) => setF({ ...f, action: e.target.value })}>
            <option value="install">{t("Required")}</option>
            <option value="optional">{t("Optional: the user chooses")}</option>
          </select>
        </label>
        {f.action === "install" && (
          <label className="field">
            <span className="label">{t("Deadline (days after approval, empty = none)")}</span>
            <input type="number" className="narrow" min={0} max={365} value={f.deadline_days} onChange={(e) => setF({ ...f, deadline_days: e.target.value })} />
          </label>
        )}
        <label className="field">
          <span className="label">{t("Delivered through")}</span>
          <select value={f.route} onChange={(e) => setF({ ...f, route: e.target.value })}>
            {Object.entries(ROUTE_LABEL).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="label">{t("Priority (lower runs first)")}</span>
          <input type="number" className="narrow" min={-1000} max={1000} value={f.priority} onChange={(e) => setF({ ...f, priority: Number(e.target.value) })} />
        </label>
      </fieldset>
      <button className="primary" disabled={!f.name.trim()} onClick={add}>
        <Plus size={16} aria-hidden="true" /> {t("Add rule")}
      </button>
      <Msg msg={msg} />
    </Section>
  );
}

export interface ImportResult {
  feed_id?: string;
  package_id: string;
  result: "added" | "exists" | "blocked" | "invalid";
  pattern?: string;
  reason?: string;
  error?: string;
}

const RESULT_LABEL: Record<string, string> = { added: t("Added"), exists: t("Already tracked"), blocked: t("Blocked"), invalid: t("Not a package ID") };

/** What an import did with each package. */
export function ImportResults({ results, feeds }: { results: ImportResult[]; feeds: Feed[] | null }) {
  const several = new Set(results.map((r) => r.feed_id)).size > 1;
  return (
    <table>
      <thead>
        <tr>
          <th>{t("Package")}</th>
          {several && <th>{t("Feed")}</th>}
          <th>{t("Result")}</th>
        </tr>
      </thead>
      <tbody>
        {results.map((r, i) => (
          <tr key={i}>
            <td className="mono">{r.package_id}</td>
            {several && <td>{feeds?.find((f) => f.id === r.feed_id)?.name ?? "—"}</td>}
            <td>
              <Status value={r.result === "added" ? "active" : r.result === "blocked" || r.result === "invalid" ? "failed" : "pending"} label={RESULT_LABEL[r.result] ?? r.result} />
              {r.pattern && (
                <span className="small-text muted">
                  {" "}
                  {r.pattern}
                  {r.reason ? `: ${r.reason}` : ""}
                </span>
              )}
              {r.error && <span className="small-text muted"> {r.error}</span>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Track a pasted list of package IDs on one feed (PLAN.md, "Installed apps linked to feed packages"). */
export function ImportList({ feeds, onDone }: { feeds: Feed[] | null; onDone: () => void }) {
  const [feedId, setFeedId] = useState("");
  const [text, setText] = useState("");
  const [approval, setApproval] = useState("");
  const [results, setResults] = useState<ImportResult[] | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const lines = text.split("\n").filter((l) => l.split("#")[0].trim()).length;
  const run = async () => {
    try {
      const r = await api.post<{ added: number; results: ImportResult[] }>("/app-updates/sources/import", {
        feed_id: feedId || feeds?.[0]?.id,
        text,
        track: approval ? { approval } : undefined,
      });
      setResults(r.results);
      setMsg(t("{added} of {total} added. Staging checks the new ones on the feed now; a package the feed doesn't have shows an error on its row under App updates.", { added: r.added, total: r.results.length }));
      onDone();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section title={t("Import a list of packages")} icon={ClipboardList}>
      <p className="muted">{t("One package ID per line (anything after the ID, and lines starting with #, are ignored; output of choco list, winget export or apt list works). Packages on the blocklist are skipped. New ones get the default approval and quarantine from Settings unless you pick one here.")}</p>
      <div className="form">
        <label className="field">
          <span className="label">{t("Feed")}</span>
          <select value={feedId} onChange={(e) => setFeedId(e.target.value)}>
            {feeds?.map((f) => (
              <option key={f.id} value={f.id}>
                {f.name}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="label">{t("Approval of new versions")}</span>
          <select value={approval} onChange={(e) => setApproval(e.target.value)}>
            <option value="">{t("Default (Settings)")}</option>
            <option value="manual">{t("Manual")}</option>
            <option value="automatic">{t("Automatic after the quarantine")}</option>
            <option value="after_history">{t("Automatic once enough earlier versions were approved by a person")}</option>
          </select>
        </label>
        <label className="field">
          <span className="label">{t("Package IDs")}</span>
          <textarea rows={8} className="mono" value={text} placeholder={feeds?.find((f) => f.id === (feedId || feeds?.[0]?.id))?.kind === "apt" ? "htop\ncurl\nvim" : "7zip.install\ngit.install\nnotepadplusplus.install"} onChange={(e) => setText(e.target.value)} />
        </label>
      </div>
      <button className="primary" disabled={!lines || lines > 200 || !feeds?.length} onClick={run}>
        <Plus size={16} aria-hidden="true" /> {lines ? tn(lines, "Track {n} package", "Track {n} packages") : t("Track")}
      </button>
      {lines > 200 && <Note tone="bad">{t("At most 200 at a time.")}</Note>}
      <Msg msg={msg} />
      {results && <ImportResults results={results} feeds={feeds} />}
    </Section>
  );
}

interface Block {
  id: string;
  pattern: string;
  feed_id?: string | null;
  reason?: string | null;
  created_by: string;
}

/** Packages never tracked: refused by tracking, linking and import. */
export function Blocklist() {
  const [feeds] = useLoad<Feed[]>("/app-feeds");
  const [list, err, reload] = useLoad<Block[]>("/app-updates/blocklist");
  const [f, setF] = useState({ pattern: "", feed_id: "", reason: "" });
  const [msg, setMsg] = useState<Flash>(null);
  const add = async () => {
    try {
      const r = await api.post<{ already_tracked: string[] }>("/app-updates/blocklist", { pattern: f.pattern, feed_id: f.feed_id || undefined, reason: f.reason || undefined });
      setMsg(
        r.already_tracked.length
          ? t("Blocked. Already tracked and not affected: {v1}. Stop tracking them on their pages if they should go.", { v1: r.already_tracked.join(", ") })
          : "Blocked.",
      );
      setF({ pattern: "", feed_id: "", reason: "" });
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const remove = async (b: Block) => {
    try {
      await api.del(`/app-updates/blocklist/${b.id}`);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const feedName = (id?: string | null) => (id ? (feeds?.find((x) => x.id === id)?.name ?? "—") : t("Every feed"));
  return (
    <Section title={t("Blocklist")} icon={Ban}>
      <p className="muted">{t("Packages that are never tracked, linked or imported. Use a package ID, or * for any characters:")} <span className="mono">*.portable</span>, <span className="mono">utorrent</span>, <span className="mono">*toolbar*</span>.</p> {/* i18n-ignore */}
      {err && <Note tone="bad">{err}</Note>}
      {list && list.length > 0 && (
        <Paged rows={list} list="appUpdateList">
{(page) => (
<table>
          <thead>
            <tr>
              <th>{t("Pattern")}</th>
              <th>{t("Feed")}</th>
              <th>{t("Reason")}</th>
              <th>{t("Added by")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {page.map((b) => (
              <tr key={b.id}>
                <td className="mono">{b.pattern}</td>
                <td>{feedName(b.feed_id)}</td>
                <td>{b.reason ?? "—"}</td>
                <td className="small-text">{b.created_by}</td>
                <td>
                  <button aria-label={t("Remove {pattern} from the blocklist", { pattern: b.pattern })} onClick={() => remove(b)}>
                    <Trash2 size={16} aria-hidden="true" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
)}
</Paged>
      )}
      <div className="row filters">
        <input className="mono" value={f.pattern} placeholder={t("Package ID or pattern")} onChange={(e) => setF({ ...f, pattern: e.target.value.trim() })} />
        <select value={f.feed_id} onChange={(e) => setF({ ...f, feed_id: e.target.value })}>
          <option value="">{t("Every feed")}</option>
          {feeds?.map((x) => (
            <option key={x.id} value={x.id}>
              {x.name}
            </option>
          ))}
        </select>
        <input value={f.reason} placeholder={t("Reason (optional)")} onChange={(e) => setF({ ...f, reason: e.target.value })} />
        <button disabled={!f.pattern} onClick={add}>
          <Ban size={16} aria-hidden="true" /> {t("Block")}
        </button>
      </div>
      <Msg msg={msg} />
    </Section>
  );
}

/** Put a tracked app in a policy: on every device, only where installed, or in the app store. */
function AddToPolicy({ sourceId, name, packageId, onDone, type, platform, installOnly, android, go }: { sourceId: string; name: string; packageId?: string; onDone: (m: Flash) => void; type: string; platform: string; installOnly?: boolean; android?: boolean; go?: (r: string) => void }) {
  const [policies] = useLoad<{ id: string; name: string }[]>("/policies");
  const [policy, setPolicy] = useState("");
  const guest = !installOnly && !android && isGuestTools(name, packageId);
  const [mode, setMode] = useState(installOnly || android ? "install" : guest ? "vm" : "upgrade");
  const [leave, setLeave] = useState(false);
  const [version, setVersion] = useState<Partial<AppChoices>>({});
  const [added, setAdded] = useState<{ id: string; name: string } | null>(null);
  const add = async () => {
    try {
      const r = await api.post<{ version: number; package_version: string }>(`/app-updates/sources/${sourceId}/add-to-policy`, { policy_id: policy, mode, leave_manual_copies: !installOnly && leave && canLeave(mode), ...version });
      const p = policies?.find((x) => x.id === policy)?.name ?? policy;
      setAdded({ id: policy, name: p });
      onDone(t("{name} {version} added to {policy} as version {policy_version}. Groups that have that version assigned get it; later approved versions follow by your rollout rules.", { name, version: r.package_version, policy: p, policy_version: r.version }));
    } catch (e) {
      onDone(fail(e));
    }
  };
  return (
    <Section title={t("Add to a policy")} icon={Plus} fold={{ id: "app-add", closed: true, summary: t("Pick a policy and what happens on devices") }}>
      <div className="form">
        <label className="field">
          <span className="label">{t("Policy")}</span>
          <select value={policy} onChange={(e) => setPolicy(e.target.value)}>
            <option value="">{t("Choose a policy…")}</option>
            {policies?.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </label>
        <ModeChoice modes={installOnly ? ["install"] : android ? ["upgrade", "install", "store"] : guest ? ["upgrade", "install", "store", "vm"] : ["upgrade", "install", "store"]} value={mode} onChange={setMode} platforms={[platform]} types={[type]} choices={version} onChoices={setVersion} leave={leave} onLeave={installOnly || android ? undefined : setLeave} />
      </div>
      <button className="primary" disabled={!policy || unconfirmed(version, [platform])} onClick={add}>
        <Plus size={16} aria-hidden="true" /> {t("Add the newest approved version")}
      </button>
      {added && go && (
        <button onClick={() => go(`policy/${added.id}`)}>
          <Send size={16} aria-hidden="true" /> {t("Open {policy} to assign it to groups", { policy: added.name })}
        </button>
      )}
    </Section>
  );
}
