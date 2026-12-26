// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { DeviceHelmApps } from "./helmApps";
import { oneLinerRows, unsignedState, type OneLinerCommands, type WindowsAgent } from "./oneLiners";
import { UnsignedAgentNote } from "./unsignedAgent";
import { deviceFilterQuery, devicesHref, filterChips, filtered, parseDeviceFilter, PLATFORMS, SEEN, seenLabel, stateLabel, STATES, type DeviceFilter } from "./deviceFilters";
import { Fragment, useEffect, useMemo, useState, type ReactNode } from "react";
import {
  ArrowLeftRight,
  CloudCog,
  MapPin,
  ClipboardCheck,
  ClipboardList,
  Cog,
  AppWindow,
  Pause,
  Play,
  Boxes,
  Bot,
  ChevronRight,
  CircleCheck,
  CircleX,
  Clock,
  Copy,
  RotateCcw,
  Route,
  Cpu,
  Download,
  Hourglass,
  Eraser,
  Eye,
  EyeOff,
  FilePlus2,
  FileSliders,
  GitMerge,
  LayoutTemplate,
  History,
  Info,
  KeyRound,
  Link2,
  Laptop,
  LockKeyhole,
  LogIn,
  Lock,
  MessageSquare,
  MonitorSmartphone,
  Package,
  Pencil,
  Plus,
  Power,
  TimerReset,
  QrCode as QrIcon,
  Briefcase,
  RefreshCw,
  Save,
  Search,
  ShieldBan,
  ShieldCheck,
  SlidersHorizontal,
  SquareTerminal,
  Smartphone, Tag,
  Terminal,
  Trash2,
  Undo2,
  Unlink,
  Upload,
  Usb,
  UserCog,
  Wifi,
  X,
  type LucideIcon,
  FileWarning,
} from "lucide-react";
import { api, ApiError, type Command, type Device, type DeviceCounts, type Group, type Policy, type PolicyDraft, type PolicyStack, type PolicyTemplate, type PolicyTemplateSummary, type Report, type Setting, type SettingType, type SigningKey } from "./api";
import { appIdOf, FromApp, initialValue, prune, SchemaField, type Json } from "./schemaForm";
import { INSTALLER, MSI_SCOPE, type PkgInfo, withImportOptions } from "./desktopApps";
import { InnerLink, PlatformIcon, platformLabel, Platforms, LinkStat, Empty, nice, Note, ObjLink, QrCode, Section, Stat, Status } from "./ui";
import { DeviceReinstall } from "./netboot";
import { CredentialVault, RecoveryKeySearch } from "./vault";
import { DeviceSecurityTools } from "./security";
import { DeviceServices, isServiceSetting, serviceOs, type ServiceOs, ServicePicker, ServiceSettingInfo, serviceSettingId } from "./services";
import { DeviceCompliance } from "./compliance";
import { DeviceAdminRights } from "./adminAccess";
import { DeviceScripts, type ScriptPerms } from "./scripts";
import { DeviceAppControl } from "./appControl";
import { DeviceAppProvenance } from "./appProvenance";
import { DeviceOwner, DeviceSignin, DeviceSigninFactors } from "./endUsers";
import { DevicePasswordReset } from "./passwordReset";
import { DeviceSyncLinks } from "./userSync";
import { RenamePanel } from "./renameDevice";
import { keptFromDetail, UnenrollPanel } from "./unenroll";
import { NarrowFold } from "./narrow";
import { ReplacePanel } from "./replace";
import { DeviceRemovalRequest } from "./removalRequests";
import { DeviceLocation } from "./location";
import { ReconnectNotice } from "./reconnect";
import { RansomwareIncidents } from "./ransomware";
import { DeviceUsb } from "./usbDevices";
import { downloadsLine, heldText, type DownloadsSection } from "./downloads";
import { Pager } from "./pager";
import { Inventory, JsonSwitch, JsonToggle, hardwareName, serialSourceText, usePageSize, usePaged } from "./readable";
import { asOfParam, DeviceTimeline } from "./timeline";

import { fmtDateTime, t, tn, tj } from "./i18n";
import { formChanges, policyChanges } from "./changes";
import { SaveBar } from "./saveBar";
import { PolicyDependencies, StackEditor } from "./policyStack";
import { NetworkReports } from "./networkReports";
import { ExportButtons } from "./exportButtons";
import { settingsSheet } from "./settingsExport";
import { defaultPlatforms, editable, narrowerPlatforms, platformsOf, possiblePlatforms, settingPlatforms } from "./settingPlatforms";
import { saveSheets } from "./sheet";
import { DeviceLinks, GroupLink, groupsPath } from "./deviceLinks";
import { filterGroups, TreeLayout, type SideGroup, type SideNode } from "./sideTree";
import { usePackageJob } from "./packageJobs";
import { InstalledIcon, PackageIcon } from "./appIcon";
import { RemoveAppButton } from "./removeApp";
import { EffectivePolicyView } from "./effectivePolicyView";
import { appModeLabel, appOfSetting, inPolicyLabel, PolicyApps, PolicyGroups, WaitingAppRow, waitingApps, waitingCounts } from "./policyApps";
import { PolicyAppRow } from "./policyAppRow";
import type { CatalogApp } from "./apps";
import { GroupPacing } from "./groupPacing";
import { OTHER, SettingPicker } from "./settingPicker";
import { PolicyReadiness } from "./readinessView";
import { SearchProgress, typingPause, useSearch } from "./feedSearch";
import { appCategoryKey, appCategoryLabel, categoryCounts, ofCategory } from "./packageCategories";

/** The note on MyDM's roots policy (`root_policy`). */
const ROOT_POLICY_NOTE = () =>
  t(
    "MyDM's root certificates for the trust stores of Windows, Linux and Android devices. MyDM keeps this policy current with the certificate authorities and assigns it to every device group, below any other policy; devices without a group get it too. It can't be edited or deleted.",
  );
// ---- small helpers ----

export function useLoad<T>(path: string | null, deps: unknown[] = []): [T | null, string | null, () => void] {
  const [data, setData] = useState<T | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (!path) return;
    let live = true;
    api
      .get<T>(path)
      .then((d) => live && (setData(d), setErr(null)))
      .catch((e: Error) => live && setErr(e.message));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, tick, ...deps]);
  return [data, err, () => setTick((t) => t + 1)];
}

/**
 * One page of a list the server pages (`{items, total}`), with the remembered page size of `list`
 * and the pager. A new `path` (search, filter) starts again on the first page. `total` reads the
 * count where the answer carries it elsewhere.
 */
export function useServerPage<T, P extends { items: T[]; total?: number } = { items: T[]; total?: number }>(
  path: string | null,
  list: string,
  total: (p: P) => number | undefined = (p) => p.total,
): { data: P | null; rows: T[] | undefined; err: string | null; reload: () => void; pager: ReactNode } {
  const [limit, setLimit] = usePageSize(list);
  // The offset belongs to the path it was chosen for, so another search never asks for an old page.
  const [at, setAt] = useState({ path, offset: 0 });
  const offset = at.path === path ? at.offset : 0;
  const setOffset = (o: number) => setAt({ path, offset: o });
  const [data, err, reload] = useLoad<P>(path && `${path}${path.includes("?") ? "&" : "?"}limit=${limit}&offset=${offset}`);
  const rows = data?.items;
  const all = data ? (total(data) ?? offset + data.items.length) : 0;
  // The list got shorter (a delete, devices retired) and this page is gone: show the last one.
  const last = Math.max(0, Math.ceil(all / limit) - 1) * limit;
  const gone = !!rows && rows.length === 0 && offset > last;
  useEffect(() => {
    if (gone) setOffset(last);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [gone, last]);
  const pager = <Pager offset={offset} limit={limit} total={all} onOffset={setOffset} onLimit={setLimit} />;
  return { data, rows, err, reload, pager };
}

export function Err({ msg }: { msg: string | null }) {
  return msg ? <Note tone="bad">{msg}</Note> : null;
}

/** A result line under an action: a plain string, or an error from `fail()`. */
export type Flash = string | { error: string } | null;

export function fail(e: unknown): Flash {
  return { error: (e as Error).message };
}

export function Msg({ msg }: { msg: Flash }) {
  if (!msg) return null;
  return typeof msg === "string" ? <Note tone="ok">{msg}</Note> : <Note tone="bad">{msg.error}</Note>;
}

function when(t?: string) {
  return fmtDateTime(t);
}

type Go = (route: string) => void;

/** "Windows 11 Pro", or "Linux 6.8" when the version doesn't name the system. */
function osName(d: Device): string {
  const label = platformLabel(d.platform);
  if (!d.os_version) return label;
  return d.os_version.toLowerCase().startsWith(label.toLowerCase()) ? d.os_version : `${label} ${d.os_version}`;
}

// ---- devices ----

/** A tile of the device list counting the devices of the filter that also match `add`: it opens the list
 * with both. When the filter already holds another value for the same key the tile counts nothing it
 * could open (0), so it stays plain. */
function NarrowStat({ filter, add, ...stat }: { filter: DeviceFilter; add: DeviceFilter; icon: LucideIcon; label: string; value: ReactNode; tone?: "ok" | "bad" | "warn" }) {
  const clash = (Object.keys(add) as (keyof DeviceFilter)[]).some((k) => filter[k] !== undefined && filter[k] !== add[k]);
  return clash ? <Stat {...stat} /> : <LinkStat href={devicesHref({ ...filter, ...add })} {...stat} />;
}

/** The device list. Its filters live in the address (`deviceFilters.ts`), so the home page's
 * tiles open it filtered, and reload and Back keep the filter; the search stays on the page. */
export function Devices({ go, route = "devices" }: { go: Go; route?: string }) {
  const [q, setQ] = useState("");
  const [search, setSearch] = useState("");
  const filter = parseDeviceFilter(route);
  const setFilter = (f: DeviceFilter) => go(devicesHref(f).slice(2));
  useEffect(() => {
    const t = setTimeout(() => setSearch(q.trim()), 300);
    return () => clearTimeout(t);
  }, [q]);
  // Server pages; the tiles count every device the filter matches, not just this page.
  const paged = useServerPage<Device, { items: Device[]; counts?: DeviceCounts; not_seen_days?: number }>(
    `/devices?hide_retired=true&counts=true${search ? `&q=${encodeURIComponent(search)}` : ""}${deviceFilterQuery(filter)}`,
    "devices",
    (p) => p.counts?.total,
  );
  const { rows, err } = paged;
  const counts = paged.data?.counts;
  const days = paged.data?.not_seen_days;
  const [groups] = useLoad<Group[]>("/device-groups");
  const gname = (id?: string) => groups?.find((g) => g.id === id)?.name ?? "—";
  const count = (k: keyof DeviceCounts) => (counts ? counts[k] : "…");
  const chips = filterChips(filter, days, (id) => groups?.find((g) => g.id === id)?.name);
  const pick = (k: "platform" | "compliance" | "seen") => (e: { target: { value: string } }) => setFilter({ ...filter, [k]: e.target.value || undefined });
  return (
    <>
      {!search && (
        <div className="stats">
          <Stat icon={MonitorSmartphone} label={filtered(filter) ? t("Devices matching the filter") : t("Devices")} value={count("total")} />
          <NarrowStat filter={filter} add={{ compliance: "compliant" }} icon={CircleCheck} label={t("Compliant")} value={count("compliant")} tone="ok" />
          <NarrowStat filter={filter} add={{ compliance: "non_compliant" }} icon={CircleX} label={t("Not compliant")} value={count("non_compliant")} tone="bad" />
          {counts && counts.not_seen === undefined ? (
            <Stat icon={Clock} label={t("Not seen for a day")} value={counts.not_seen_day} tone="warn" />
          ) : (
            <NarrowStat filter={filter} add={{ seen: "not_seen" }} icon={Clock} label={seenLabel("not_seen", days)} value={counts?.not_seen ?? "…"} tone="warn" />
          )}
        </div>
      )}
      <Section title={filtered(filter) ? t("Devices") : t("All devices")} icon={MonitorSmartphone}>
        <div className="searchbox">
          <Search size={16} aria-hidden="true" />
          <input className="search" placeholder={t("Search name, serial, asset tag, IMEI or user")} value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <div className="device-filters">
          <label>
            {t("Group")}
            <select value={filter.group ?? ""} onChange={(e) => setFilter({ ...filter, group: e.target.value || undefined })}>
              <option value="">{t("Any")}</option>
              {groups?.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            {t("Platform")}
            <select value={filter.platform ?? ""} onChange={pick("platform")}>
              <option value="">{t("Any")}</option>
              {PLATFORMS.map((p) => (
                <option key={p} value={p}>
                  {platformLabel(p)}
                </option>
              ))}
            </select>
          </label>
          <label>
            {t("Last policy report")}
            <select value={filter.compliance ?? ""} onChange={pick("compliance")}>
              <option value="">{t("Any")}</option>
              {STATES.map((s) => (
                <option key={s} value={s}>
                  {stateLabel(s)}
                </option>
              ))}
            </select>
          </label>
          <label>
            {t("Last seen")}
            <select value={filter.seen ?? ""} onChange={pick("seen")}>
              <option value="">{t("Any")}</option>
              {SEEN.map((s) => (
                <option key={s} value={s}>
                  {seenLabel(s, days)}
                </option>
              ))}
            </select>
          </label>
        </div>
        <div className="check-list device-ticks">
          <label className="check">
            <input type="checkbox" checked={!!filter.unassigned} onChange={(e) => setFilter({ ...filter, unassigned: e.target.checked || undefined })} /> {t("Only devices without a user")}
          </label>
          <label className="check">
            <input type="checkbox" checked={!!filter.held} onChange={(e) => setFilter({ ...filter, held: e.target.checked || undefined })} /> {t("Only devices with downloads held back or paused")}
          </label>
          <label className="check">
            <input type="checkbox" checked={!!filter.noProfileResults} onChange={(e) => setFilter({ ...filter, noProfileResults: e.target.checked || undefined })} /> {t("Only devices without compliance profile results")}
          </label>
        </div>
        {chips.length > 0 && (
          <div className="chips" aria-label={t("Filters")}>
            {chips.map((c) => (
              <span key={c.key} className="chip">
                {c.label}
                <a href={devicesHref(c.without)} aria-label={t("Clear filter: {name}", { name: c.label })} title={t("Clear this filter")}>
                  <X size={14} aria-hidden="true" />
                </a>
              </span>
            ))}
            {chips.length > 1 && <a href="#/devices">{t("Clear all filters")}</a>}
          </div>
        )}
        <Err msg={err} />
        {rows && rows.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>{t("Device")}</th>
                <th>{t("Serial / asset tag")}</th>
                <th>{t("User")}</th>
                <th>{t("Group")}</th>
                <th>{t("Mode")}</th>
                <th>{t("Compliance")}</th>
                <th>{t("Last seen")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((d) => (
                <tr key={d.id} className="click" onClick={() => go(`device/${d.id}`)}>
                  <td>
                    <div className="device-cell">
                      <PlatformIcon platform={d.platform} size={18} />
                      <div>
                        <strong>
                          <ObjLink kind="device" id={d.id}>
                            {d.hostname ?? d.id.slice(0, 8)}
                          </ObjLink>
                        </strong>
                        <div className="muted small-text">
                          {osName(d)}
                        </div>
                      </div>
                    </div>
                  </td>
                  <td className="mono small-text">
                    {d.serial ?? "—"}
                    {d.asset_tag && <div>{d.asset_tag}</div>}
                  </td>
                  <td>
                    {d.primary_user_name ? (
                      <ObjLink kind="end-user" id={d.primary_user_id}>
                        {d.primary_user_name}
                      </ObjLink>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                  <td>
                    <ObjLink kind="group" id={groups?.some((g) => g.id === d.device_group_id) ? d.device_group_id : null}>
                      {gname(d.device_group_id)}
                    </ObjLink>
                  </td>
                  <td>{d.management_mode ? nice(d.management_mode) : "—"}</td>
                  <td>
                    <Status value={d.compliance} />
                  </td>
                  <td className="small-text">{when(d.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {paged.pager}
        {rows?.length === 0 && (
          <Empty icon={MonitorSmartphone}>
            {filtered(filter) ? (
              <>
                {search ? t("No device matches this search and these filters.") : t("No device matches these filters.")} <a href="#/devices">{t("Show all devices")}</a>
              </>
            ) : search ? (
              t("No device matches this search.")
            ) : (
              <>
                {tj("No devices yet. Enroll one from the {page} page.", { page: <a href="#/enroll">{t("Enrollment")}</a> })}
              </>
            )}
          </Empty>
        )}
      </Section>
      {!search && !filtered(filter) && (
        <Section title={t("Find a BitLocker recovery key")} icon={KeyRound}>
          <RecoveryKeySearch go={go} />
        </Section>
      )}
    </>
  );
}

// [command type, button label, icon, destructive]
const COMMANDS: [string, string, LucideIcon, boolean][] = [
  ["sync", t("Sync now"), RefreshCw, false],
  ["lock", t("Lock"), Lock, false],
  ["reboot", t("Restart"), Power, false],
  // A restart that waits for the device's business hours and activity holds (mdm.update_schedule@1);
  // older agents and devices without a schedule restart at once.
  ["reboot_when_allowed", t("Restart when allowed"), TimerReset, false],
  ["message", t("Send message"), MessageSquare, false],
  ["unlock_account", t("Unlock account"), KeyRound, false],
  ["pause_kiosk", t("Pause kiosk"), Pause, false],
  ["pause_work_apps", t("Pause work apps"), Pause, false],
  ["resume_work_apps", t("Resume work apps"), Play, false],
  ["wipe", t("Wipe"), Eraser, true],
  ["remove_work_profile", t("Remove work profile"), Briefcase, true],
  ["unenroll", t("Unenroll"), Unlink, true],
];

/** A setting's scope in words (contract §5, §31). */
export function scopeLabel(scope?: string): string {
  switch (scope ?? "device") {
    case "device":
      return t("Device (work profile on work-profile phones)");
    case "work_profile":
      return t("Work profile");
    case "personal":
      return t("Personal side and device lock");
    default:
      return scope ?? "";
  }
}

const WORK_PROFILE_MODES = ["byod_work_profile", "cope_work_profile"];

/**
 * Commands offered for a device (docs/design/android-management-modes.md, "Build spec: work
 * profiles"): a personal phone is never wiped, only its work profile removed; restarting and
 * "Remove work profile" depend on the mode.
 */
function commandsFor(d: Device): [string, string, LucideIcon, boolean][] {
  const wp = d.platform === "android" && WORK_PROFILE_MODES.includes(d.management_mode ?? "");
  return COMMANDS.filter(([c]) => {
    if (c === "unlock_account") return d.platform !== "android";
    if (c === "remove_work_profile") return wp;
    if (c === "wipe") return d.management_mode !== "byod_work_profile";
    if (c === "reboot") return !wp;
    if (c === "pause_kiosk") return !wp;
    if (c === "pause_work_apps" || c === "resume_work_apps") return d.platform === "android";
    return true;
  });
}

const UNLOCK_ACTIONS: [string, string][] = [
  ["exit_kiosk", t("Leave kiosk mode")],
  ["unenroll", t("Unenroll")],
  ["reset_passcode", t("Reset the passcode")],
  ["exit_lost_mode", t("Leave lost mode")],
  ["bypass_signin_factor", t("Skip the sign-in factor")],
];

/** Asset tag: read from the device (BIOS/chassis tag) or set here; an admin's value wins. */
function AssetTag({ device, onSaved }: { device: Device; onSaved: () => void }) {
  const [edit, setEdit] = useState<string | null>(null);
  if (edit === null) {
    return (
      <>
        {device.asset_tag ?? <span className="muted">{t("none")}</span>}{" "}
        {device.asset_tag_source === "device" && <span className="muted">{t("(from the device)")}</span>}{" "}
        <button className="link" onClick={() => setEdit(device.asset_tag ?? "")}>
          {t("Edit")}
        </button>
      </>
    );
  }
  return (
    <>
      <input autoFocus value={edit} placeholder={t("e.g. IT-00421")} onChange={(e) => setEdit(e.target.value)} />{" "}
      <button
        className="primary"
        onClick={async () => {
          await api.patch(`/devices/${device.id}`, { asset_tag: edit });
          setEdit(null);
          onSaved();
        }}
      >
        {t("Save")}
      </button>{" "}
      <button onClick={() => setEdit(null)}>{t("Cancel")}</button>
    </>
  );
}

/** System disk encryption from the inventory's security section (BitLocker, LUKS, Android). */
export function encryptionText(sec: unknown): string {
  const s = (sec ?? {}) as { encryption?: { system_encrypted?: boolean | null; volumes?: { mount: string; encrypted: boolean; method?: string | null }[] } | string | null };
  if (typeof s.encryption === "string") return nice(s.encryption);
  const e = s.encryption;
  if (!e) return "—";
  const sys = e.system_encrypted === true ? t("System disk encrypted") : e.system_encrypted === false ? t("System disk NOT encrypted") : t("Unknown");
  const methods = [...new Set((e.volumes ?? []).filter((v) => v.encrypted && v.method).map((v) => v.method as string))];
  const n = (e.volumes ?? []).filter((v) => v.encrypted).length;
  return t("{system}; {n} of {total} volumes encrypted", { system: methods.length ? `${sys} (${methods.join(", ")})` : sys, n, total: (e.volumes ?? []).length });
}

/** Setting types whose id is an app's package name. */
const APP_SETTING_TYPES = ["android.applications@", "android.play_app@"]; // i18n-ignore

/** The data of one inventory section as `GET /devices/{id}/inventory` returns it (`{data, sha256, …}` per section). */
export function sectionData(inv: { sections?: Record<string, unknown> } | null, name: string): unknown {
  const row = inv?.sections?.[name] as { data?: unknown } | undefined;
  return row === undefined ? undefined : row.data;
}

/** Inventory sections the device page shows as sections of their own. */
const INVENTORY_ELSEWHERE = ["security_tools", "services", "systemd_units"]; // i18n-ignore

export function DeviceDetail({ id, canWipe = false, canAssign = false, canSeeUsers = false, canResetFactors = false, canResetPasswords = false, canSeeSync = false, canManageSync = false, canManageBoot = false, canLocate = false, canLostMode = false, canSetup = false, canReconnect = false, canRename = false, canSeeRansomware = false, canManageRansomware = false, canSeeUsb = false, canManageUsb = false, tab = "overview", scriptPerms, go }: { id: string; canWipe?: boolean; canAssign?: boolean; canSeeUsers?: boolean; canResetFactors?: boolean; canResetPasswords?: boolean; canSeeSync?: boolean; canManageSync?: boolean; canManageBoot?: boolean; canLocate?: boolean; canLostMode?: boolean; canSetup?: boolean; canReconnect?: boolean; canRename?: boolean; canSeeRansomware?: boolean; canManageRansomware?: boolean; canSeeUsb?: boolean; canManageUsb?: boolean; tab?: string; scriptPerms?: ScriptPerms; go?: Go }) {
  const [d, err, reload] = useLoad<Device>(`/devices/${id}`);
  const [q, setQ] = useState("");
  const [cmds, , reloadCmds] = useLoad<Command[]>(`/devices/${id}/commands?limit=20`);
  const [reports] = useLoad<Report[]>(`/devices/${id}/reports?limit=1`);
  const [inv] = useLoad<{ sections: Record<string, unknown> }>(`/devices/${id}/inventory`);
  const [types] = useLoad<{ items: SettingType[] }>("/setting-types");
  // The group's name is only readable with the right to see groups; without it the group is left out.
  const [allGroups] = useLoad<Group[]>(groupsPath());
  // Names for app settings (their id is the package): installed apps first, then the catalog
  // (not readable by every role; then the package name stays).
  const [catalog] = useLoad<{ platform: string; identifier: string; name: string }[]>("/apps");
  const appName = (type: string, id: string): string | null => {
    if (!APP_SETTING_TYPES.some((p) => type.startsWith(p))) return null;
    const installed = sectionData(inv, "apps");
    const hit = Array.isArray(installed) ? (installed as { app_key?: string; name?: string }[]).find((a) => a.app_key === id) : undefined;
    const name = hit?.name ?? catalog?.find((a) => a.identifier === id)?.name;
    return name && name !== id ? name : null;
  };
  const [msg, setMsg] = useState<Flash>(null);
  const [unlock, setUnlock] = useState({ action: "exit_kiosk", challenge: "" });
  const [code, setCode] = useState<string | null>(null);
  const [invJson, setInvJson] = useState(false);
  // Past inventory (docs/contracts/v1.md §44.3): empty = now.
  const [asOf, setAsOf] = useState("");
  const asOfIso = asOfParam(asOf);
  const [pastInv] = useLoad<{ sections: Record<string, unknown> }>(asOfIso ? `/devices/${id}/inventory?as_of=${encodeURIComponent(asOfIso)}` : null, [asOfIso]);
  const shownInv = asOfIso ? pastInv : inv;
  const [unenrolling, setUnenrolling] = useState(false);
  const [replacing, setReplacing] = useState(false);
  const [renaming, setRenaming] = useState(false);

  const send = async (command: string) => {
    let type = command;
    let params: Record<string, string> | undefined;
    if (type === "unenroll") {
      setUnenrolling(true);
      return;
    }
    if (type === "wipe") {
      if (!confirm(t("{command} this device? This cannot be undone.", { command: type }))) return;
    }
    if (type === "remove_work_profile") {
      if (!confirm(t("Remove the work profile and every work app and file in it? The rest of the phone stays as it is. This cannot be undone."))) return;
    }
    if (type === "unlock_account") {
      const account = prompt(t("Local account to unlock after too many failed sign-ins (e.g. alice)"));
      if (!account) return;
      params = { account: account.trim() };
    }
    if (type === "pause_kiosk") {
      const m = prompt(t("Pause the kiosk for how many minutes? (1-1440; 0 ends a pause now)"), "30");
      if (m === null) return;
      const minutes = Number(m.trim());
      if (!Number.isInteger(minutes) || minutes < 0 || minutes > 1440) return;
      params = { minutes } as unknown as Record<string, string>;
    }
    if (type === "reboot_when_allowed") {
      type = "reboot";
      params = { when: "allowed" };
    }
    if (type === "pause_work_apps" || type === "resume_work_apps") {
      // One command both ways (compliance plans send it too); the phone shows a notification.
      params = { paused: type === "pause_work_apps" } as unknown as Record<string, string>;
      type = "pause_work_apps";
    }
    if (type === "message") {
      const body = prompt(t("Message to show on the device"));
      if (!body) return;
      params = { title: t("Message from IT"), body };
    }
    try {
      await api.post(`/devices/${id}/commands`, { type, params });
      setMsg(t("{command} queued; the device runs it at its next sync.", { command: type }));
      reloadCmds();
    } catch (e) {
      setMsg(fail(e));
    }
  };

  const getCode = async () => {
    try {
      const r = await api.post<{ code: string }>(`/devices/${id}/unlock-codes`, unlock);
      setCode(r.code);
    } catch (e) {
      setCode(null);
      setMsg(fail(e));
    }
  };

  if (!d) return <Err msg={err} />;
  const report = reports?.[0];
  const keptAtUnenroll = keptFromDetail(cmds?.find((c) => c.type === "unenroll" && c.status === "done")?.result_detail);
  // Every section by its address, `#/device/<id>/<section>`; `groups` says which this device has.
  const sections: Record<string, () => ReactNode> = {
    overview: () => (
      <>
        <Section title={t("Details")} icon={Info}>
          <dl>
            <dt>{t("ID")}</dt>
            <dd className="mono">{d.id}</dd>
            {d.custom_name && (
              <>
                <dt>{t("Name on the device")}</dt>
                <dd>{d.reported_hostname ?? "—"}</dd>
              </>
            )}
            <dt>{t("Platform")}</dt>
            <dd>
              {osName(d)}
            </dd>
            <dt>{t("User")}</dt>
            <dd>
              {canSeeUsers ? <DeviceOwner device={d} canManage={canAssign} onSaved={reload} /> : (d.primary_user_name ?? "—")}
            </dd>
            {groupsPath() && (
              <>
                <dt>{t("Group")}</dt>
                <dd>
                  <GroupLink id={d.device_group_id} groups={allGroups} />
                </dd>
              </>
            )}
            <dt>{t("Hardware")}</dt>
            <dd>{hardwareName(sectionData(inv, "hardware")) || "—"}</dd>
            <dt>{t("Serial number")}</dt>
            <dd>
              <span className="mono">{d.serial ?? "—"}</span>
              {d.serial && d.serial_source && (
                <div className="muted small-text">
                  {t("{source}: the firmware has no system serial number", { source: serialSourceText(d.serial_source) })}
                </div>
              )}
            </dd>
            <dt>{t("Asset tag")}</dt>
            <dd>
              <AssetTag device={d} onSaved={reload} />
            </dd>
            {(d.imeis?.length ?? 0) > 0 && (
              <>
                <dt>{t("IMEI")}</dt>
                <dd className="mono">
                  {d.imeis!.map((i, n) => (
                    <div key={i}>
                      {d.imeis!.length > 1 ? t("SIM {v1}: ", { v1: n + 1 }) : ""}
                      {i}
                    </div>
                  ))}
                </dd>
              </>
            )}
            <dt>{t("Disk encryption")}</dt>
            <dd>{encryptionText(sectionData(inv, "security"))}</dd>
            {downloadsLine(sectionData(inv, "downloads")) !== null && (
              <>
                <dt>{t("Downloads")}</dt>
                <dd>
                  {downloadsLine(sectionData(inv, "downloads"))}
                  {((sectionData(inv, "downloads") as DownloadsSection | undefined)?.held ?? []).length > 0 && (
                    <ul>
                      {((sectionData(inv, "downloads") as DownloadsSection).held ?? []).slice(0, 20).map((h) => (
                        <li key={`${h.kind}:${h.id}`}>{heldText(h)}</li>
                      ))}
                    </ul>
                  )}
                </dd>
              </>
            )}
            <dt>{t("Agent")}</dt>
            <dd>{d.agent_version ?? "—"}</dd>
            <dt>{t("Mode")}</dt>
            <dd>{d.management_mode ? nice(d.management_mode) : "—"}</dd>
            <dt>{t("Policy hash")}</dt>
            <dd className="mono">{d.merged_policy_sha256?.slice(0, 16) ?? "—"}</dd>
          </dl>
          {d.management_mode === "byod_work_profile" && (
            <p className="hint">
              <Briefcase aria-hidden="true" size={14} />{" "}
              {t("Personal phone with a work profile: only work apps and basic device facts are collected. Personal apps, location, the serial number, IMEIs and network addresses are never collected, and the phone can't be wiped: only its work profile can be removed.")}
            </p>
          )}
        </Section>
        <Section title={t("Commands")} icon={History}>
          {cmds && cmds.length > 0 ? (
            <table>
              <thead>
                <tr>
                  <th>{t("Command")}</th>
                  <th>{t("State")}</th>
                  <th>{t("Sent")}</th>
                  <th>{t("Result")}</th>
                </tr>
              </thead>
              <tbody>
                {cmds.map((c) => (
                  <tr key={c.id}>
                    <td>{COMMANDS.find(([t]) => t === c.type)?.[1] ?? nice(c.type)}</td>
                    <td>
                      <Status value={c.status} />
                    </td>
                    <td className="small-text">{when(c.issued_at)}</td>
                    <td>{c.result_detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <Empty icon={History}>{t("No commands sent to this device yet.")}</Empty>
          )}
        </Section>
      </>
    ),
    settings: () => (
      <Section title={t("Settings on the device")} icon={SlidersHorizontal}>
        {report ? (
          <table>
            <thead>
              <tr>
                <th>{t("Setting")}</th>
                <th>{t("Id")}</th>
                <th>{t("Applies to")}</th>
                <th>{t("State")}</th>
                <th>{t("Detail")}</th>
              </tr>
            </thead>
            <tbody>
              {report.settings.map((s) => (
                <tr key={s.type + s.id + (s.scope ?? "")}>
                  <td>
                    {types?.items.find((t) => t.type === s.type)?.schema.title ?? s.type}
                    <div className="mono muted small-text">{s.type}</div>
                  </td>
                  <td>
                    {appName(s.type, s.id) ?? s.id}
                    {appName(s.type, s.id) && <div className="mono muted small-text">{s.id}</div>}
                  </td>
                  <td>{scopeLabel(s.scope)}</td>
                  <td>
                    <Status value={s.state} />
                  </td>
                  <td>{s.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty icon={SlidersHorizontal}>{t("No report from this device yet.")}</Empty>
        )}
      </Section>
    ),
    effective: () => <EffectivePolicyView deviceId={id} canSetup={canSetup} />,
    compliance: () => (
      <Section title={t("Compliance")} icon={ClipboardCheck}>
        <DeviceCompliance deviceId={id} />
      </Section>
    ),
    "security-tools": () => (
      <Section title={t("Security tools")} icon={ShieldCheck}>
        {inv && <DeviceSecurityTools section={sectionData(inv, "security_tools")} />}
      </Section>
    ),
    ransomware: () => (
      <Section title={t("Ransomware")} icon={FileWarning}>
        <RansomwareIncidents deviceId={id} canManage={canManageRansomware} />
      </Section>
    ),
    usb: () => <DeviceUsb deviceId={id} canManage={canManageUsb} />,
    services: () => (
      <Section title={d?.platform === "linux" ? t("Linux services") : t("Windows services")} icon={Cog}>
        <DeviceServices os={d?.platform === "linux" ? "linux" : "windows"} section={sectionData(inv, d?.platform === "linux" ? "systemd_units" : "services")} report={report} />
      </Section>
    ),
    "app-origins": () => (
      <Section title={t("Where apps came from")} icon={Route}>
        <DeviceAppProvenance deviceId={id} />
      </Section>
    ),
    "app-control": () => (
      <Section title={t("App control")} icon={ShieldBan}>
        <DeviceAppControl deviceId={id} />
      </Section>
    ),
    signin: () => (
      <>
        {canSeeUsers && <DeviceSignin deviceId={id} />}
        {d.platform !== "android" && <DeviceSigninFactors deviceId={id} canReset={canResetFactors} />}
      </>
    ),
    "local-accounts": () => <DevicePasswordReset deviceId={id} platform={d.platform} canReset={canResetPasswords} canResetFactors={canResetFactors} />,
    sync: () => (
      <Section title={t("Settings sync")} icon={CloudCog}>
        <DeviceSyncLinks deviceId={id} canManage={canManageSync} />
      </Section>
    ),
    "admin-rights": () => (
      <Section title={t("Temporary admin rights")} icon={UserCog}>
        <DeviceAdminRights deviceId={id} platform={d.platform} />
      </Section>
    ),
    passwords: () => (
      <Section title={d.platform === "android" ? t("Credential vault") : t("Local admin passwords")} icon={KeyRound}>
        <CredentialVault deviceId={id} />
      </Section>
    ),
    bitlocker: () => (
      <Section title={t("BitLocker recovery keys")} icon={KeyRound}>
        <CredentialVault deviceId={id} kind="bitlocker" />
      </Section>
    ),
    "offline-codes": () => (
      <>
        <Section title={t("Offline unlock code")} icon={LockKeyhole}>
          <p className="hint">{t("Ask the user for the challenge shown on the device's unlock screen. The request is audited with your name.")}</p>
          <div className="row">
            <select value={unlock.action} onChange={(e) => setUnlock({ ...unlock, action: e.target.value })}>
              {UNLOCK_ACTIONS.map(([v, l]) => (
                <option key={v} value={v}>
                  {l}
                </option>
              ))}
            </select>
            <input placeholder={t("8-digit challenge")} inputMode="numeric" value={unlock.challenge} onChange={(e) => setUnlock({ ...unlock, challenge: e.target.value.replace(/\D/g, "") })} maxLength={8} />
            <button className="primary" onClick={getCode} disabled={unlock.challenge.length !== 8}>
              <KeyRound aria-hidden="true" />
              {t("Get code")}
            </button>
          </div>
          {code && (
            <p className="code">
              {code.slice(0, 4)} {code.slice(4)}
            </p>
          )}
        </Section>
        {d.status !== "retired" && (
          <Section title={t("Break-glass codes")} icon={KeyRound}>
            <CredentialVault deviceId={id} kind="breakglass" />
          </Section>
        )}
      </>
    ),
    scripts: () =>
      scriptPerms && (
        <Section title={t("Scripts")} icon={SquareTerminal}>
          <DeviceScripts deviceId={id} platform={d.platform} perms={scriptPerms} go={go} />
        </Section>
      ),
    location: () => (
      <Section title={t("Location")} icon={MapPin}>
        <DeviceLocation deviceId={id} personal={d.management_mode === "byod_work_profile"} canLostMode={canLostMode} />
      </Section>
    ),
    reinstall: () => (
      <Section title={t("Reinstall from the network")} icon={RotateCcw}>
        <DeviceReinstall deviceId={id} platform={d.platform} canManage={canManageBoot} />
      </Section>
    ),
    inventory: () => (
      <>
      {d.platform === "linux" && !asOfIso && <DeviceHelmApps id={id} />}
      <Section
        title={t("Inventory")}
        icon={Cpu}
        actions={
          <>
            <label className="small-text">
              {t("As it was on")}{" "}
              <input type="datetime-local" value={asOf} onChange={(e) => setAsOf(e.target.value)} />
            </label>
            {asOf && <button onClick={() => setAsOf("")}>{t("Back to now")}</button>}
            {shownInv && Object.keys(shownInv.sections ?? {}).length > 0 && <JsonSwitch json={invJson} onChange={setInvJson} />}
          </>
        }
      >
        {asOfIso && <Note>{t("The inventory as the server held it on {date}. Sections the device hadn't reported by then are missing.", { date: fmtDateTime(asOfIso) })}</Note>}
        {shownInv && <Inventory sections={shownInv.sections ?? {}} json={invJson} skip={INVENTORY_ELSEWHERE} />}
      </Section>
      </>
    ),
    timeline: () => <DeviceTimeline id={id} />,
    connection: () => <NetworkReports deviceId={id} />,
  };
  const desktop = d.platform !== "android";
  const live = d.status !== "retired";
  const node = (sid: string, label: string, icon: LucideIcon, on: unknown = true): SideNode[] => (on ? [{ id: sid, label, icon, route: `device/${id}/${sid}` }] : []);
  const groups: SideGroup[] = [
    {
      id: "status",
      label: t("Status"),
      nodes: [
        ...node("overview", t("Overview"), Info),
        ...node("settings", t("Settings on the device"), SlidersHorizontal),
        ...node("effective", t("Effective policy"), GitMerge),
        ...node("compliance", t("Compliance"), ClipboardCheck, desktop),
        ...node("inventory", t("Inventory"), Cpu),
        ...node("timeline", t("Timeline"), History),
        ...node("connection", t("Connection"), Wifi, d.platform !== "android"),
      ],
    },
    {
      id: "security",
      label: t("Security"),
      nodes: [
        ...node("security-tools", t("Security tools"), ShieldCheck),
        ...node("ransomware", t("Ransomware"), FileWarning, canSeeRansomware && (d.platform === "windows" || d.platform === "linux")),
        ...node("usb", t("USB devices"), Usb, canSeeUsb && (d.platform === "windows" || d.platform === "linux")),
        ...node("services", t("Windows services"), Cog, d.platform === "windows" && sectionData(inv, "services") !== undefined),
        ...node("services", t("Linux services"), Cog, d.platform === "linux" && sectionData(inv, "systemd_units") !== undefined),
        ...node("app-control", t("App control"), ShieldBan, live),
        ...node("app-origins", t("Where apps came from"), Route),
      ],
    },
    {
      id: "accounts",
      label: t("People and accounts"),
      nodes: [
        ...node("signin", t("User sign-in"), LogIn, canSeeUsers || desktop),
        ...node("local-accounts", d.platform === "android" ? t("Passcode reset") : t("Local accounts"), KeyRound, live && d.platform !== "freebsd"),
        ...node("admin-rights", t("Temporary admin rights"), UserCog, d.platform === "windows" || d.platform === "linux"),
        ...node("sync", t("Settings sync"), CloudCog, canSeeSync && live && d.platform !== "freebsd"),
      ],
    },
    {
      id: "secrets",
      label: t("Passwords and codes"),
      nodes: [
        ...node("passwords", desktop ? t("Local admin passwords") : t("Credential vault"), KeyRound),
        ...node("bitlocker", t("BitLocker recovery keys"), KeyRound, d.platform === "windows"),
        ...node("offline-codes", t("Offline and break-glass codes"), LockKeyhole),
      ],
    },
    {
      id: "actions",
      label: t("Actions"),
      nodes: [...node("scripts", t("Scripts"), SquareTerminal, desktop && live && scriptPerms?.view), ...node("location", t("Location"), MapPin, canLocate && live && d.platform === "android"), ...node("reinstall", t("Reinstall from the network"), RotateCcw, desktop && live)],
    },
  ].filter((g) => g.nodes.length > 0);
  const nodes = groups.flatMap((g) => g.nodes);
  const current = nodes.find((n) => n.id === tab) ?? nodes[0];
  return (
    <>
      <div className="crumbs">
        <a href="#/devices">{t("Devices")}</a> / {d.hostname ?? d.id.slice(0, 8)}
      </div>
      <section className="device-hero">
        <PlatformIcon platform={d.platform} size={34} />
        <div className="device-hero-text">
          <h1>{d.hostname ?? d.id}</h1>
          <p className="muted">
            {t("{os} · last check-in {when}", { os: osName(d), when: when(d.last_seen) })}
          </p>
          <DeviceLinks device={d} groups={allGroups} />
        </div>
        <div className="device-hero-badges">
          <Status value={d.compliance} />
          <Status value={d.status} />
        </div>
      </section>
      <section>
        <div className="buttons">
          {commandsFor(d).map(([c, label, I, bad]) => (
            <button key={c} className={bad ? "danger" : ""} onClick={() => send(c)}>
              <I aria-hidden="true" />
              {label}
            </button>
          ))}
          {canRename && (
            <button onClick={() => setRenaming(true)}>
              <Pencil aria-hidden="true" />
              {t("Rename")}
            </button>
          )}
          {d.status !== "retired" && (
            <button onClick={() => setReplacing(true)}>
              <ArrowLeftRight aria-hidden="true" />
              {t("Replace device")}
            </button>
          )}
        </div>
        <Msg msg={msg} />
      </section>
      <DeviceRemovalRequest deviceId={d.id} canDecide={canWipe} onChange={reloadCmds} />
      {d.status !== "retired" && <ReconnectNotice deviceId={id} canReconnect={canReconnect} />}
      {renaming && (
        <RenamePanel
          device={d}
          mdmSection={sectionData(inv, "mdm")}
          onCancel={() => setRenaming(false)}
          onDone={(m) => {
            setRenaming(false);
            setMsg(m);
            reload();
            reloadCmds();
          }}
        />
      )}
      {replacing && (
        <ReplacePanel
          deviceId={d.id}
          platform={d.platform}
          onCancel={() => setReplacing(false)}
          onDone={(m) => {
            setReplacing(false);
            setMsg(m);
          }}
        />
      )}
      {unenrolling && (
        <UnenrollPanel
          deviceId={d.id}
          platform={d.platform}
          mdmSection={sectionData(inv, "mdm")}
          onCancel={() => setUnenrolling(false)}
          onDone={(m) => {
            setUnenrolling(false);
            setMsg(m);
            reloadCmds();
          }}
        />
      )}
      {(d.waiting_reports ?? 0) > 0 && <Note>{tn(d.waiting_reports ?? 0, "{n} report of this device is waiting to be applied, so this page may be a little behind.", "{n} reports of this device are waiting to be applied, so this page may be a little behind.")}</Note>}
      {d.status === "retired" && keptAtUnenroll.length > 0 && (
        <Note>
          {t("Unenrolled with the security hardening kept: {list}", { list: keptAtUnenroll.join(", ") })}
        </Note>
      )}
      <TreeLayout label={t("Parts of this device")} active={current.id} search={{ label: t("Find on this device"), value: q, onChange: setQ }} groups={filterGroups(groups, q)}>
        {sections[current.id]?.()}
      </TreeLayout>
    </>
  );
}

// ---- groups ----

/** The policies of a device or user group with version and priority, and Save and sign. */
export function GroupAssignments({ base, id, priority, onRevision }: { base: "device-groups" | "user-groups"; id: string; priority: number; onRevision?: (rev: number | null) => void }) {
  const [policies] = useLoad<Policy[]>("/policies");
  const [assign, setAssign] = useState<{ policy_id: string; version: number; priority: number }[]>([]);
  const [msg, setMsg] = useState<Flash>(null);
  useEffect(() => {
    let stale = false;
    api
      .get<{ revision: number | null; assignments: { policy_id: string; version: number; priority: number }[] }>(`/${base}/${id}/policies`)
      .then((r) => {
        if (stale) return;
        setAssign(r.assignments.map(({ policy_id, version, priority }) => ({ policy_id, version, priority })));
        onRevision?.(r.revision);
      })
      .catch((e) => !stale && setMsg(fail(e)));
    return () => {
      stale = true;
    };
  }, [base, id]);
  const save = async () => {
    try {
      const r = await api.put<{ revision: number }>(`/${base}/${id}/policies`, { assignments: assign });
      onRevision?.(r.revision);
      setMsg(t("Signed group manifest revision {revision}. Devices pick it up at their next sync.", { revision: r.revision }));
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <>
      <p className="hint">{t("Higher priority wins when two policies set the same thing. To roll back, choose an older version and save.")}</p>
      <table>
        <thead>
          <tr>
            <th>{t("Policy")}</th>
            <th>{t("Version")}</th>
            <th>{t("Priority")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {assign.map((a, i) => {
            const p = policies?.find((x) => x.id === a.policy_id);
            return (
              <tr key={a.policy_id}>
                <td>
                  <ObjLink kind="policy" id={p ? a.policy_id : null}>
                    {p?.name ?? a.policy_id}
                  </ObjLink>
                </td>
                <td>
                  <select value={a.version} onChange={(e) => setAssign(assign.map((x, j) => (j === i ? { ...x, version: Number(e.target.value) } : x)))}>
                    {Array.from({ length: p?.latest_version ?? a.version }, (_, k) => k + 1)
                      .reverse()
                      .map((v) => (
                        <option key={v} value={v}>
                          v{v}
                        </option>
                      ))}
                  </select>
                </td>
                <td>
                  <input type="number" value={a.priority} onChange={(e) => setAssign(assign.map((x, j) => (j === i ? { ...x, priority: Number(e.target.value) } : x)))} />
                </td>
                <td>
                  <button className="icon-only" title={t("Remove")} onClick={() => setAssign(assign.filter((_, j) => j !== i))}>
                    <Trash2 aria-hidden="true" />
                  </button>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <select
        value=""
        onChange={(e) => {
          const p = policies?.find((x) => x.id === e.target.value);
          if (p?.latest_version) setAssign([...assign, { policy_id: p.id, version: p.latest_version, priority }]);
        }}
      >
        <option value="">{t("Add a policy…")}</option>
        {policies
          ?.filter((p) => p.latest_version && !assign.some((a) => a.policy_id === p.id))
          .map((p) => (
            <option key={p.id} value={p.id}>
              {p.name} (v{p.latest_version})
            </option>
          ))}
      </select>
      <button className="primary" onClick={save}>
        <ShieldCheck aria-hidden="true" />
        {t("Save and sign")}
      </button>
      <Msg msg={msg} />
    </>
  );
}

/** Groups, at `#/groups/<id>`: the groups in a tree with a search, the open one beside it. */
export function Groups({ id: sel, go }: { id?: string; go: Go }) {
  const [groups, err, reload] = useLoad<Group[]>("/device-groups");
  const [name, setName] = useState("");
  const [q, setQ] = useState("");
  const [rev, setRev] = useState<number | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [groupView, setGroupView] = useState<"assign" | "effective">("assign");

  useEffect(() => {
    setGroupView("assign");
    setRev(null);
  }, [sel]);
  const remove = async (id: string) => {
    const g = groups?.find((x) => x.id === id);
    if (!confirm(t("Delete the group {name}? Its enrollment tokens stop working and its policy assignments, rollout rules and approvals are removed. Its history stays in the audit log. Only a group without active devices can be deleted.", { name: g?.name ?? id }))) return;
    try {
      await api.del(`/device-groups/${id}`);
      setMsg(t("Group {name} deleted.", { name: g?.name ?? id }));
      reload();
      go("groups");
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const create = async () => {
    try {
      const g = await api.post<Group>("/device-groups", { name });
      setName("");
      reload();
      go(`groups/${g.id}`);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <TreeLayout
      label={t("Device groups")}
      active={sel}
      search={{ label: t("Find a group"), value: q, onChange: setQ }}
      groups={filterGroups([{ id: "groups", nodes: (groups ?? []).map((g) => ({ id: g.id, label: g.name, icon: Boxes, route: `groups/${g.id}` })) }], q)}
      foot={
        <form
          className="settings-tree-add"
          onSubmit={(e) => {
            e.preventDefault();
            void create();
          }}
        >
          <input aria-label={t("New group name")} placeholder={t("New group name")} value={name} onChange={(e) => setName(e.target.value)} />
          <button disabled={!name.trim()}>
            <Plus aria-hidden="true" />
            {t("Create")}
          </button>
        </form>
      }
    >
      <Err msg={err} />
      {!sel && <Msg msg={msg} />}
      {!sel && groups && <Empty icon={Boxes}>{groups.length ? t("Pick a group to see and change its policies.") : t("No groups yet. Name one to create it.")}</Empty>}
      {sel && (
        <Section
          title={t("Policies of {v1}", { v1: groups?.find((g) => g.id === sel)?.name })}
          icon={FileSliders}
          actions={
            <>
              <span className="tag">{t("revision {rev}", { rev: rev ?? t("none") })}</span>
              <InnerLink className="button" href={devicesHref({ group: sel })}>
                <MonitorSmartphone aria-hidden="true" />
                {t("Devices in this group")}
              </InnerLink>
              <button className="danger" onClick={() => remove(sel)}>
                <Trash2 aria-hidden="true" />
                {t("Delete group")}
              </button>
            </>
          }
        >
          <div className="tabs" role="tablist">
            <button role="tab" aria-selected={groupView === "assign"} className={groupView === "assign" ? "tab active" : "tab"} onClick={() => setGroupView("assign")}>
              <FileSliders size={16} aria-hidden="true" /> {t("Assignments")}
            </button>
            <button role="tab" aria-selected={groupView === "effective"} className={groupView === "effective" ? "tab active" : "tab"} onClick={() => setGroupView("effective")}>
              <GitMerge size={16} aria-hidden="true" /> {t("Effective policy")}
            </button>
          </div>
          {groupView === "effective" ? (
            <EffectivePolicyView key={sel} groupId={sel} />
          ) : (
            <>
              <GroupAssignments key={sel} base="device-groups" id={sel} priority={10} onRevision={setRev} />
              <Msg msg={msg} />
            </>
          )}
        </Section>
      )}
      {sel && groupView === "assign" && <GroupPacing key={sel} groupId={sel} />}
    </TreeLayout>
  );
}

// ---- policies ----

export function Policies({ go }: { go: Go }) {
  const [rows, err, reload] = useLoad<Policy[]>("/policies");
  const paged = usePaged(rows, "policies");
  // Apps added to a policy that wait for an approved version (needs app.view; without it, none).
  const [catalog] = useLoad<CatalogApp[]>("/apps");
  const waiting = useMemo(() => waitingCounts(catalog ?? []), [catalog]);
  const [name, setName] = useState("");
  return (
    <>
    <Section
      title={t("All policies")}
      icon={FileSliders}
      actions={
        <button disabled={!rows?.length} onClick={() => go("policy-merge")}>
          <GitMerge aria-hidden="true" />
          {t("Compare and merge")}
        </button>
      }
    >
      <Err msg={err} />
      {rows && rows.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Policy")}</th>
              <th>{t("Platforms")}</th>
              <th>{t("Version")}</th>
            </tr>
          </thead>
          <tbody>
            {paged.page.map((p) => (
              <tr key={p.id} className="click" onClick={() => go(`policy/${p.id}`)}>
                <td>
                  <div className="device-cell">
                    <span className="row-icon">
                      <FileSliders size={18} aria-hidden="true" />
                    </span>
                    <div>
                      <strong>
                        <ObjLink kind="policy" id={p.id}>
                          {p.name}
                        </ObjLink>
                      </strong>
                      {p.description && <div className="muted small-text">{p.description}</div>}
                      {waiting.has(p.id) && <div className="small-text warn-text">{tn(waiting.get(p.id)!, "{n} app pending", "{n} apps pending")}</div>}
                    </div>
                  </div>
                </td>
                <td>
                  <PolicyPlatforms id={p.id} version={p.latest_version} />
                </td>
                <td>
                  {p.latest_version ? <span className="tag">v{p.latest_version}</span> : <span className="muted">{t("not published")}</span>}
                  {p.draft && (
                    <span className="tag" title={t("Draft saved by {who} {when}", { who: p.draft.updated_by, when: when(p.draft.updated_at) })}>
                      {t("Draft")}
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {paged.pager}
      {rows?.length === 0 && <Empty icon={FileSliders}>{t("No policies yet. Name one below to start.")}</Empty>}
      <div className="row">
      <input placeholder={t("New policy name")} value={name} onChange={(e) => setName(e.target.value)} />
      <button
        disabled={!name}
        onClick={async () => {
          const p = await api.post<Policy>("/policies", { name });
          setName("");
          reload();
          go(`policy/${p.id}`);
        }}
      >
        <FilePlus2 aria-hidden="true" />
        {t("Create policy")}
      </button>
      </div>
    </Section>
    <PolicyTemplates go={go} onCreated={reload} />
    </>
  );
}

/** Ready-made policies: creating one makes a normal policy and publishes its first version. */
function PolicyTemplates({ go, onCreated }: { go: Go; onCreated: () => void }) {
  // The summary leaves out the settings: the CIS templates' compliance profiles make the full
  // list several megabytes. A template's settings are fetched when it is used or exported.
  const [templates, err] = useLoad<{ items: PolicyTemplateSummary[] }>("/policy-templates?summary=true");
  const [types] = useLoad<{ items: SettingType[] }>("/setting-types");
  const exportSettings = (name: string, settings: Setting[], f: "xlsx" | "csv") =>
    saveSheets(name, [settingsSheet(t("Settings"), settings, (x) => types?.items.find((i) => i.type === x)?.schema)], f);
  const exportTemplate = async (s: PolicyTemplateSummary, f: "xlsx" | "csv") => {
    try {
      const tpl = await api.get<PolicyTemplate>(`/policy-templates/${encodeURIComponent(s.id)}`);
      exportSettings(tpl.name, tpl.settings, f);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [platform, setPlatform] = useState("");
  const [open, setOpen] = useState<Set<string>>(new Set());
  const use = async (s: PolicyTemplateSummary) => {
    setBusy(s.id);
    setMsg(null);
    try {
      const tpl = await api.get<PolicyTemplate>(`/policy-templates/${encodeURIComponent(s.id)}`);
      const p = await api.post<Policy>("/policies", { name: tpl.name, description: tpl.description });
      onCreated();
      // Declined warnings leave the new policy without a version: open it either way.
      await publishWithConfirm(p.id, tpl.settings);
      go(`policy/${p.id}`);
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(null);
    }
  };
  if (!templates?.items.length) return <Err msg={err} />;
  const shown = templates.items.filter((x) => !platform || x.platforms?.includes(platform));
  const families: [string, string][] = [
    ["cis-", t("CIS hardening")],
    ["nist-", "NIST SP 800-53"], // i18n-ignore: names of standards
    ["pci-", "PCI DSS"], // i18n-ignore
    ["stig-", "DISA STIG"], // i18n-ignore
  ];
  const groups: [string, PolicyTemplateSummary[]][] = [
    ...families.map(([prefix, title]): [string, PolicyTemplateSummary[]] => [title, shown.filter((x) => x.id.startsWith(prefix))]),
    [t("Other templates"), shown.filter((x) => !families.some(([prefix]) => x.id.startsWith(prefix)))],
  ];
  const toggle = (id: string) =>
    setOpen((o) => {
      const n = new Set(o);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  return (
    <Section title={t("Start from a template")} icon={LayoutTemplate}>
      <p className="muted">
        {t("Each template creates a policy and publishes its first version. Nothing changes on devices until you assign it to a group, and you can edit it first.")}
      </p>
      <p className="muted">
        {t("CIS hardening templates follow the CIS Benchmarks at Level 1 (essential) or Level 2 (stricter). Their settings enforce what MyDM can change; their compliance profile tests every listed recommendation and reports the rest on the Compliance page. Try them on a test group first.")}
      </p>
      <p className="muted">
        {t("NIST SP 800-53 and PCI DSS templates cover the controls a device can meet by its settings; the rest of either standard is work for people. To follow two of them, use Compare and choose Everything, stricter wins.")}
      </p>
      <div className="tabs">
        {["", "windows", "linux", "freebsd", "android"].map((p) => (
          <button key={p} className={platform === p ? "tab active" : "tab"} onClick={() => setPlatform(p)}>
            {p ? (
              <>
                <PlatformIcon platform={p} /> {platformLabel(p)}
              </>
            ) : (
              <>
                <Laptop size={16} aria-hidden="true" /> {t("All platforms")}
              </>
            )}
          </button>
        ))}
      </div>
      <Msg msg={msg} />
      {groups
        .filter(([, list]) => list.length)
        .map(([title, list]) => (
          <Fragment key={title}>
            <h3 className="template-group">{title}</h3>
            <div className="template-grid">
              {list.map((tpl) => (
                <div key={tpl.id} className="template-card">
                  <div className="template-head">
                    <CategoryIcon category={tpl.category} />
                    <strong>{tpl.name}</strong>
                  </div>
                  {tpl.benchmark && (
                    <span className="muted small-text">
                      {tpl.benchmark.title} {tpl.benchmark.version}
                      {tpl.benchmark.profile ? ` · ${tpl.benchmark.profile}` : ""}
                    </span>
                  )}
                  {tpl.description && (
                    <p className={open.has(tpl.id) ? "muted small-text" : "muted small-text clamp"}>{tpl.description}</p>
                  )}
                  {tpl.description && tpl.description.length > 240 && (
                    <button className="link small-text" onClick={() => toggle(tpl.id)}>
                      {open.has(tpl.id) ? t("Show less") : t("Show more")}
                    </button>
                  )}
                  <div className="template-foot">
                    <Platforms list={tpl.platforms} />
                    <span className="muted small-text">{tn(tpl.setting_count, "{n} setting", "{n} settings")}</span>
                    {tpl.rule_count > 0 && <span className="muted small-text">{tn(tpl.rule_count, "{n} check", "{n} checks")}</span>}
                  </div>
                  <div className="template-actions">
                    <button className="small" title={t("Compare this template with a policy or another template, and merge them")} onClick={() => go(`policy-merge/t.${tpl.id}/-`)}>
                      <GitMerge aria-hidden="true" />
                      {t("Compare")}
                    </button>
                    <ExportButtons label={t("Export this template's settings")} onExport={(f) => exportTemplate(tpl, f)} />
                    <button disabled={busy !== null} onClick={() => use(tpl)}>
                      <FilePlus2 aria-hidden="true" />
                      {busy === tpl.id ? t("Creating…") : t("Use template")}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </Fragment>
        ))}
    </Section>
  );
}

const CATEGORY_ICONS: Record<string, LucideIcon> = {
  Agent: Bot,
  Apps: Package,
  "Virtual machines": Boxes,
  Device: Smartphone,
  "Device naming": Tag,
  Network: Wifi,
  Security: ShieldCheck,
  Updates: Download,
};

/** Icon for a setting's x-category. */
export function CategoryIcon({ category }: { category?: string }) {
  const I = (category && CATEGORY_ICONS[category]) || SlidersHorizontal;
  return (
    <span className="row-icon" title={category}>
      <I size={18} aria-hidden="true" />
    </span>
  );
}


const policyPlatformCache = new Map<string, Promise<string[]>>();

/** Platforms of a policy's latest version, for the policy list. */
function PolicyPlatforms({ id, version }: { id: string; version?: number }) {
  const [list, setList] = useState<string[] | null>(null);
  useEffect(() => {
    if (!version) return;
    const key = `${id}@${version}`;
    if (!policyPlatformCache.has(key)) {
      policyPlatformCache.set(
        key,
        Promise.all([api.get<{ policy: { settings: Setting[] } }>(`/policies/${id}/versions/${version}`), api.get<{ items: SettingType[] }>("/setting-types")]).then(([v, t]) =>
          platformsOf(v.policy.settings, (x) => t.items.find((i) => i.type === x)?.schema),
        ),
      );
    }
    policyPlatformCache.get(key)!.then(setList, () => setList([]));
  }, [id, version]);
  return list ? <Platforms list={list} /> : null;
}

function PolicyInfo({ id, name, description, platforms, onSaved }: { id: string; name: string; description?: string; platforms: string[]; onSaved: () => void }) {
  const saved = { name, description: description ?? "" };
  const [f, setF] = useState(saved);
  const [msg, setMsg] = useState<Flash>(null);
  const changes = formChanges(saved, f, { name: t("Name"), description: t("Description") });
  return (
    <>
      <p className="applies">
        {t("Applies to:")} {platforms.length ? <Platforms list={platforms} /> : <span className="muted">{t("no settings yet")}</span>}
      </p>
      <label className="field">
        <span className="label">{t("Name")}</span>
        <input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />
      </label>
      <label className="field">
        <span className="label">
          {t("Description")}<small className="hint">{t("What the policy is for and which devices should get it.")}</small>
        </span>
        <textarea rows={2} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} />
      </label>
      <SaveBar title={t("Name and description")} open={changes.length > 0} changes={changes} onDiscard={() => setF(saved)} msg={msg} onCloseMsg={() => setMsg(null)}>
        <button
          className="primary"
          onClick={async () => {
            try {
              await api.patch(`/policies/${id}`, { name: f.name, description: f.description });
              setMsg(t("Saved."));
              onSaved();
            } catch (e) {
              setMsg(fail(e));
            }
          }}
        >
          <Save aria-hidden="true" />
          {t("Save name and description")}
        </button>
      </SaveBar>
    </>
  );
}

/** Where an Android setting applies on phones with a work profile (contract §31). Fully managed
 * phones apply "device" settings and report the other scopes not allowed. */
function SettingScope({ s, onChange }: { s: Setting; onChange: (scope: string | undefined) => void }) {
  return (
    <p className="applies">
      <label>
        {t("On Android phones with a work profile:")}{" "}
        <select value={s.scope ?? "device"} onChange={(e) => onChange(e.target.value === "device" ? undefined : e.target.value)}>
          {["device", "work_profile", "personal"].map((x) => (
            <option key={x} value={x}>
              {scopeLabel(x)}
            </option>
          ))}
        </select>
      </label>{" "}
      <span className="muted">{t("Personal side: only passcode, screen lock and, on company-owned phones, restrictions and system updates.")}</span>
    </p>
  );
}

const settingAnchor = (i: number) => `policy-setting-${i}`;
const scrollToId = (id: string) => document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });

/** Which platforms a setting is sent to, with a choice when its type works on more than one. */
function SettingPlatforms({ s, sch, onChange }: { s: Setting; sch?: SettingType["schema"]; onChange: (p: string[] | undefined) => void }) {
  const possible = possiblePlatforms(sch);
  const on = settingPlatforms(s, sch);
  if (possible.length < 2) {
    return (
      <p className="applies">
        {t("Applies to:")} <Platforms list={possible} /> <span className="muted">{t("Other devices skip this setting.")}</span>
      </p>
    );
  }
  return (
    <p className="applies">
      {t("Applies to:")}
      {possible.map((p) => (
        <label key={p} className="check">
          <input
            type="checkbox"
            checked={on.includes(p)}
            disabled={on.includes(p) && on.length === 1}
            onChange={(e) => {
              const next = e.target.checked ? possible.filter((x) => x === p || on.includes(x)) : on.filter((x) => x !== p);
              // The default leaves out platforms that are only reached when ticked.
              onChange(next.length === possible.length && !sch?.["x-optional-platforms"] ? defaultPlatforms(sch) : next);
            }}
          />
          <PlatformIcon platform={p} size={14} /> {platformLabel(p)}
        </label>
      ))}
      <span className="muted">{t("Devices of an unticked platform skip this setting.")}</span>
    </p>
  );
}

/** GET /api/v1/setting-types/support: devices whose agent reports it can't run a type. */
type SettingSupport = {
  devices: number;
  reporting: number;
  items: { type: string; reporting: number; unsupported: number; examples: { id: string; hostname?: string | null; os_version?: string | null }[] }[];
};

/** Under a setting in the policy editor: which devices would only report it unsupported. */
function UnsupportedNote({ item }: { item?: SettingSupport["items"][number] }) {
  if (!item || item.unsupported === 0) return null;
  const names = item.examples.map((d) => d.hostname || d.id.slice(0, 8)).join(", ");
  return (
    <Note tone="bad">
      {tn(
        item.unsupported,
        "One of {reporting} reporting devices can't run this setting and reports it unsupported ({names}). Older Windows (7, 8, 8.1) can't run some settings.",
        "{n} of {reporting} reporting devices can't run this setting and report it unsupported ({names}). Older Windows (7, 8, 8.1) can't run some settings.",
        { reporting: String(item.reporting), names },
      )}
    </Note>
  );
}

/** The side list's group of apps that wait to go into the policy (a key no category has). */
const PENDING = "\0pending";

export function PolicyEditor({ id, canPublish = true, canApprove = false }: { id: string; canPublish?: boolean; canApprove?: boolean }) {
  // Which settings are catalog apps, and what waits to go in (needs app.view; without it, none).
  const [catalog, catalogErr, reloadCatalog] = useLoad<CatalogApp[]>("/apps");
  const [detail, err, reload] = useLoad<Policy & { versions: { version: number; published_at: string; published_by: string }[] }>(`/policies/${id}`);
  const [types] = useLoad<{ items: SettingType[] }>("/setting-types");
  const [templates] = useLoad<{ items: PolicyTemplateSummary[] }>("/policy-templates?summary=true");
  // Which setting types devices report they can't run (e.g. Windows 7). Older agents don't
  // report, so a type nobody reports on is never hidden. Needs device.view; without it, null.
  const [support] = useLoad<SettingSupport>("/setting-types/support");
  const [showAllTypes, setShowAllTypes] = useState(false);
  const [settings, setSettings] = useState<Setting[]>([]);
  // The unpublished draft (docs/design/policy-drafts-and-install-plans.md) and whether the
  // editor holds changes not saved in it yet.
  const [draft, setDraft] = useState<PolicyDraft | null>(null);
  // A stacked policy's layers and exceptions: the editor then holds only its own settings.
  const [stack, setStack] = useState<PolicyStack | null>(null);
  const [dirty, setDirty] = useState(false);
  // The settings as last saved (the draft, else the latest version) and as published: what
  // Discard goes back to, and what the list of changes compares with.
  const [saved, setSaved] = useState<Setting[]>([]);
  const [published, setPublished] = useState<Setting[] | null>(null);
  const edit = (next: Setting[]) => {
    setSettings(next);
    setDirty(true);
    // "Saved" no longer holds; an error stays until it is closed or the next try.
    setMsg((m) => (typeof m === "string" ? null : m));
  };
  const [loadedFrom, setLoadedFrom] = useState<number | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [only, setOnly] = useState<string>("");
  const supportFor = (type: string) => support?.items.find((x) => x.type === type);
  // No reporting device of the type's platforms can run it.
  const noneCanRun = (type: string) => {
    const x = supportFor(type);
    return !!x && x.reporting > 0 && x.unsupported === x.reporting;
  };
  const [servicePicker, setServicePicker] = useState<ServiceOs | null>(null);
  const [picking, setPicking] = useState(false);
  const [navQ, setNavQ] = useState("");
  const [closed, setClosed] = useState<string[]>([]);
  const addType = (x: SettingType) => {
    setPicking(false);
    if (x.schema["x-editor"] === "services") {
      setServicePicker(serviceOs(x.type));
      return;
    }
    const next = [...settings, { type: x.type, id: "default", platforms: defaultPlatforms(x.schema), value: initialValue(x.schema) }];
    edit(next);
    setOnly("");
    setTimeout(() => scrollToId(settingAnchor(next.length - 1)), 50);
  };
  const removePolicy = async () => {
    if (!detail) return;
    if (!confirm(t("Delete the policy {name}? Only a policy that no device group has assigned can be deleted. Its published versions and history stay; its name can be used again.", { name: detail.name }))) return;
    try {
      await api.del(`/policies/${id}`);
      location.hash = "#/policies";
    } catch (e) {
      setMsg(fail(e));
    }
  };

  // Start from the draft when there is one, else from the latest version.
  useEffect(() => {
    if (!detail || loadedFrom === (detail.latest_version ?? 0)) return;
    const latest = detail.latest_version ?? 0;
    // A stacked version's payload holds the resolved settings; its own settings come with the stack.
    const loadVersion = () => api.get<{ policy: { settings: Setting[] }; stack?: PolicyStack | null }>(`/policies/${id}/versions/${latest}`);
    const version = () => loadVersion().then((v) => (v.stack ? (v.stack.own ?? []) : editable(v.policy.settings)));
    api
      .get<PolicyDraft>(`/policies/${id}/draft`)
      .then((d) => {
        setDraft(d);
        setStack(d.stack ?? null);
        setSettings(d.settings);
        setSaved(d.settings);
        setDirty(false);
        setLoadedFrom(latest);
        if (latest) version().then(setPublished, () => setPublished(null));
        else setPublished([]);
      })
      .catch(() => {
        setDraft(null);
        if (!latest) {
          setSaved([]);
          setPublished([]);
          setLoadedFrom(0);
          return;
        }
        loadVersion().then((full) => {
          const v = full.stack ? (full.stack.own ?? []) : editable(full.policy.settings);
          setStack(full.stack ? { layers: full.stack.layers, exceptions: full.stack.exceptions } : null);
          setSettings(v);
          setSaved(v);
          setPublished(v);
          setDirty(false);
          setLoadedFrom(latest);
        });
      });
  }, [detail, id, loadedFrom]);

  const schemaFor = (t: string) => types?.items.find((x) => x.type === t)?.schema;
  const clean = (list: Setting[]) =>
    list.map((s) => {
      const sch = schemaFor(s.type);
      return { ...s, value: sch ? (prune(s.value as Json, sch) ?? {}) : s.value };
    });
  const cleaned = () => clean(settings);
  const changes = useMemo(
    () => ((dirty || draft) && published && types ? policyChanges(clean(published), clean(settings), schemaFor) : null),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [dirty, !!draft, published, settings, types],
  );
  // Edits put back by hand leave nothing to save.
  const pending = !!detail && !detail.deleted_at && !detail.managed_group_id && !detail.root_policy && (!!draft || (dirty && changes?.length !== 0));
  /** Save the editor's settings as the draft. `quiet`: an autosave, no message on success. */
  const saveDraft = async (quiet = false, rebase = false): Promise<PolicyDraft | null> => {
    try {
      const d = await api.putWith<PolicyDraft>(
        `/policies/${id}/draft`,
        // `rebase`: the author brought an outdated draft up to date with the latest version.
        {
          settings: cleaned(),
          base_version: (rebase ? null : draft?.base_version) ?? detail?.latest_version ?? null,
          ...(stack ? { stack: { layers: stack.layers, exceptions: stack.exceptions } } : {}),
        },
        draft ? { "If-Match": `"${draft.etag}"` } : {},
      );
      setDraft(d);
      setSaved(d.settings);
      setDirty(false);
      if (!quiet) setMsg(d.problems.length ? t("Draft saved. Fix the problems listed above before it can be published.") : t("Draft saved. Devices get nothing until it is published."));
      return d;
    } catch (e) {
      if (e instanceof ApiError && e.status === 412) setMsg({ error: t("Someone else saved this draft since you opened it. Reload the page to see their changes; yours are still in the editor.") });
      else setMsg(fail(e));
      return null;
    }
  };
  // Autosave the draft every 30 seconds while there are unsaved changes.
  useEffect(() => {
    if (!dirty || !pending) return;
    const timer = setTimeout(() => void saveDraft(true), 30_000);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dirty, pending, settings]);
  const discardEdits = () => {
    if (!confirm(draft ? t("Discard the changes that are not saved yet? The editor goes back to the saved draft.") : t("Discard the changes that are not saved yet? The editor goes back to the latest published version."))) return;
    setSettings(saved);
    setDirty(false);
    setMsg(null);
  };
  const discardDraft = async () => {
    if (!confirm(t("Discard the draft? The editor goes back to the latest published version."))) return;
    try {
      await api.del(`/policies/${id}/draft`);
      setDraft(null);
      setLoadedFrom(null);
      setMsg(t("Draft discarded."));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const publish = async () => {
    try {
      let r: { version: number } | null;
      if (draft) {
        // Publish through the draft, so it is closed with the publish.
        const d = dirty ? await saveDraft(true) : draft;
        if (!d) return;
        r = await publishDraftWithConfirm(id);
      } else {
        r = await publishWithConfirm(id, cleaned(), stack);
      }
      if (!r) return;
      setDraft(null);
      setDirty(false);
      setMsg(t("Published and signed v{version}. Assign it to a group to roll it out.", { version: r.version }));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const update = (i: number, patch: Partial<Setting>) => edit(settings.map((x, j) => (j === i ? { ...x, ...patch } : x)));
  const shown = settings.map((s, i) => ({ s, i, sch: schemaFor(s.type) })).filter(({ s, sch }) => !only || settingPlatforms(s, sch).includes(only));
  const policyPlatforms = platformsOf(settings, schemaFor);
  const narrower = types && templates && !detail?.managed_group_id && !detail?.deleted_at ? narrowerPlatforms(settings, schemaFor, templates.items) : null;
  const appNameOf = (s: Setting) => (catalog ? appOfSetting(s, catalog)?.name : undefined);
  // The side list: the settings shown, by category, narrowed by its search.
  const needle = navQ.trim().toLowerCase();
  const listed = shown.filter(({ s, sch }) => !needle || [appNameOf(s), sch?.title, s.type, s.id, sch?.["x-category"]].some((v) => v?.toLowerCase().includes(needle)));
  // Apps added to the policy that wait for an approved version: in none of its settings, listed all the same.
  const waiting = waitingApps(id, catalog ?? [], settings).filter((w) => !only || w.app.platform === only);
  const waitingListed = waiting.filter((w) => !needle || w.app.name.toLowerCase().includes(needle));
  const infoPlatforms = [...new Set([...policyPlatforms, ...waiting.map((w) => w.app.platform)])];
  const listedBy = Array.from(new Set(listed.map((x) => x.sch?.["x-category"] ?? OTHER)))
    .sort()
    .map((c) => [c, listed.filter((x) => (x.sch?.["x-category"] ?? OTHER) === c)] as const);

  if (!detail) return <Err msg={err} />;
  // In the save bar while there are changes, else under the settings.
  const saveButtons = (
    <>
      <button onClick={() => void saveDraft()} disabled={!!draft && !dirty} title={t("Keep these changes without sending them to devices")}>
        <Save aria-hidden="true" />
        {dirty || !draft ? t("Save draft") : t("Draft saved")}
      </button>
      {canPublish && (
        <button className="primary" onClick={publish} disabled={!!draft && (draft.outdated || (!dirty && draft.problems.length > 0))}>
          <ShieldCheck aria-hidden="true" />
          {t("Publish and sign v{version}", { version: String((detail.latest_version ?? 0) + 1) })}
        </button>
      )}
    </>
  );
  return (
    <>
      <div className="crumbs">
        <a href="#/policies">{t("Policies")}</a> / {detail.name}
      </div>
      <div className="policy-layout">
        <nav className="policy-nav" aria-label={t("Settings in this policy")}>
          <NarrowFold label={t("Settings in this policy")}>
          <button className="nav-link" onClick={() => scrollToId("policy-info")}>
            <FileSliders size={16} aria-hidden="true" /> {t("Name and description")}
          </button>
          {policyPlatforms.length > 1 && (
            <div className="nav-filter" role="group" aria-label={t("Show settings for")}>
              <button className={only === "" ? "sel" : ""} onClick={() => setOnly("")}>
                {t("All")}
              </button>
              {policyPlatforms.map((p) => (
                <button key={p} className={only === p ? "sel" : ""} title={t("Only what {v1} devices get", { v1: platformLabel(p) })} aria-label={platformLabel(p)} onClick={() => setOnly(p)}>
                  <PlatformIcon platform={p} size={14} />
                </button>
              ))}
            </div>
          )}
          {settings.length > 5 && (
            <div className="searchbox">
              <Search size={16} aria-hidden="true" />
              <input className="search" aria-label={t("Find a setting")} placeholder={t("Find a setting")} value={navQ} onChange={(e) => setNavQ(e.target.value)} />
            </div>
          )}
          <div className="nav-title">{listed.length < settings.length ? t("Settings ({shown} of {total})", { shown: listed.length, total: settings.length }) : t("Settings ({total})", { total: settings.length })}</div>
          {listed.length + waitingListed.length === 0 && <span className="muted nav-empty">{t("None")}</span>}
          {listedBy.map(([cat, list]) => (
            <div key={cat} className="policy-nav-cat">
              <button className="nav-link cat" aria-expanded={!closed.includes(cat)} onClick={() => setClosed(closed.includes(cat) ? closed.filter((c) => c !== cat) : [...closed, cat])}>
                <CategoryIcon category={cat} />
                <span className="nav-text">{cat}</span>
                <small>{list.length}</small>
                <ChevronRight size={15} aria-hidden="true" className="nav-arrow" />
              </button>
              {(!closed.includes(cat) || navQ.trim()) &&
                list.map(({ s, i, sch }) => (
                  <button key={i} className="nav-link in-cat" title={s.type} onClick={() => scrollToId(settingAnchor(i))}>
                    <span className="nav-text">
                      {appNameOf(s) ?? sch?.title ?? s.type}
                      {s.id && s.id !== "default" && !appNameOf(s) && <small>{s.id}</small>}
                      {policyPlatforms.length > 1 && (
                        <span className="nav-platforms">
                          {settingPlatforms(s, sch).map((p) => (
                            <PlatformIcon key={p} platform={p} size={11} />
                          ))}
                        </span>
                      )}
                    </span>
                  </button>
                ))}
            </div>
          ))}
          {waitingListed.length > 0 && (
            <div className="policy-nav-cat">
              <button className="nav-link cat" aria-expanded={!closed.includes(PENDING)} onClick={() => setClosed(closed.includes(PENDING) ? closed.filter((c) => c !== PENDING) : [...closed, PENDING])}>
                <Hourglass size={16} aria-hidden="true" />
                <span className="nav-text">{t("Pending apps")}</span>
                <small>{waitingListed.length}</small>
                <ChevronRight size={15} aria-hidden="true" className="nav-arrow" />
              </button>
              {(!closed.includes(PENDING) || needle) &&
                waitingListed.map(({ app }) => (
                  <button key={app.id} className="nav-link in-cat" onClick={() => scrollToId(`waiting-${app.id}`)}>
                    <span className="nav-text">{app.name}</span>
                  </button>
                ))}
            </div>
          )}
          {!detail.managed_group_id && (
            <>
              <button className="nav-link" onClick={() => scrollToId("policy-apps")}>
                <AppWindow size={16} aria-hidden="true" /> {t("Apps in this policy")}
              </button>
              <button className="nav-link" onClick={() => scrollToId("policy-groups")}>
                <Boxes size={16} aria-hidden="true" /> {t("Device groups")}
              </button>
            </>
          )}
          <button
            className="nav-link"
            onClick={() => {
              setPicking(true);
              setTimeout(() => scrollToId("policy-add"), 50);
            }}
          >
            <Plus size={16} aria-hidden="true" /> {t("Add a setting")}
          </button>
          <button className="nav-link" onClick={() => scrollToId("policy-readiness")}>
            <ClipboardList size={16} aria-hidden="true" /> {t("Readiness")}
          </button>
          <button className="nav-link" onClick={() => scrollToId("policy-history")}>
            <History size={16} aria-hidden="true" /> {t("History")}
          </button>
          {detail.latest_version && (
            <a className="nav-link" href={`#/policy-merge/p.${id}.${detail.latest_version}/-`}>
              <GitMerge size={16} aria-hidden="true" /> {t("Compare and merge")}
            </a>
          )}
          </NarrowFold>
        </nav>
        <div className="policy-main">
          <div id="policy-info" className="anchor">
            <Section
              title={detail.name}
              icon={FileSliders}
              actions={
                <>
                  <span className="tag">{detail.latest_version ? t("latest v{version}", { version: String(detail.latest_version) }) : t("not published")}</span>
                  {detail.default_platform && <span className="tag">{t("built-in default")}</span>}
                  {detail.root_policy && <span className="tag">{t("built-in")}</span>}
                  {!detail.managed_group_id && !detail.default_platform && !detail.root_policy && !detail.deleted_at && (
                    <button className="danger" onClick={removePolicy}>
                      <Trash2 aria-hidden="true" />
                      {t("Delete policy")}
                    </button>
                  )}
                </>
              }
            >
              {detail.deleted_at && <Note>{t("This policy was deleted. Its published versions stay readable, but it can't be changed or assigned.")}</Note>}
              {detail.default_platform && (
                <Note>{t("The built-in default policy for {platform}: devices enrolled without a group get it through their platform's default group. You can edit and extend it, but not delete it.", { platform: detail.default_platform })}</Note>
              )}
              {detail.root_policy && <Note>{ROOT_POLICY_NOTE()}</Note>}
              <PolicyInfo id={id} name={detail.name} description={detail.description} platforms={infoPlatforms} onSaved={reload} />
            </Section>
          </div>
          {!detail.managed_group_id && (
            <PolicyApps
              policyId={id}
              settings={settings}
              published={published}
              version={detail.latest_version}
              catalog={catalog}
              err={catalogErr}
              canPublish={canPublish && !detail.deleted_at}
              canApprove={canApprove && !detail.deleted_at}
              unsaved={pending}
              reload={reloadCatalog}
              onAdded={reload}
              onRemove={(i) => edit(settings.filter((_, j) => j !== i))}
            />
          )}
          {!detail.deleted_at && !detail.managed_group_id && <PolicyGroups policyId={id} latestVersion={detail.latest_version} />}
          {!detail.deleted_at && !detail.managed_group_id && !detail.default_platform && !detail.root_policy && <PolicyGroups users policyId={id} latestVersion={detail.latest_version} />}
          <Section
            title={t("Settings in the next version")}
            icon={SlidersHorizontal}
            actions={
              <ExportButtons
                label={t("Export these settings")}
                disabled={settings.length === 0}
                onExport={(f) => saveSheets(`${detail.name} v${(detail.latest_version ?? 0) + (loadedFrom === detail.latest_version ? 0 : 1)}`, [settingsSheet(t("Settings"), settings, schemaFor)], f)}
              />
            }
          >
            {draft && <DraftBanner draft={draft} dirty={dirty} canPublish={canPublish} onDiscard={discardDraft} onRebase={() => void saveDraft(false, true)} />}
            {narrower && (
              <Note>
                {t("This policy looks written for {platforms}, but some of its settings are also sent to other platforms. Limit them, then publish and move its groups to the new version.", { platforms: narrower.map(platformLabel).join(", ") })}{" "}
                <button className="small" onClick={() => edit(settings.map((s) => ({ ...s, platforms: narrower })))}>
                  {t("Limit to {platforms}", { platforms: narrower.map(platformLabel).join(", ") })}
                </button>
              </Note>
            )}
            {policyPlatforms.length > 1 && (
              <Note>
                {t("One policy can hold settings for several platforms. Each device applies only the settings for its own platform and skips the rest without reporting them. Use the platform buttons above the settings list to see what one platform gets.")}
              </Note>
            )}
            {settings.length + waiting.length === 0 && <Empty icon={SlidersHorizontal}>{t("No settings yet. Add one from the list below.")}</Empty>}
            {only && shown.length < settings.length && (
              <p className="muted">
                {tn(shown.length, "Showing the one setting {platform} devices get.", "Showing the {n} settings {platform} devices get.", { platform: platformLabel(only) })}{" "}
                <button className="link" onClick={() => setOnly("")}>
                  {t("Show all")}
                </button>
              </p>
            )}
            {shown.map(({ s, i, sch }) => {
              const app = catalog ? appOfSetting(s, catalog) : undefined;
              const form = (
                <>
                  <SettingPlatforms s={s} sch={sch} onChange={(p) => update(i, { platforms: p })} />
                  {settingPlatforms(s, sch).includes("android") && <SettingScope s={s} onChange={(scope) => update(i, { scope })} />}
                  {sch?.["x-impact"] && (
                    <p className="impact">
                      <strong>{t("What this does:")}</strong> {sch["x-impact"]}
                    </p>
                  )}
                  {sch?.description && <p className="hint">{sch.description}</p>}
                  <UnsupportedNote item={supportFor(s.type)} />
                  {isServiceSetting(s.type) && <ServiceSettingInfo type={s.type} value={s.value} />}
                  {sch ? (
                    <FromApp.Provider value={appIdOf(s.value)}>
                      <SchemaField
                        name={s.type}
                        schema={sch}
                        value={s.value as Json}
                        onChange={(v) => {
                          // A service setting's id is its service name (contract §26.1, §52.1).
                          const sid = isServiceSetting(s.type) ? serviceSettingId(s.type, v) : null;
                          update(i, sid ? { value: v ?? {}, id: sid } : { value: v ?? {} });
                        }}
                      />
                    </FromApp.Provider>
                  ) : (
                    <p className="error">{t("Unknown setting type")}</p>
                  )}
                </>
              );
              // A tracked app keeps its details on its own page: here only what happens on devices.
              if (app?.sources?.length)
                return (
                  <div key={i} id={settingAnchor(i)} className="setting anchor">
                    <PolicyAppRow
                      s={s}
                      app={app}
                      state={inPolicyLabel(s, published, detail.latest_version)}
                      fallback={appModeLabel(s.type)}
                      onChange={(next) => update(i, next)}
                      onRemove={() => edit(settings.filter((_, j) => j !== i))}
                    >
                      <label className="field">
                        <span className="label">
                          {t("Setting id")} <span className="mono muted">{s.type}</span>
                        </span>
                        <input className="small" value={s.id ?? "default"} onChange={(e) => update(i, { id: e.target.value })} />
                      </label>
                      {form}
                    </PolicyAppRow>
                  </div>
                );
              return (
                <div key={i} id={settingAnchor(i)} className="setting anchor">
                  <div className="setting-head">
                    <CategoryIcon category={sch?.["x-category"]} />
                    <strong>{sch?.title ?? s.type}</strong>
                    {sch?.["x-category"] && <span className="tag">{sch["x-category"]}</span>}
                    <span className="mono muted">{s.type}</span>
                    <input className="small" value={s.id ?? "default"} title={t("Setting id (one per network, app, certificate…)")} onChange={(e) => update(i, { id: e.target.value })} />
                    <button className="icon-only" title={t("Remove this setting")} onClick={() => edit(settings.filter((_, j) => j !== i))}>
                      <Trash2 aria-hidden="true" />
                    </button>
                  </div>
                  {form}
                </div>
              );
            })}
            {waiting.map(({ app, add }) => (
              <div key={app.id} id={`waiting-${app.id}`} className="setting anchor">
                <WaitingAppRow app={app} add={add} />
              </div>
            ))}
            <div id="policy-add" className="row add-setting anchor">
              <button type="button" aria-expanded={picking} onClick={() => setPicking(!picking)}>
                <Plus aria-hidden="true" />
                {t("Add a setting…")}
              </button>
              {picking && !!support?.items.some((x) => noneCanRun(x.type)) && (
                <label className="check">
                  <input type="checkbox" checked={showAllTypes} onChange={(e) => setShowAllTypes(e.target.checked)} />
                  {t("Also list settings none of my devices can run")}
                </label>
              )}
              {detail.root_policy ? (
                <Note>{ROOT_POLICY_NOTE()}</Note>
              ) : detail.managed_group_id ? (
                <Note>
                  {tj("This policy is kept by the Settings page (Devices: agent timing) for its device group. Change the values on {settings}; each change publishes a new signed version here.", {
                    settings: <a href="#/settings">{t("Settings")}</a>,
                  })}
                </Note>
              ) : (
                !detail.deleted_at && !pending && saveButtons
              )}
            </div>
            {picking && types && <SettingPicker items={types.items.filter((x) => showAllTypes || !noneCanRun(x.type))} unsupported={(x) => supportFor(x)?.unsupported ?? 0} onPick={addType} onClose={() => setPicking(false)} />}
            {servicePicker && (
              <ServicePicker
                os={servicePicker}
                existing={settings}
                onClose={() => setServicePicker(null)}
                onAdd={(added) => {
                  const next = [...settings, ...added];
                  edit(next);
                  setServicePicker(null);
                  setOnly("");
                  if (added.length) setTimeout(() => scrollToId(settingAnchor(settings.length)), 50);
                }}
              />
            )}
          </Section>
          <SaveBar
            title={detail.name}
            open={pending}
            changes={changes}
            status={
              !changes
                ? undefined
                : dirty
                  ? tn(changes.length, "{n} unpublished change, not saved yet", "{n} unpublished changes, not saved yet")
                  : tn(changes.length, "{n} unpublished change, saved as a draft", "{n} unpublished changes, saved as a draft")
            }
            onDiscard={dirty ? discardEdits : discardDraft}
            discardLabel={dirty ? undefined : t("Discard draft")}
            msg={msg}
            onCloseMsg={() => setMsg(null)}
          >
            {saveButtons}
          </SaveBar>
          {!detail.deleted_at && !detail.managed_group_id && !detail.root_policy && (
            <StackEditor
              policyId={id}
              stack={stack}
              own={cleaned()}
              onChange={(s) => {
                setStack(s);
                setDirty(true);
              }}
              onSave={() => saveDraft()}
            />
          )}
          <PolicyDependencies policyId={id} canPublish={canPublish} />
          {!detail.deleted_at && (
            <div id="policy-readiness" className="anchor">
              <PolicyReadiness policyId={id} settings={cleaned()} />
            </div>
          )}
          <div id="policy-history" className="anchor">
            <Section title={t("History")} icon={History}>
              <table>
                <tbody>
                  {detail.versions.map((v) => (
                    <tr key={v.version}>
                      <td>v{v.version}</td>
                      <td>{when(v.published_at)}</td>
                      <td>{v.published_by}</td>
                      <td>
                        <button onClick={() => api.get<{ policy: { settings: Setting[] } }>(`/policies/${id}/versions/${v.version}`).then((x) => edit(editable(x.policy.settings)))}>
                          <Undo2 aria-hidden="true" />
                          {t("Edit from this version")}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Section>
          </div>
        </div>
      </div>
    </>
  );
}

/** What the editor says about a policy's draft: who saved it, from which version, and what
 * stops it being published. */
function DraftBanner({ draft, dirty, canPublish, onDiscard, onRebase }: { draft: PolicyDraft; dirty: boolean; canPublish: boolean; onDiscard: () => void; onRebase: () => void }) {
  return (
    <div className="draft-banner">
      <Note>
        {t("Draft saved by {who} {when}, started from v{version}. Devices get nothing until it is published.", {
          who: draft.updated_by,
          when: when(draft.updated_at),
          version: String(draft.base_version ?? 0),
        })}{" "}
        {dirty && t("You have changes that are not saved in it yet.")}{" "}
        {!canPublish && t("An administrator publishes it.")}
      </Note>
      {draft.outdated && (
        <Note tone="bad">
          {t("Version {version} was published after this draft was started. Compare the two, bring the draft up to date and save it again before publishing.", { version: String(draft.latest_version ?? 0) })}{" "}
          <button className="link" onClick={onRebase}>
            {t("The draft is up to date with v{version}: save it", { version: String(draft.latest_version ?? 0) })}
          </button>
        </Note>
      )}
      {draft.problems.length > 0 && (
        <Note tone="bad">
          {t("This draft can't be published yet:")}
          <ul>
            {draft.problems.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
        </Note>
      )}
      <button className="link" onClick={onDiscard}>
        <Trash2 size={14} aria-hidden="true" /> {t("Discard draft")}
      </button>
    </div>
  );
}

// ---- enrollment ----

export function Enrollment() {
  const [groups] = useLoad<Group[]>("/device-groups");
  const [group, setGroup] = useState("");
  const [wifi, setWifi] = useState({ ssid: "", password: "" });
  const [mode, setMode] = useState("fully_managed");
  const [keepApps, setKeepApps] = useState(true);
  const [qr, setQr] = useState<{ qr_svg: string; token: string } | null>(null);
  const [byod, setByod] = useState<{ qr_svg: string; token: string; link: string; apk_url: string } | null>(null);
  const [byodUses, setByodUses] = useState(50);
  const [byodSignin, setByodSignin] = useState(false);
  const [lines, setLines] = useState<{ token: string; commands: OneLinerCommands; windows_agent?: WindowsAgent } | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [show, setShow] = useState(false);
  const isWindows = navigator.userAgent.includes("Windows");

  const makeQr = async () => {
    try {
      setQr(
        await api.post("/enrollment/android-qr", {
          device_group_id: group || undefined,
          management_mode: mode,
          leave_system_apps: keepApps,
          wifi: wifi.ssid ? { ssid: wifi.ssid, password: wifi.password || undefined } : undefined,
          ttl_hours: 24,
        }),
      );
      setMsg(null);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const makeByod = async () => {
    try {
      setByod(
        await api.post("/enrollment/android-byod", {
          device_group_id: group || undefined,
          max_uses: byodUses,
          ttl_hours: 24 * 7,
          require_signin: byodSignin || undefined,
        }),
      );
      setMsg(null);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const makeLines = async () => {
    try {
      setLines(await api.post("/enrollment/one-liners", { device_group_id: group || undefined, ttl_hours: 1 }));
      setMsg(null);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const mask = (s: string, t: string) => (show ? s : s.split(t).join("••••••••"));
  // A Windows command that install.ps1 would end at the signature check isn't offered.
  const stops = (platform: string) => platform === "windows" && unsignedState(lines?.windows_agent) === "refused";
  return (
    <>
      <Section title={t("Where new devices go")} icon={Boxes}>
        <label className="field">
          <span className="label">{t("Device group")}</span>
          <select value={group} onChange={(e) => setGroup(e.target.value)}>
            <option value="">{t("(none)")}</option>
            {groups?.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name}
              </option>
            ))}
          </select>
        </label>
        <Msg msg={msg} />
      </Section>
      <div className="enroll-grid">
      <Section title={<>Android <Platforms list={["android"]} /></>} icon={QrIcon}>
        <p className="hint">{t("Tap the welcome screen of a factory-reset phone six times and scan. The QR holds an enrollment token and the Wi-Fi password: treat it as a secret.")}</p>
        <label className="field">
          <span className="label">{t("Mode")}</span>
          <select value={mode} onChange={(e) => setMode(e.target.value)}>
            <option value="fully_managed">{t("Fully managed")}</option>
            <option value="cope_work_profile">{t("Company-owned work profile")}</option>
          </select>
        </label>
        <label className="field">
          <span className="label">{t("Wi-Fi SSID (optional)")}</span>
          <input value={wifi.ssid} onChange={(e) => setWifi({ ...wifi, ssid: e.target.value })} />
        </label>
        <label className="field">
          <span className="label">{t("Wi-Fi password")}</span>
          <input type="password" value={wifi.password} onChange={(e) => setWifi({ ...wifi, password: e.target.value })} />
        </label>
        <label className="field">
          <span className="label">
            {t("Keep the manufacturer's apps")}<small className="hint">{t("Unticked, Android turns off the vendor's non-essential apps and the QR code gets smaller.")}</small>
          </span>
          <input type="checkbox" checked={keepApps} onChange={(e) => setKeepApps(e.target.checked)} />
        </label>
        <button className="primary" onClick={makeQr}>
          <QrIcon aria-hidden="true" />
          {t("Generate QR (24 h, 1 use)")}
        </button>
        {qr && <QrCode svg={qr.qr_svg} caption={t("Valid for 24 hours, for one device.")} />}
      </Section>
      <Section title={<>{t("Personal Android phones")} <Platforms list={["android"]} /></>} icon={Briefcase}>
        <p className="hint">
          {t("People scan this code or open the link on their own phone. It installs the MyDM app and sets up a work profile: your policies and apps apply to work apps only, and you never see their personal apps, location, serial number or networks.")}
        </p>
        <label className="field">
          <span className="label">{t("Phones the link can enroll")}</span>
          <input type="number" min={1} max={10000} value={byodUses} onChange={(e) => setByodUses(Number(e.target.value) || 1)} />
        </label>
        <label className="field">
          <span className="label">
            {t("Require sign-in")}
            <small className="hint">{t("After Android's setup screens the person signs in with their work account and becomes the phone's user. A forwarded link alone then enrolls nothing. Needs single sign-on, and a MyDM app from this release or later.")}</small>
          </span>
          <input type="checkbox" checked={byodSignin} onChange={(e) => setByodSignin(e.target.checked)} />
        </label>
        <div className="row">
          <button className="primary" onClick={makeByod}>
            <Briefcase aria-hidden="true" />
            {t("Generate link (7 days)")}
          </button>
          {byod && (
            <button onClick={() => navigator.clipboard.writeText(byod.link)}>
              <Copy aria-hidden="true" />
              {t("Copy link")}
            </button>
          )}
        </div>
        {byod && (
          <>
            <QrCode svg={byod.qr_svg} caption={t("Valid for 7 days. The link holds an enrollment token: share it only with your staff.")} />
            <pre className="secret">{mask(byod.link, byod.token)}</pre>
          </>
        )}
      </Section>
      <Section
        title={
          <>
            {isWindows ? t("Windows and Linux") : t("Linux and Windows")} <Platforms list={isWindows ? ["windows", "linux", "freebsd"] : ["linux", "windows", "freebsd"]} />
          </>
        }
        icon={Terminal}
      >
        <p className="hint">{t("Run one command as administrator or root on the computer. It checks the script and the agent package by their hashes before it installs anything.")}</p>
        <div className="row">
          <button className="primary" onClick={makeLines}>
            <Terminal aria-hidden="true" />
            {t("Generate commands (1 h, 1 use)")}
          </button>
          {lines && (
            <button onClick={() => setShow(!show)}>
              {show ? <EyeOff aria-hidden="true" /> : <Eye aria-hidden="true" />}
              {show ? t("Hide token") : t("Show token")}
            </button>
          )}
        </div>
        {lines &&
          oneLinerRows(lines.commands, isWindows).map((r) => (
            <div key={r.key} className="oneliner">
              <div className="oneliner-head">
                <PlatformIcon platform={r.platform} />
                <h3>{r.title}</h3>
                {!stops(r.platform) && (
                  <button onClick={() => navigator.clipboard.writeText(r.command)}>
                    <Copy aria-hidden="true" />
                    {t("Copy")}
                  </button>
                )}
              </div>
              {r.platform === "windows" && <UnsignedAgentNote agent={lines.windows_agent} />}
              {!stops(r.platform) && <pre className="secret">{mask(r.command, lines.token)}</pre>}
              {r.sha256 && !stops(r.platform) && (
                <p className="hint">
                  {t("Script SHA-256")}: <span className="mono">{r.sha256}</span>
                </p>
              )}
            </div>
          ))}
      </Section>
      </div>
    </>
  );
}

// ---- apps ----

/** What the server did about an uploaded EXE's or MSI's Authenticode signature. */
export interface SignOutcome {
  status: "signed" | "already_signed" | "not_signed" | "not_applicable";
  sha256: string;
  source_sha256?: string;
  signer?: string;
  timestamp?: string;
  reason?: string;
}

export function signatureText(s: SignOutcome): string {
  switch (s.status) {
    case "signed": {
      const by = s.signer?.match(/CN=([^,]+)/)?.[1] ?? s.signer ?? "";
      if (s.timestamp === "local") return t("Signed by MyDM as {publisher}, time-stamped by MyDM. The setting uses the signed copy.", { publisher: by });
      if (s.timestamp === "url") return t("Signed by MyDM as {publisher}, time-stamped by the time-stamping server. The setting uses the signed copy.", { publisher: by });
      return t("Signed by MyDM as {publisher}, without a time stamp. The setting uses the signed copy.", { publisher: by });
    }
    case "already_signed":
      return t("Signed by its publisher; left as it is.");
    case "not_signed":
      return t("Not signed: {reason}", { reason: s.reason ?? "" });
    default:
      return "";
  }
}

/** Desktop packages (MSI, EXE, .deb, .rpm): the server reads the product code or package name and
 * version, and returns a ready desktop.applications@1 value. */
function DesktopPackages() {
  const [msg, setMsg] = useState<Flash>(null);
  const [res, setRes] = useState<{ info: PkgInfo; setting: Record<string, unknown>; signature?: SignOutcome; blob?: { sha256: string } } | null>(null);
  const [allUsers, setAllUsers] = useState(true);
  const [noShortcuts, setNoShortcuts] = useState(false);
  const upload = async (file: File | undefined) => {
    if (!file) return;
    setMsg(t("Uploading {name}…", { name: file.name }));
    setRes(null);
    try {
      const q = `?scope=${allUsers ? "machine" : "package"}&remove_desktop_shortcuts=${noShortcuts}`;
      const r = await api.upload<{ info: PkgInfo; setting: Record<string, unknown>; signature?: SignOutcome; blob?: { sha256: string } }>(`/apps/desktop${q}`, file, { "X-Filename": file.name });
      setRes(r);
      setMsg(t("Uploaded {name}.", { name: file.name }));
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const read = usePackageJob(res?.blob?.sha256);
  const windows = !res || res.info.format === "msi" || res.info.format === "exe";
  const setting = res ? withImportOptions(res.setting, res.info, allUsers, noShortcuts) : null;
  return (
    <Section title={<>{t("Desktop applications")} <Platforms list={["windows", "linux"]} /></>} icon={Package}>
      <p className="hint">
        {tj("Upload an MSI, an installer EXE, a .deb or an .rpm. The package goes into the content store and is read on the server; add the value below to a policy as a {type} setting. Devices download it once, check its SHA-256 and install it silently.", { type: <span className="mono">desktop.applications@1</span> })}
      </p>
      {windows && (
        <>
          <label className="field">
            <span className="label">
              {t("Install for all users")}<small className="hint">{t("Windows. Unticked, the package installs as it is built; the agent runs as the system account, so a per-user package would land in that account's profile.")}</small>
            </span>
            <input type="checkbox" checked={allUsers} onChange={(e) => setAllUsers(e.target.checked)} />
          </label>
          <label className="field">
            <span className="label">
              {t("Remove desktop shortcuts")}<small className="hint">{t("Windows. Deletes the shortcuts the installer adds to the shared desktop; ones already there stay.")}</small>
            </span>
            <input type="checkbox" checked={noShortcuts} onChange={(e) => setNoShortcuts(e.target.checked)} />
          </label>
        </>
      )}
      <label className="field">
        <span className="label">{t("Upload a package")}</span>
        <input type="file" accept=".msi,.exe,.deb,.rpm" onChange={(e) => upload(e.target.files?.[0])} />
      </label>
      {res && setting && (
        <>
          <table>
            <tbody>
              <tr><th>{t("Format")}</th><td>{res.info.format.toUpperCase()}{res.info.installer && ` (${INSTALLER[res.info.installer] ?? res.info.installer})`}</td></tr>
              {res.info.name && <tr><th>{t("Name")}</th><td>{read?.icon_sha256 && <><PackageIcon sha={read.icon_sha256} size={20} /> </>}{res.info.name}{read?.waiting && <span className="muted small-text"> {t("The app's icon follows.")}</span>}</td></tr>}
              {res.info.version && <tr><th>{t("Version")}</th><td>{res.info.version}</td></tr>}
              {res.info.product_code && <tr><th>{t("MSI product code")}</th><td className="mono">{res.info.product_code}</td></tr>}
              {res.info.install_scope && <tr><th>{t("Package installs for")}</th><td>{MSI_SCOPE[res.info.install_scope] ?? res.info.install_scope}</td></tr>}
              {res.info.package_name && <tr><th>{t("Package name")}</th><td className="mono">{res.info.package_name}</td></tr>}
              {res.info.manufacturer && <tr><th>{t("Publisher")}</th><td>{res.info.manufacturer}</td></tr>}
              {res.info.architecture && <tr><th>{t("Architecture")}</th><td>{res.info.architecture}</td></tr>}
              {res.signature && res.signature.status !== "not_applicable" && <tr><th>{t("Signature")}</th><td>{signatureText(res.signature)}</td></tr>}
            </tbody>
          </table>
          {res.info.format === "exe" && !res.info.installer && (
            <Note>{t("This EXE isn't a recognised installer: fill in its silent switches (install_args) and the name it shows under Apps and features (display_name).")}</Note>
          )}
          {res.info.format === "exe" && res.info.installer && (
            <Note>{t("Silent switches for {installer} are filled in. The app is found by the start of its name under Apps and features (display_name_match: prefix); check the version once on a test device.", { installer: INSTALLER[res.info.installer] })}</Note>
          )}
          <JsonToggle value={setting} name="setting" pageKey="packageSetting" />
        </>
      )}
      <Msg msg={msg} />
    </Section>
  );
}

/** The platforms the catalog holds apps for (uploaded APKs, and tracked Windows and Linux apps). */
export function catalogPlatforms(apps: { platform: string }[] | null): string[] {
  const order = ["android", "windows", "linux"];
  const seen = new Set((apps ?? []).map((a) => a.platform));
  const list = order.filter((p) => seen.has(p));
  return list.length ? list : ["android"];
}

/** Upload an APK into the catalog (Apps > Catalog). */
export function ApkUpload({ onDone }: { onDone: () => void }) {
  const [msg, setMsg] = useState<Flash>(null);
  const [setting, setSetting] = useState<unknown>(null);
  const upload = async (file: File | undefined) => {
    if (!file) return;
    setMsg(t("Uploading {name}…", { name: file.name }));
    try {
      const r = await api.upload<{ setting?: unknown }>("/apps/android", file);
      setSetting(r.setting ?? null);
      setMsg(t("Uploaded {name}.", { name: file.name }));
      onDone();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section title={<>{t("Android apps")} <Platforms list={["android"]} /></>} icon={AppWindow}>
      <label className="field">
        <span className="label">{t("Upload an APK")}</span>
        <input type="file" accept=".apk" onChange={(e) => upload(e.target.files?.[0])} />
      </label>
      {setting !== null && (
        <>
          <p>{tj("Add this to a policy as an {type} setting to install it:", { type: <span className="mono">android.applications@1</span> })}</p>
          <JsonToggle value={setting} name="setting" pageKey="apkSetting" />
        </>
      )}
      <Msg msg={msg} />
    </Section>
  );
}

export { DesktopPackages };

/** Uploading MyDM agent packages by hand (Apps > Agent packages, agentPackages.tsx). */
export function AgentUploads({ after }: { after: () => void }) {
  const [desk, setDesk] = useState({ package: "", arch: "", version: "" });
  const [msg, setMsg] = useState<Flash>(null);
  const upload = async (file: File | undefined, path: string) => {
    if (!file) return;
    setMsg(t("Uploading {name}…", { name: file.name }));
    try {
      const r = await api.upload<{ flavour?: string; version?: string }>(path, file);
      setMsg(r.flavour && r.version ? t("Uploaded {name} as {flavour} version {version}.", { name: file.name, flavour: r.flavour, version: r.version }) : t("Uploaded {name}.", { name: file.name }));
      after();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section title={t("Upload an agent package")} icon={Upload}>
      <h3>
        <Platforms list={["android"]} /> {t("Android agent")}
      </h3>
      <label className="field">
        <span className="label">{t("Upload a signed agent APK (offline flavour)")}</span>
        <input type="file" accept=".apk" onChange={(e) => upload(e.target.files?.[0], "/agent-releases/android?flavour=offline")} />
      </label>
      <h3>
        <Platforms list={["windows", "linux"]} /> {t("Windows and Linux agent package")}
      </h3>
      <p className="muted">
        {t("The current package of each type and architecture is what the one-line install installs; its SHA-256 is written into the install scripts, so commands copied before a new upload stop working.")}
      </p>
      <p className="hint">{t("Package type, architecture and version are read from the file. Anything you choose here is only checked against it; a mismatch is refused. Choose .rpm for SUSE yourself, and type the version of a static binary.")}</p>
      <label className="field">
        <span className="label">{t("Package")}</span>
        <select value={desk.package} onChange={(e) => setDesk({ ...desk, package: e.target.value })}>
          <option value="">{t("Read from the file")}</option>
          <option value="deb">{t(".deb (Debian, Ubuntu)")}</option>
          <option value="rpm">{t(".rpm (RHEL, Rocky, Fedora)")}</option>
          <option value="suse">{t(".rpm for SUSE")}</option>
          <option value="static">{t("static binary (other distributions)")}</option>
          <option value="msi">{t("MSI (Windows, Authenticode-signed)")}</option>
          <option value="msi-win7">{t("MSI for Windows 7, 8 and 8.1 (the win7 build)")}</option>
          <option value="deb-desktop">mydm-agent-desktop .deb</option> {/* i18n-ignore */}
          <option value="rpm-desktop">mydm-agent-desktop .rpm</option> {/* i18n-ignore */}
          <option value="suse-desktop">mydm-agent-desktop .rpm (SUSE)</option> {/* i18n-ignore */}
        </select>
      </label>
      <label className="field">
        <span className="label">{t("Architecture")}</span>
        <select value={desk.arch} onChange={(e) => setDesk({ ...desk, arch: e.target.value })}>
          <option value="">{t("Read from the file")}</option>
          <option>x86_64</option>
          <option>aarch64</option>
          <option>i686</option>
        </select>
      </label>
      <label className="field">
        <span className="label">{t("Version")}</span>
        <input value={desk.version} placeholder={t("read from the file (type it for a static binary)")} onChange={(e) => setDesk({ ...desk, version: e.target.value })} />
      </label>
      <label className="field">
        <span className="label">{t("File")}</span>
        <input
          type="file"
          onChange={(e) =>
            upload(
              e.target.files?.[0],
              `/agent-releases/desktop?${new URLSearchParams(Object.entries({ ...desk, version: desk.version.trim(), ...(desk.package === "msi-win7" ? { package: "msi", variant: "win7" } : {}) }).filter(([, v]) => v)).toString()}`,
            )
          }
        />
      </label>
      <Msg msg={msg} />
    </Section>
  );
}

export interface InstalledApp {
  platform: string;
  app_key: string;
  name: string;
  publisher?: string;
  source?: string;
  devices: number;
  versions: { version: string; devices: number }[];
  /** The icon most devices report for it, once the server has it. */
  icon?: string | null;
}

/** What `POST /installed-apps/matches` says an installed app is: a feed package, a catalog app, or neither. */
export interface InstalledMatch {
  platform: string;
  app_key: string;
  package: { feed_id: string; feed_name: string; package_id: string; name: string; version?: string | null; score: number; certainty?: "sure" | "likely" | "name"; source_id?: string | null; blocked?: string | null } | null;
  catalog: { app_id: string; name: string } | null;
}

const appRef = (a: { platform: string; app_key: string }) => `${a.platform}/${a.app_key}`;

/** The matches of the rows on screen, asked for 100 at a time; `null` until they are there. */
function useMatches(rows: InstalledApp[], enabled: boolean): [Map<string, InstalledMatch> | null, () => void] {
  const [found, setFound] = useState<Map<string, InstalledMatch> | null>(null);
  const [round, setRound] = useState(0);
  const keys = enabled ? rows.map(appRef).join("\n") : "";
  useEffect(() => {
    if (!keys) return;
    let live = true;
    const apps = rows.map((a) => ({ platform: a.platform, app_key: a.app_key }));
    const parts = Array.from({ length: Math.ceil(apps.length / 100) }, (_, i) => apps.slice(i * 100, i * 100 + 100));
    Promise.all(parts.map((p) => api.post<InstalledMatch[]>("/installed-apps/matches", { apps: p })))
      .then((r) => live && setFound(new Map(r.flat().map((m) => [appRef(m), m]))))
      // Without matches the list still works: **Link to package** searches the feeds.
      .catch(() => live && setFound(new Map()));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [keys, round]);
  return [found, () => setRound((n) => n + 1)];
}

/** Every app installed across the fleet, by platform (from device inventory), with the tracked app or
 * feed package each one is, so it can be tracked from here. */
export function InstalledApps(_: { go?: Go }) {
  const [platform, setPlatform] = useState("");
  const [q, setQ] = useState("");
  const [search, setSearch] = useState("");
  const [os, setOs] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  useEffect(() => {
    const t = setTimeout(() => setSearch(q.trim()), typingPause(q, 300));
    return () => clearTimeout(t);
  }, [q]);
  const params = new URLSearchParams();
  if (platform) params.set("platform", platform);
  if (search) params.set("q", search);
  if (os) params.set("include_os", "true");
  const [rows, err] = useLoad<InstalledApp[]>(`/installed-apps?${params}`);
  // Links to tracked apps (PLAN.md, "Installed apps linked to feed packages"); not shown to
  // callers without app.view.
  const [links, , reloadLinks] = useLoad<AppLink[]>("/installed-apps/links");
  const [untracked, setUntracked] = useState(false);
  const [category, setCategory] = useState("");
  const [linking, setLinking] = useState<InstalledApp | null>(null);
  const linkOf = (a: InstalledApp) => links?.find((l) => l.platform === a.platform && l.app_key === a.app_key);
  const linkable = (a: InstalledApp) => a.platform === "windows" || a.platform === "linux";
  // Category: the linked catalog app's (installed apps carry none of their own); unlinked = Other.
  const categoryOf = (a: InstalledApp) => appCategoryKey(linkOf(a)?.category);
  const categories = rows && links?.some((l) => appCategoryKey(l.category)) ? categoryCounts(rows, categoryOf, appCategoryLabel(links, (l) => l.category)) : [];
  const shown = ofCategory(rows?.filter((a) => !untracked || (linkable(a) && !linkOf(a))) ?? [], categories.length > 0 ? category : "", categoryOf);
  const [holders] = useLoad<{ device_id: string; hostname?: string; platform: string; version?: string }[]>(open ? `/installed-apps/devices?app_key=${encodeURIComponent(open)}` : null);
  const paged = usePaged(shown, "installedApps");
  const [matches, reloadMatches] = useMatches(paged.page, !!links);
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  // Nothing to show: say so when devices did report packages, only none that counts as an app.
  const [system] = useLoad<InstalledApp[]>(rows?.length === 0 && !os && !search ? `/installed-apps?include_os=true&limit=1${platform ? `&platform=${platform}` : ""}` : null);
  const track = async (a: InstalledApp, body: Record<string, unknown>) => {
    setBusy(appRef(a));
    try {
      const r = await api.post<{ source: { name: string }; tracked_now: boolean }>("/installed-apps/links", { platform: a.platform, app_key: a.app_key, ...body });
      setMsg(r.tracked_now ? t("Now tracking {name}: new versions wait out the quarantine, then follow its approval setting.", { name: r.source.name }) : t("Linked to {name}.", { name: r.source.name }));
      reloadLinks();
      reloadMatches();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy("");
    }
  };
  const platforms = ["", "android", "windows", "linux"];
  const counts = (p: string) => rows?.filter((r) => !p || r.platform === p).length ?? 0;
  return (
    <Section title={t("Installed apps on devices")} icon={Package}>
      <div className="tabs">
        {platforms.map((p) => (
          <button key={p} className={platform === p ? "tab active" : "tab"} onClick={() => setPlatform(p)}>
            {p ? (
              <>
                <PlatformIcon platform={p} /> {platformLabel(p)}
              </>
            ) : (
              <>
                <Laptop size={16} aria-hidden="true" /> {t("All platforms")}
              </>
            )}{" "}
            {platform === p && rows ? <span className="count">{counts(p)}</span> : ""}
          </button>
        ))}
      </div>
      <div className="row">
        <div className="searchbox">
          <Search size={16} aria-hidden="true" />
          <input className="search" placeholder={t("Search app name, package or publisher")} value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <label className="check">
          <input type="checkbox" checked={os} onChange={(e) => setOs(e.target.checked)} /> {t("Include system packages")}
        </label>
        {links && (
          <label className="check">
            <input type="checkbox" checked={untracked} onChange={(e) => setUntracked(e.target.checked)} /> {t("Only apps not tracked yet")}
          </label>
        )}
        {categories.length > 0 && (
          <select aria-label={t("Category")} value={category} onChange={(e) => setCategory(e.target.value)} title={t("The category of the catalog app an installed app is linked to; apps not linked count as Other.")}>
            <option value="">{t("All categories")}</option>
            {categories.map((c) => (
              <option key={c.category} value={c.category}>
                {c.label} ({c.count})
              </option>
            ))}
          </select>
        )}
      </div>
      <Err msg={err} />
      <Msg msg={msg} />
      <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th>{t("App")}</th>
            <th>{t("Platform")}</th>
            <th>{t("Devices")}</th>
            <th>{t("Versions")}</th>
            {links && <th>{t("Tracked as")}</th>}
            <th />
          </tr>
        </thead>
        <tbody>
          {paged.page.map((a) => (
            <Fragment key={a.platform + a.app_key}>
              <tr className="click" onClick={() => setOpen(open === a.app_key ? null : a.app_key)}>
                <td>
                  <span className="device-cell">
                    <InstalledIcon platform={a.platform} name={a.name} icon={a.icon} />
                    <strong>{a.name}</strong>
                  </span>
                  <div className="muted small-text">
                    {a.publisher ? `${a.publisher} · ` : ""}
                    <span className="mono">{a.app_key}</span>
                  </div>
                </td>
                <td>
                  <Platforms list={[a.platform]} />
                </td>
                <td>{a.devices}</td>
                <td>
                  {a.versions.slice(0, 4).map((v) => (
                    <span key={v.version} className="tag" title={`${v.devices} device(s)`}>
                      {v.version || "unknown"} × {v.devices}
                    </span>
                  ))}
                  {a.versions.length > 4 && <span className="muted">+{a.versions.length - 4} {t("more")}</span>}
                </td>
                {links && (
                  <td onClick={(e) => e.stopPropagation()}>
                    {(() => {
                      const l = linkOf(a);
                      if (l)
                        return (
                          <>
                            <a href={`#/app-update/${l.source_id}`}>{l.tracked_name}</a>
                            <div className="small-text muted">
                              {l.package_id} · {l.feed_name}
                            </div>
                            {l.newest_approved && (
                              <div className={l.behind ? "small-text bad-text" : "small-text"}>
                                {l.behind ? `${l.behind} behind ${l.newest_approved}` : `all on ${l.newest_approved}`}
                              </div>
                            )}
                          </>
                        );
                      const m = matches?.get(appRef(a));
                      const pkg = m?.package;
                      const inCatalog = m?.catalog && (
                        <div className="small-text">
                          {tj("In the catalog as {name}", { name: <a href={`#/app/${m.catalog.app_id}`}>{m.catalog.name}</a> })}
                        </div>
                      );
                      if (!linkable(a)) return inCatalog || <span className="muted">—</span>;
                      return (
                        <>
                          {pkg ? (
                            <div className="small-text">
                              {pkg.source_id ? tj("Same as the tracked app {name}", { name: <strong>{pkg.name}</strong> }) : tj("Looks like {name}", { name: <strong>{pkg.name}</strong> })}
                              <div className="muted">
                                {pkg.package_id} · {pkg.feed_name}
                                {pkg.version ? ` · ${pkg.version}` : ""}
                              </div>
                              {pkg.certainty === "likely" && <div className="muted">{t("Probably the same app: the name and version are the same, but the feed names another maker.")}</div>}
                            </div>
                          ) : (
                            inCatalog
                          )}
                          <div className="row">
                            {pkg?.blocked ? (
                              <span className="muted" title={t("Blocklist: {blocked}", { blocked: pkg.blocked })}>
                                {t("Blocked")}
                              </span>
                            ) : (
                              pkg && (
                                <button
                                  className="primary"
                                  disabled={busy === appRef(a)}
                                  onClick={() => void track(a, pkg.source_id ? { source_id: pkg.source_id } : { feed_id: pkg.feed_id, package_id: pkg.package_id })}
                                >
                                  {pkg.source_id ? t("Link") : t("Track")}
                                </button>
                              )
                            )}
                            <button onClick={() => setLinking(linking && appRef(linking) === appRef(a) ? null : a)}>
                              <Link2 size={16} aria-hidden="true" /> {pkg ? t("Other package") : t("Link to package")}
                            </button>
                          </div>
                        </>
                      );
                    })()}
                  </td>
                )}
                <td onClick={(e) => e.stopPropagation()}>
                  <RemoveAppButton app={a} />
                </td>
              </tr>
              {linking && linking.platform === a.platform && linking.app_key === a.app_key && (
                <tr>
                  <td colSpan={6}>
                    <LinkPanel
                      app={a}
                      onDone={() => {
                        setLinking(null);
                        reloadLinks();
                        reloadMatches();
                      }}
                    />
                  </td>
                </tr>
              )}
              {open === a.app_key && (
                <tr>
                  <td colSpan={links ? 6 : 5}>
                    {holders?.map((h) => (
                      <InnerLink key={h.device_id} className="tag" href={`#/device/${h.device_id}`}>
                        {h.hostname ?? h.device_id.slice(0, 8)} {h.version ? `(${h.version})` : ""}
                      </InnerLink>
                    ))}
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
      </div>
      {paged.pager}
      {rows?.length === 0 && (
        <Empty icon={Package}>
          {system?.length ? (
            <>
              {t("Devices report only system packages here.")} <button onClick={() => setOs(true)}>{t("Include system packages")}</button>
            </>
          ) : search ? (
            t("No apps match.")
          ) : (
            t("No apps reported yet.")
          )}
        </Empty>
      )}
      {!!rows?.length && shown.length === 0 && <Empty icon={Package}>{t("No apps match.")}</Empty>}
    </Section>
  );
}

interface AppLink {
  platform: string;
  app_key: string;
  source_id: string;
  tracked_name: string;
  package_id: string;
  feed_name: string;
  newest_approved?: string;
  devices: number;
  behind?: number | null;
  /** The tracked app's catalog category (free text), if it has one. */
  category?: string | null;
}

interface FoundPackage {
  feed_id: string;
  feed_name: string;
  id: string;
  name: string;
  latest_version?: string;
  publisher?: string;
  description?: string;
  score: number;
  /** The blocklist pattern that covers it. */
  blocked?: string;
}

/** Find the feed package for an installed app (staging searches the feeds) and link it. */
export function LinkPanel({ app, onDone }: { app: InstalledApp; onDone: () => void }) {
  const [query, setQuery] = useState("");
  // What was asked for last; empty: the app's own name.
  const [asked, setAsked] = useState("");
  const { search: lookup, err: searchErr, busy, again } = useSearch<FoundPackage>({ platform: app.platform, app_key: app.app_key, query: asked || undefined });
  const [msg, setMsg] = useState<Flash>(null);
  const [feeds] = useLoad<{ id: string; name: string }[]>("/app-feeds");
  const [sources] = useLoad<{ id: string; name: string; package_id: string; feed_name: string }[]>("/app-updates/sources");
  const [manual, setManual] = useState({ feed_id: "", package_id: "" });
  const [existing, setExisting] = useState("");
  const start = (q: string) => {
    setMsg(null);
    if (q.trim() === asked) again();
    else setAsked(q.trim());
  };
  useEffect(() => {
    if (lookup && !query) setQuery(lookup.query);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lookup?.query]);
  const link = async (body: Record<string, unknown>) => {
    try {
      const r = await api.post<{ source: { name: string }; tracked_now: boolean }>("/installed-apps/links", { platform: app.platform, app_key: app.app_key, ...body });
      setMsg(r.tracked_now ? t("Now tracking {name}: new versions wait out the quarantine, then follow its approval setting.", { name: r.source.name }) : t("Linked to {name}.", { name: r.source.name }));
      onDone();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const pkgs = lookup?.results?.packages ?? [];
  return (
    <div className="link-panel">
      <div className="row">
        <div className="searchbox">
          <Search size={16} aria-hidden="true" />
          <input className="search" value={query} placeholder={t("Search the feeds")} onChange={(e) => setQuery(e.target.value)} onKeyDown={(e) => e.key === "Enter" && start(query)} /> {/* i18n-ignore */}
        </div>
        <button onClick={() => start(query)}>{t("Search feeds")}</button>
      </div>
      {searchErr && <Note tone="bad">{searchErr}</Note>}
      {busy && !lookup?.results?.feeds?.length && <Note>{t("Staging is searching the feeds…")}</Note>}
      <SearchProgress search={lookup} busy={busy} />
      {lookup?.results?.feed_errors.map((e) => (
        <Note key={e} tone="bad">
          {e}
        </Note>
      ))}
      {lookup?.status === "done" && pkgs.length === 0 && <Note>{t("No package on the feeds matches. Enter the package ID below, or search with other words.")}</Note>}
      {pkgs.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Package")}</th>
              <th>{t("Feed")}</th>
              <th>{t("Latest")}</th>
              <th>{t("Match")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {pkgs.map((p) => (
              <tr key={p.feed_id + p.id}>
                <td>
                  <strong>{p.name}</strong>
                  <div className="mono small-text">{p.id}</div>
                  {p.publisher && <div className="muted small-text">{p.publisher}</div>}
                </td>
                <td>{p.feed_name}</td>
                <td className="mono">{p.latest_version ?? "—"}</td>
                <td>{p.score}%</td>
                <td>
                  {p.blocked ? (
                    <span className="muted" title={t("Blocklist: {blocked}", { blocked: p.blocked })}>
                      {t("Blocked")}
                    </span>
                  ) : (
                    <button className="primary" onClick={() => link({ feed_id: p.feed_id, package_id: p.id })}>
                      {t("Track and link")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="row filters">
        <label className="field">
          <span className="label">{t("Or enter a package")}</span>
          <select value={manual.feed_id} onChange={(e) => setManual({ ...manual, feed_id: e.target.value })}>
            <option value="">{t("Feed…")}</option>
            {feeds?.map((f) => (
              <option key={f.id} value={f.id}>
                {f.name}
              </option>
            ))}
          </select>
        </label>
        <input value={manual.package_id} placeholder={t("Package ID, e.g. 7zip.install or 7zip.7zip")} onChange={(e) => setManual({ ...manual, package_id: e.target.value.trim() })} />
        <button disabled={!manual.feed_id || !manual.package_id} onClick={() => link(manual)}>
          {t("Track and link")}
        </button>
      </div>
      {sources && sources.length > 0 && (
        <div className="row filters">
          <label className="field">
            <span className="label">{t("Or link to a tracked app")}</span>
            <select value={existing} onChange={(e) => setExisting(e.target.value)}>
              <option value="">{t("Tracked app…")}</option>
              {sources.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.package_id}, {s.feed_name})
                </option>
              ))}
            </select>
          </label>
          <button disabled={!existing} onClick={() => link({ source_id: existing })}>
            {t("Link")}
          </button>
        </div>
      )}
      <Msg msg={msg} />
    </div>
  );
}

// ---- keys ----

/** The public half of a release key as `release-key-new` prints it. Anything holding a private key is refused. */
export function parseReleaseKey(text: string): { kid: string; public_key: string; algorithm?: string } | { error: string } {
  let k: Record<string, unknown> | null = null;
  try {
    k = JSON.parse(text);
  } catch {
    // Reported below.
  }
  if (text.includes('"seed"')) return { error: t("That is the private key file. Keep it offline and paste only the line the command printed.") };
  if (typeof k?.kid !== "string" || typeof k.public_key !== "string") return { error: t("Paste the line the command printed, with kid and public_key.") };
  return { kid: k.kid, public_key: k.public_key, ...(typeof k.algorithm === "string" ? { algorithm: k.algorithm } : {}) };
}

export function Keys() {
  const [keys, err, reload] = useLoad<SigningKey[]>("/keys");
  const [msg, setMsg] = useState<Flash>(null);
  // Post-quantum requirement of the next manifest (contract §29): keep the last manifest's, or set it.
  const [releaseKey, setReleaseKey] = useState("");
  const [require, setRequire] = useState<"keep" | "ml-dsa-65" | "none">("keep");
  const act = async (fn: () => Promise<unknown>, ok: string) => {
    try {
      await fn();
      setMsg(ok);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const draft = async () => {
    let d: unknown;
    try {
      d = await api.get<unknown>(require === "keep" ? "/key-manifests/draft" : `/key-manifests/draft?require_algs=${require}`);
    } catch (e) {
      setMsg(fail(e));
      return;
    }
    const blob = new Blob([JSON.stringify(d, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "key-manifest-draft.json";
    a.click();
  };
  const registerReleaseKey = async () => {
    const k = parseReleaseKey(releaseKey);
    if ("error" in k) {
      // Never leave a private key in the form.
      setReleaseKey("");
      setMsg(k);
      return;
    }
    await act(async () => {
      await api.post("/key-manifests/offline-keys", { role: "release", ...k });
      setReleaseKey("");
    }, t("Release key registered as next. Publish a key manifest that lists it, then activate it."));
  };
  const publish = async (file?: File) => {
    if (!file) return;
    const env = JSON.parse(await file.text());
    await act(() => api.post("/key-manifests", { envelope: env }), t("Key manifest published; devices fetch it at their next sync."));
  };
  return (
    <Section title={t("Signing keys")} icon={KeyRound}>
      <Err msg={err} />
      <p className="hint">
        {tj("Online keys sign policies and commands. The trust root stays offline: download the draft manifest, sign it with {command} on the offline machine, then upload the result.", { command: <span className="mono">mdm-keytool manifest-sign</span> })}
      </p>
      <table>
        <thead>
          <tr>
            <th>kid</th>
            <th>{t("Role")}</th>
            <th>{t("Algorithm")}</th>
            <th>{t("Status")}</th>
            <th>{t("Valid until")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {keys?.map((k) => (
            <tr key={k.kid}>
              <td className="mono">{k.kid}</td>
              <td>{nice(k.role)}</td>
              <td className="mono">{k.algorithm ?? "ed25519"}</td>
              <td>
                <Status value={k.status} />
              </td>
              <td>{when(k.valid_until)}</td>
              <td>
                {k.status === "next" && (
                  <button onClick={() => act(() => api.post(`/keys/${k.kid}/activate`), t("{kid} is active", { kid: k.kid }))}>
                    <CircleCheck aria-hidden="true" />
                    {t("Activate")}
                  </button>
                )}
                {k.status === "retiring" && (
                  <button onClick={() => act(() => api.post(`/keys/${k.kid}/retire`), `${k.kid} retired`)}>
                    <Clock aria-hidden="true" />
                    {t("Retire")}
                  </button>
                )}
                {k.status !== "revoked" && k.status !== "retired" && (
                  <button
                    className="danger"
                    onClick={() => {
                      // The role's active key goes only with a replacement: a next key of the same
                      // role that the latest manifest lists, activated in the same step.
                      const next = k.status === "active" && k.role !== "trust_root" ? keys?.find((x) => x.role === k.role && (x.algorithm ?? "ed25519") === (k.algorithm ?? "ed25519") && x.status === "next") : undefined;
                      if (next && !confirm(t("{kid} is the active {role} key. Revoke it and activate {next} in its place?", { kid: k.kid, role: nice(k.role), next: next.kid }))) return;
                      const reason = prompt(t("Revoke {kid} at once? Reason:", { kid: k.kid }));
                      if (reason)
                        act(
                          () => api.post(`/keys/${k.kid}/revoke`, { reason, replacement_kid: next?.kid }),
                          next ? t("{kid} revoked and {next} active; publish a new manifest now.", { kid: k.kid, next: next.kid }) : t("{kid} revoked; publish a new manifest now.", { kid: k.kid }),
                        );
                    }}
                  >
                    <CircleX aria-hidden="true" />
                    {t("Revoke")}
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="buttons">
        <button onClick={() => act(() => api.post("/keys", { role: "policy" }), t("New policy key announced as next"))}>
          <Plus aria-hidden="true" />
          {t("New policy key")}
        </button>
        <button onClick={() => act(() => api.post("/keys", { role: "command" }), t("New command key announced as next"))}>
          <Plus aria-hidden="true" />
          {t("New command key")}
        </button>
        <button onClick={() => act(() => api.post("/keys", { role: "policy", algorithm: "ml-dsa-65" }), t("New ML-DSA-65 policy key announced as next"))}>
          <Plus aria-hidden="true" />
          {t("New ML-DSA-65 policy key")}
        </button>
        <button onClick={() => act(() => api.post("/keys", { role: "command", algorithm: "ml-dsa-65" }), t("New ML-DSA-65 command key announced as next"))}>
          <Plus aria-hidden="true" />
          {t("New ML-DSA-65 command key")}
        </button>
      </div>
      <p className="hint">
        {t("Post-quantum dual signing: once a manifest lists ML-DSA-65 keys, everything is signed with both algorithms. Require ML-DSA-65 only when every agent verifies it; agents then refuse anything signed with Ed25519 alone.")}
      </p>
      <div className="buttons">
        <label className="field">
          <span className="label">{t("Post-quantum signatures in the next manifest")}</span>
          <select value={require} onChange={(e) => setRequire(e.target.value as typeof require)}>
            <option value="keep">{t("As in the last manifest")}</option>
            <option value="ml-dsa-65">{t("Required (ML-DSA-65)")}</option>
            <option value="none">{t("Not required")}</option>
          </select>
        </label>
        <button onClick={draft}>
          <Download aria-hidden="true" />
          {t("Download draft manifest")}
        </button>
        <label className="button">
          <Upload aria-hidden="true" />
          {t("Upload signed manifest")}

          <input type="file" accept=".json" hidden onChange={(e) => publish(e.target.files?.[0])} />
        </label>
      </div>
      <label className="field">
        <span className="label">{t("Release key (public half): the line mydmctl keytool release-key-new printed")}</span>
        <input className="mono" value={releaseKey} onChange={(e) => setReleaseKey(e.target.value)} />
      </label>
      <div className="buttons">
        <button disabled={!releaseKey.trim()} onClick={registerReleaseKey}>
          <Plus aria-hidden="true" />
          {t("Register release key")}
        </button>
      </div>
      <Msg msg={msg} />
    </Section>
  );
}

/**
 * Publish a policy version; when the server asks for a confirmation (a Windows service setting
 * turns off a service Windows or MyDM relies on, contract §26), show its warning and publish again
 * with `confirm_warnings` if the admin agrees. `null` when they don't.
 */
export async function publishWithConfirm(id: string, settings: unknown[], stack?: PolicyStack | null): Promise<{ version: number } | null> {
  // A stacked policy sends its layers and exceptions with its own settings; the server resolves them.
  const body = stack ? { settings, stack: { layers: stack.layers, exceptions: stack.exceptions } } : { settings };
  try {
    return await api.post<{ version: number }>(`/policies/${id}/versions`, body);
  } catch (e) {
    if (e instanceof ApiError && e.status === 400 && e.message.includes("confirm_warnings")) {
      if (!window.confirm(`${e.message}

${t("Publish anyway?")}`)) return null;
      return await api.post<{ version: number }>(`/policies/${id}/versions`, { ...body, confirm_warnings: true });
    }
    throw e;
  }
}

/** Publish a policy's draft, with the same confirmation as {@link publishWithConfirm}. */
export async function publishDraftWithConfirm(id: string): Promise<{ version: number } | null> {
  try {
    return await api.post<{ version: number }>(`/policies/${id}/draft/publish`, {});
  } catch (e) {
    if (e instanceof ApiError && e.status === 400 && e.message.includes("confirm_warnings")) {
      if (!window.confirm(`${e.message}\n\n${t("Publish anyway?")}`)) return null;
      return await api.post<{ version: number }>(`/policies/${id}/draft/publish`, { confirm_warnings: true });
    }
    throw e;
  }
}
