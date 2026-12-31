// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The device list's filters in the address (`#/devices?compliance=non_compliant`), so the home page's
// tiles and rows link to exactly the devices they count, and reload and Back keep the filter. The
// state and last-contact values are the server's (`mdm_db::dashboard::STATES` and `SEEN`): the list
// then counts what the home page counted. `#/devices` without a query is the whole list, as before.

import { t, tn } from "./i18n";
import { platformLabel } from "./ui";

/** What the device list shows. Empty: every live device. */
export interface DeviceFilter {
  platform?: string;
  /** The last policy report's state, `not_reporting` when there is none. */
  compliance?: string;
  /** `recent`, `not_seen` (longer ago than the setting `devices.not_seen_days`) or `never`. */
  seen?: string;
  /** Windows, Linux and FreeBSD clocks: `off` (by more than the setting `devices.clock_off_secs`),
   * `right` or `not_reported` (`CLOCKS`). */
  clock?: string;
  /** Only devices assigned to nobody. */
  unassigned?: boolean;
  /** Only devices whose downloads are held back or paused. */
  held?: boolean;
  /** Only live Windows, Linux and FreeBSD devices without any compliance profile result. */
  noProfileResults?: boolean;
  /** Only devices counted by a number of Compliance > Services (`SERVICES`). */
  services?: string;
  /** Only devices counted by a number of Security tools (`securityValues()`). */
  security?: string;
  /** With `security: "stale"`: signatures older than this many days. */
  staleDays?: number;
  /** Only devices asking to come back after their certificate ended. */
  reconnect?: boolean;
  /** Only devices whose replacement waits for a second admin. */
  replacement?: boolean;
  /** With `group` and `platform`: how the device's merged policy compares with the group's (`POLICY`). */
  policy?: string;
  /** Only devices in this device group (its id). */
  group?: string;
  /** Only devices with this installed app (its key), with an app linked to this tracked app, on which
   * MyDM installed this catalog app, or with this security product: what a version with a number of
   * devices opens. */
  appKey?: string;
  appSource?: string;
  appId?: string;
  securityProduct?: string;
  /** With one of those: only this version of it, empty for devices that report none. */
  appVersion?: string;
  /** Only devices whose MyDM agent has this version. */
  agentVersion?: string;
}

export const PLATFORMS = ["windows", "linux", "android", "freebsd"];
export const STATES = ["compliant", "non_compliant", "pending", "not_reporting"];
export const SEEN = ["recent", "not_seen", "never"];
/** The server's `mdm_db::dashboard::CLOCKS`. */
export const CLOCKS = ["off", "right", "not_reported"];
/** The server's `mdm_db::services::DEVICE_STATES`. */
export const SERVICES = ["reporting", "finding", "failed", "rolled_back", "pending_reboot"];

/** The server's `mdm_db::devices::POLICY_HOLD`. */
export const POLICY = ["in_sync", "not_yet_applied", "not_reported"];

/** The keys in the order they are written, so one filter always has one address. */
const KEYS = ["group", "platform", "compliance", "seen", "clock", "unassigned", "held", "noProfileResults", "services", "security", "staleDays", "reconnect", "replacement", "policy", "appKey", "appSource", "appId", "securityProduct", "appVersion", "agentVersion"] as const;

/** Address names of keys whose own name differs. */
const PARAM: Partial<Record<(typeof KEYS)[number], string>> = {
  noProfileResults: "profile_results",
  appKey: "app_key",
  appSource: "app_source",
  appId: "app_id",
  securityProduct: "security_product",
  appVersion: "app_version",
  agentVersion: "agent_version",
};

/** The keys that name an installed app or product, and the version that needs one of them. */
const APP = ["appKey", "appSource", "appId", "securityProduct"] as const;
const hasApp = (f: DeviceFilter) => APP.some((k) => !!f[k]);

/** The address (`#/devices…`) of the device list with this filter. */
export function devicesHref(f: DeviceFilter = {}): string {
  const q = new URLSearchParams();
  for (const k of KEYS) {
    const v = f[k];
    if (k === "noProfileResults" && v) q.set(PARAM[k]!, "none");
    else if ((k === "reconnect" || k === "replacement") && v) q.set(k, "waiting");
    else if (k === "staleDays" && typeof v === "number") q.set("stale_days", String(v));
    else if (v === true) q.set(k, "1");
    else if (k === "appVersion" && typeof v === "string") q.set(PARAM[k]!, v);
    else if (typeof v === "string" && v) q.set(PARAM[k] ?? k, v);
  }
  const s = q.toString();
  return s ? `#/devices?${s}` : "#/devices";
}

/** The filter in a route (`devices?seen=never`, with or without `#/`). Values the list doesn't know
 * are dropped, so an old or mistyped link opens the list rather than an error. */
export function parseDeviceFilter(route: string): DeviceFilter {
  const at = route.indexOf("?");
  const q = new URLSearchParams(at < 0 ? "" : route.slice(at + 1));
  const f: DeviceFilter = {};
  const platform = q.get("platform");
  if (platform && PLATFORMS.includes(platform)) f.platform = platform;
  const compliance = q.get("compliance");
  if (compliance && STATES.includes(compliance)) f.compliance = compliance;
  const seen = q.get("seen");
  if (seen && SEEN.includes(seen)) f.seen = seen;
  const clock = q.get("clock");
  if (clock && CLOCKS.includes(clock)) f.clock = clock;
  if (q.get("unassigned") === "1") f.unassigned = true;
  if (q.get("held") === "1") f.held = true;
  const group = q.get("group");
  if (group && /^[0-9a-f-]{36}$/i.test(group)) f.group = group;
  if (q.get("profile_results") === "none") f.noProfileResults = true;
  if (q.get("reconnect") === "waiting") f.reconnect = true;
  if (q.get("replacement") === "waiting") f.replacement = true;
  // Which policy a device should hold depends on its group and platform, so it needs both.
  const policy = q.get("policy");
  if (policy && POLICY.includes(policy) && f.group && f.platform) f.policy = policy;
  const text = (name: string) => (q.get(name) ?? "").slice(0, 300) || undefined;
  const uuid = (name: string) => (/^[0-9a-f-]{36}$/i.test(q.get(name) ?? "") ? q.get(name)! : undefined);
  const app: DeviceFilter = { appKey: text("app_key"), appSource: uuid("app_source"), appId: uuid("app_id"), securityProduct: text("security_product"), agentVersion: text("agent_version") };
  for (const k of [...APP, "agentVersion"] as const) if (app[k]) f[k] = app[k];
  if (hasApp(f) && q.has("app_version")) f.appVersion = text("app_version") ?? "";
  const services = q.get("services");
  if (services && SERVICES.includes(services)) f.services = services;
  const security = q.get("security");
  if (security && securityValues().includes(security)) {
    f.security = security;
    const days = Number(q.get("stale_days"));
    if (security === "stale" && Number.isInteger(days) && days >= 1 && days <= 365) f.staleDays = days;
  }
  return f;
}

/** The same filter as query parameters of `GET /api/v1/devices` (each starting with `&`). */
export function deviceFilterQuery(f: DeviceFilter): string {
  let s = "";
  if (f.group) s += `&device_group_id=${encodeURIComponent(f.group)}`;
  if (f.platform) s += `&platform=${encodeURIComponent(f.platform)}`;
  if (f.compliance) s += `&compliance=${encodeURIComponent(f.compliance)}`;
  if (f.seen) s += `&seen=${encodeURIComponent(f.seen)}`;
  if (f.clock) s += `&clock=${encodeURIComponent(f.clock)}`;
  if (f.unassigned) s += "&unassigned=true";
  if (f.held) s += "&downloads_held=true";
  if (f.noProfileResults) s += "&profile_results=none";
  if (f.reconnect) s += "&reconnect=waiting";
  if (f.replacement) s += "&replacement=waiting";
  if (f.policy && f.group && f.platform) s += `&policy=${encodeURIComponent(f.policy)}`;
  if (f.services) s += `&services=${encodeURIComponent(f.services)}`;
  if (f.security) s += `&security=${encodeURIComponent(f.security)}`;
  if (f.security === "stale" && f.staleDays) s += `&stale_days=${f.staleDays}`;
  for (const k of [...APP, "agentVersion"] as const) if (f[k]) s += `&${PARAM[k]}=${encodeURIComponent(f[k])}`;
  if (hasApp(f) && f.appVersion !== undefined) s += `&app_version=${encodeURIComponent(f.appVersion)}`;
  return s;
}

/** Whether any filter is set. */
export function filtered(f: DeviceFilter): boolean {
  return KEYS.some((k) => !!f[k]);
}

/** A compliance state in words; `not_reporting` is never a failure. */
export function stateLabel(key: string): string {
  if (key === "compliant") return t("Compliant");
  if (key === "non_compliant") return t("Not compliant");
  if (key === "not_reporting") return t("Not reporting");
  if (key === "pending") return t("Pending");
  return key;
}

/** When a device was last seen, in words; `days` is the setting `devices.not_seen_days` when known. */
export function seenLabel(key: string, days?: number): string {
  if (key === "never") return t("Never seen");
  if (key === "not_seen") return days ? tn(days, "Not seen for {n} day", "Not seen for {n} days") : t("Not seen for a while");
  if (key === "recent") return days ? tn(days, "Seen in the last {n} day", "Seen in the last {n} days") : t("Seen recently");
  return key;
}

/** A device clock as the list filters it, in words; `secs` is the setting `devices.clock_off_secs`
 * when known. Not reported is never a wrong clock. */
export function clockLabel(key: string, secs?: number): string {
  if (key === "off") {
    if (!secs) return t("Clock off");
    return secs % 60 === 0
      ? tn(secs / 60, "Clock off by more than {n} minute", "Clock off by more than {n} minutes")
      : tn(secs, "Clock off by more than {n} second", "Clock off by more than {n} seconds");
  }
  if (key === "right") return t("Clock right");
  if (key === "not_reported") return t("Clock not reported");
  return key;
}

/** The kinds of security tools coverage counts, in words (the server's `CATEGORIES`). */
export const SECURITY_CATEGORIES: [string, () => string][] = [
  ["antimalware", () => t("Anti-malware")],
  ["edr", () => "EDR"],
  ["siem", () => t("SIEM / log agent")],
  ["vulnerability", () => t("Vulnerability scanner")],
  ["nac", () => t("Network access (NAC)")],
];

/** Every value of the device list's `security` filter (the server's `device_states`). */
export function securityValues(): string[] {
  return ["reporting", "stale", ...SECURITY_CATEGORIES.flatMap(([c]) => [`with_${c}`, `without_${c}`])];
}

/** What a number of Security tools counts, in words. */
export function securityLabel(key: string, staleDays?: number): string {
  if (key === "reporting") return t("Devices reporting security tools");
  if (key === "stale") return t("Devices with signatures older than {staleDays} days", { staleDays: staleDays ?? 7 });
  const [kind, cat] = [key.slice(0, key.indexOf("_")), key.slice(key.indexOf("_") + 1)];
  const label = SECURITY_CATEGORIES.find(([c]) => c === cat)?.[1]() ?? cat;
  return kind === "with" ? t("Running: {category}", { category: label }) : t("Without: {category}", { category: label });
}

/** How a device's merged policy compares with its group's, in words. */
export function policyLabel(key: string): string {
  if (key === "in_sync") return t("In sync");
  if (key === "not_yet_applied") return t("Not yet applied");
  if (key === "not_reported") return t("Not reported");
  return key;
}

/** What a number of Compliance > Services counts, in words (the tile's own label). */
export function servicesLabel(key: string): string {
  if (key === "reporting") return t("Devices reporting services");
  if (key === "finding") return t("Devices with a finding");
  if (key === "failed") return t("Devices with a service setting failed");
  if (key === "rolled_back") return t("Devices where safe apply undid a change");
  if (key === "pending_reboot") return t("Devices waiting for a restart");
  return key;
}

/** Each filter that is set, in words, with the filter left when it is cleared. */
export function filterChips(f: DeviceFilter, days?: number, groupName?: (id: string) => string | undefined, appName?: string, clockSecs?: number): { key: string; label: string; without: DeviceFilter }[] {
  const out: { key: string; label: string; without: DeviceFilter }[] = [];
  const drop = (k: keyof DeviceFilter): DeviceFilter => {
    const rest = { ...f };
    delete rest[k];
    return rest;
  };
  if (f.group) out.push({ key: "group", label: `${t("Group")}: ${groupName?.(f.group) ?? f.group.slice(0, 8)}`, without: { ...drop("group"), policy: undefined } });
  if (f.platform) out.push({ key: "platform", label: `${t("Platform")}: ${platformLabel(f.platform)}`, without: f.platform === "linux" ? { ...drop("platform"), services: undefined, policy: undefined } : { ...drop("platform"), policy: undefined } }); // the services filter means Windows without it
  if (f.compliance) out.push({ key: "compliance", label: `${t("Last policy report")}: ${stateLabel(f.compliance)}`, without: drop("compliance") });
  if (f.seen) out.push({ key: "seen", label: `${t("Last seen")}: ${seenLabel(f.seen, days)}`, without: drop("seen") });
  if (f.clock) out.push({ key: "clock", label: clockLabel(f.clock, clockSecs), without: drop("clock") });
  if (f.unassigned) out.push({ key: "unassigned", label: t("Only devices without a user"), without: drop("unassigned") });
  if (f.held) out.push({ key: "held", label: t("Only devices with downloads held back or paused"), without: drop("held") });
  if (f.policy) out.push({ key: "policy", label: `${t("Merged policy")}: ${policyLabel(f.policy)}`, without: drop("policy") });
  if (f.security) {
    const rest = drop("security");
    delete rest.staleDays;
    out.push({ key: "security", label: `${t("Security tools")}: ${securityLabel(f.security, f.staleDays)}`, without: rest });
  }
  if (f.services) out.push({ key: "services", label: `${f.platform === "linux" ? t("Linux services") : t("Windows services")}: ${servicesLabel(f.services)}`, without: drop("services") });
  if (f.reconnect) out.push({ key: "reconnect", label: t("Devices asking to come back"), without: drop("reconnect") });
  if (f.replacement) out.push({ key: "replacement", label: t("Replacements to approve"), without: drop("replacement") });
  if (hasApp(f)) {
    const name = appName ?? f.appKey ?? f.securityProduct ?? "";
    const version = f.appVersion === undefined ? "" : f.appVersion || t("unknown version");
    out.push({
      key: "app",
      label: `${f.appId ? t("Installed by MyDM") : t("Installed")}: ${[name, version].filter(Boolean).join(" ")}`,
      without: { ...f, appKey: undefined, appSource: undefined, appId: undefined, securityProduct: undefined, appVersion: undefined },
    });
  }
  if (f.agentVersion) out.push({ key: "agentVersion", label: t("MyDM agent {version}", { version: f.agentVersion }), without: drop("agentVersion") });
  if (f.noProfileResults) out.push({ key: "noProfileResults", label: t("Without compliance profile results"), without: drop("noProfileResults") });
  return out;
}
