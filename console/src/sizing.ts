// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Server sizing (PLAN.md, "Server sizing and feature recommendations"): what each optional feature
// costs in memory, disk and network, and which to turn on or off so the server stays within its
// memory target and fits its disk and links. Pure logic, used by the sizing panel on the Settings
// page and by the sizing step of first-run setup; the figures come from the supervisor's
// GET /system/v1/resources and the `sizing.*` settings.
//
// Memory figures are estimates: idle figures measured in the lab container on 1 Dec 2026 (core
// services about 50 MB together, mdm-staging about 130 MB, PostgreSQL 17 about 270 MB with 128 MB
// shared buffers and a 54 MB database), plus room for peaks such as reading a large feed index or
// importing the Windows update catalog. Where a feature's service runs, the measured figure
// replaces the estimate when it is higher.

/** Marks English text for the translation catalogs; the panel translates it with the real t(). */
const t = (english: string) => english;

/** What GET /system/v1/resources returns (v 1; fields are only ever added). */
export interface Resources {
  v: number;
  measured_at: number;
  memory: { limit_mb?: number | null; used_mb?: number | null; host_total_mb: number; host_available_mb: number };
  services: { name: string; running: boolean; rss_mb: number }[];
  disk?: { volume: string; total_gb: number; free_gb: number; write_mbps?: number | null } | null;
  network: { link_mbps?: number | null };
}

/** Whether the feature exists today or is still planned (shown so the admin can plan for it). */
export type Availability = "built" | "planned";

/**
 * How the feature is turned on or off, which also answers whether it frees memory:
 * - `service`: its own process; the supervisor starts or stops it (today through an environment
 *   variable and a container restart; PLAN.md "Turning features on and off at runtime").
 * - `restart`: code inside a running service, switched by configuration; that one service restarts.
 * - `on_demand`: uses memory only while a job runs (an import, a sync), nothing to switch off.
 * - `external`: runs outside the mdm container (its own container or host).
 */
export type Switch = "service" | "restart" | "on_demand" | "external";

export interface Feature {
  id: string;
  /** English name; the panel translates it. */
  name: string;
  what: string;
  availability: Availability;
  /** Can't be turned off. */
  required?: boolean;
  /** On in a new install. The default set fits in 2 GB. */
  defaultOn: boolean;
  /** Services whose measured memory counts for this feature. */
  services?: string[];
  /** Counts against the mdm container's own memory limit (false: runs in another container). */
  inContainer: boolean;
  memMb: number;
  memPerDeviceMb?: number;
  diskGb: number;
  diskPerDeviceMb?: number;
  /** Minimum internet download speed (Mbit/s) for it to be useful. */
  internetMbps?: number;
  /** Minimum local network speed (Mbit/s). */
  lanMbps?: number;
  /** Minimum disk write speed (MB/s). */
  diskMbps?: number;
  /** Needs another feature on. */
  needs?: string;
  switch: Switch;
  /** How to turn it on or off today (environment variable or setting). */
  how: string;
  /** Higher stays on longer when memory is short. */
  priority: number;
  /** Recommended on (and switched on by the server itself) when the content volume has less than
   * this many GB free: pass-through downloads save disk instead of using it. */
  autoBelowFreeGb?: number;
}

export const FEATURES: Feature[] = [
  {
    id: "core",
    name: t("Core services"),
    what: t("Admin API and web console, device API, push (MQTT) and the supervisor."),
    availability: "built",
    required: true,
    defaultOn: true,
    services: ["mdm-api", "mdm-device", "mdm-broker", "mdm-supervisor"],
    inContainer: true,
    memMb: 128,
    memPerDeviceMb: 0.03,
    diskGb: 2,
    diskPerDeviceMb: 0.5,
    switch: "service",
    how: t("Always on"),
    priority: 100,
  },
  {
    id: "postgres",
    name: t("PostgreSQL on this host"),
    what: t("The database container beside mdm (deploy/compose.yml). Turn it off here when the database runs on another server."),
    availability: "built",
    defaultOn: true,
    inContainer: false,
    memMb: 384,
    memPerDeviceMb: 0.1,
    diskGb: 1,
    diskPerDeviceMb: 5,
    diskMbps: 20,
    switch: "external",
    how: t("deploy/compose.yml, or MDM_DATABASE_URL pointing at another server"),
    priority: 90,
  },
  {
    id: "staging",
    name: t("App feeds (staging)"),
    what: t("Follows Chocolatey, NuGet and winget for new app versions and downloads them into the content store."),
    availability: "built",
    defaultOn: true,
    services: ["mdm-staging"],
    inContainer: true,
    memMb: 192,
    diskGb: 10,
    internetMbps: 2,
    switch: "service",
    how: t("MDM_STAGING=connected"),
    priority: 60,
  },
  {
    id: "pass_through",
    name: t("Pass-through downloads"),
    what: t("Devices get feed packages, Windows updates and drivers streamed from the internet through the MDM instead of from copies kept on its disk. Saves disk space; installs then need the internet link and are as fast as it."),
    availability: "planned",
    defaultOn: false,
    needs: "staging",
    services: ["mdm-staging"],
    inContainer: true,
    memMb: 64,
    diskGb: 0,
    internetMbps: 20,
    switch: "restart",
    how: t("Setting content.pass_through (turned on by itself below 50 GB free)"),
    priority: 55,
    autoBelowFreeGb: 50,
  },
  {
    id: "apt",
    name: t("Linux package repositories"),
    what: t("Reads apt repository indexes (tens of thousands of packages) for the package browser and tracked .deb apps."),
    availability: "built",
    defaultOn: true,
    inContainer: true,
    memMb: 256,
    diskGb: 5,
    internetMbps: 5,
    needs: "staging",
    switch: "on_demand",
    how: t("Add or remove apt feeds on the Apps & updates page"),
    priority: 40,
  },
  {
    id: "fdroid",
    name: t("Android app repositories (F-Droid)"),
    what: t("Reads F-Droid indexes and downloads APKs for Android devices."),
    availability: "built",
    defaultOn: true,
    inContainer: true,
    memMb: 160,
    diskGb: 3,
    internetMbps: 2,
    needs: "staging",
    switch: "on_demand",
    how: t("Add or remove F-Droid feeds on the Apps & updates page"),
    priority: 35,
  },
  {
    id: "windows_updates",
    name: t("Windows updates"),
    what: t("Downloads and imports the Windows update catalog every week (wsusscn2.cab, about 700 MB) and serves approved updates through the built-in WSUS endpoint."),
    availability: "built",
    defaultOn: true,
    inContainer: true,
    memMb: 384,
    diskGb: 30,
    internetMbps: 10,
    diskMbps: 30,
    switch: "on_demand",
    how: t("Settings > Windows update catalog (schedule or by hand); approve updates per group"),
    priority: 70,
  },
  {
    id: "netboot",
    name: t("Network boot"),
    what: t("TFTP and install media for installing Windows and Linux over the network."),
    availability: "built",
    defaultOn: false,
    inContainer: true,
    memMb: 48,
    diskGb: 20,
    lanMbps: 100,
    switch: "restart",
    how: t("MDM_NETBOOT_URL and MDM_NETBOOT_TFTP_LISTEN (restarts mdm-device)"),
    priority: 30,
  },
  {
    id: "clamav",
    name: t("Malware scanning (ClamAV)"),
    what: t("Scans the packages staging downloads before they can be approved. Its signature database alone needs 1 to 1.5 GB of memory."),
    availability: "built",
    defaultOn: false,
    inContainer: false,
    memMb: 1280,
    diskGb: 1,
    internetMbps: 1,
    switch: "external",
    how: t("The scan profile of deploy/compose.yml with MDM_CLAMD=tcp://clamav:3310, then Settings, Malware scan"),
    priority: 20,
  },
  {
    id: "remote_assist",
    name: t("Remote assistance (guacd)"),
    what: t("Remote desktop sessions from the web admin; each open session adds about 50 MB."),
    availability: "planned",
    defaultOn: false,
    inContainer: true,
    memMb: 160,
    lanMbps: 10,
    diskGb: 1,
    switch: "service",
    how: t("Planned"),
    priority: 25,
  },
  {
    id: "headscale",
    name: t("Mesh VPN (Headscale)"),
    what: t("Reaches devices outside the office network through a WireGuard mesh."),
    availability: "planned",
    defaultOn: false,
    inContainer: true,
    memMb: 96,
    memPerDeviceMb: 0.05,
    diskGb: 1,
    switch: "service",
    how: t("Planned"),
    priority: 25,
  },
  {
    id: "amapi",
    name: t("Google Android Management (AMAPI)"),
    what: t("Manages Android devices through Google; the only part of the server that calls Google."),
    availability: "planned",
    defaultOn: false,
    inContainer: true,
    memMb: 48,
    diskGb: 0.1,
    internetMbps: 1,
    switch: "service",
    how: t("Planned"),
    priority: 25,
  },
];

/** The memory target in a new install, and the least the default features need. */
export const DEFAULT_TARGET_MB = 4096;
export const MINIMUM_TARGET_MB = 2048;

/** Memory kept free for peaks, the page cache and the OS: 15 %, at least 256 MB. */
export function headroomMb(targetMb: number): number {
  return Math.max(256, Math.round(targetMb * 0.15));
}

export interface Inputs {
  /** `sizing.memory_target_mb`: 0 = the container's limit or the host's memory. */
  targetMb: number;
  devices: number;
  /** 0 = unknown. */
  internetMbps: number;
  /** 0 = use the measured link speed. */
  lanMbps: number;
  /** 0 = use the measured write speed. */
  diskMbps: number;
}

export type TargetSource = "setting" | "container" | "host" | "default";

export type IssueCode =
  | "needs_feature" // params: feature
  | "internet_unknown" // params: need
  | "internet_slow" // params: need, have
  | "lan_slow" // params: need, have
  | "disk_slow" // params: need, have
  | "disk_full" // params: need, free
  | "disk_low_auto" // params: free, below
  | "memory_short"; // params: need, left

export interface Issue {
  code: IssueCode;
  /** `bad` stops it working; `warn` makes it slow or worth checking; `info` is a hint. */
  tone: "bad" | "warn" | "info";
  params: Record<string, string | number>;
}

/** What the panel suggests for a feature. */
export type Advice = "keep" | "turn_off" | "turn_on" | "can_turn_on" | "leave_off" | "required";

export interface Row {
  feature: Feature;
  on: boolean;
  /** Estimate with the fleet size; replaced by `measuredMb` when that is higher. */
  memMb: number;
  measuredMb?: number;
  diskGb: number;
  issues: Issue[];
  advice: Advice;
}

export interface Plan {
  targetMb: number;
  targetSource: TargetSource;
  /** The container's own limit, when it has one. */
  containerLimitMb?: number;
  headroomMb: number;
  totalMb: number;
  /** Memory of the features inside the mdm container (checked against its limit). */
  containerMb: number;
  diskGb: number;
  freeGb?: number;
  rows: Row[];
  fits: boolean;
  /** Effective speeds after overrides; undefined = unknown. */
  internetMbps?: number;
  lanMbps?: number;
  diskMbps?: number;
}

function round(n: number): number {
  return Math.round(n);
}

export function effectiveTarget(i: Inputs, r?: Resources | null): { mb: number; source: TargetSource } {
  const limit = r?.memory.limit_mb ?? undefined;
  const host = r?.memory.host_total_mb || undefined;
  if (i.targetMb > 0) {
    if (limit && limit < i.targetMb) return { mb: limit, source: "container" };
    if (!limit && host && host < i.targetMb) return { mb: host, source: "host" };
    return { mb: i.targetMb, source: "setting" };
  }
  if (limit) return { mb: limit, source: "container" };
  if (host) return { mb: host, source: "host" };
  return { mb: DEFAULT_TARGET_MB, source: "default" };
}

/** Which features run now, from the measured services (core always; others by their service). */
export function detectOn(r?: Resources | null): Record<string, boolean> {
  const on: Record<string, boolean> = {};
  for (const f of FEATURES) {
    const svc = f.services?.filter((s) => s !== "mdm-supervisor");
    if (r && svc?.length) on[f.id] = svc.some((s) => r.services.some((x) => x.name === s && x.running));
    else on[f.id] = f.defaultOn;
  }
  on.core = true;
  return on;
}

export function defaultsOn(): Record<string, boolean> {
  return Object.fromEntries(FEATURES.map((f) => [f.id, f.defaultOn]));
}

function memOf(f: Feature, devices: number, r?: Resources | null): { mem: number; measured?: number } {
  const est = f.memMb + (f.memPerDeviceMb ?? 0) * devices;
  let measured: number | undefined;
  if (r && f.services?.length) {
    const running = r.services.filter((s) => f.services!.includes(s.name) && s.running);
    if (running.length) measured = running.reduce((a, s) => a + s.rss_mb, 0);
  }
  return { mem: round(Math.max(est, measured ?? 0)), measured };
}

/** Work out totals, problems and advice for the features in `on`. */
export function plan(i: Inputs, on: Record<string, boolean>, r?: Resources | null): Plan {
  const { mb: targetMb, source } = effectiveTarget(i, r);
  const head = headroomMb(targetMb);
  const budget = targetMb - head;
  const internet = i.internetMbps > 0 ? i.internetMbps : undefined;
  const lan = i.lanMbps > 0 ? i.lanMbps : r?.network.link_mbps ?? undefined;
  const disk = i.diskMbps > 0 ? i.diskMbps : r?.disk?.write_mbps ?? undefined;
  const free = r?.disk?.free_gb;
  const devices = Math.max(0, i.devices);

  const rows: Row[] = FEATURES.map((f) => {
    const m = memOf(f, devices, r);
    return {
      feature: f,
      on: f.required ? true : !!on[f.id],
      memMb: m.mem,
      measuredMb: m.measured,
      diskGb: Math.round((f.diskGb + ((f.diskPerDeviceMb ?? 0) * devices) / 1024) * 10) / 10,
      issues: [],
      advice: f.required ? "required" : "keep",
    };
  });
  const byId = Object.fromEntries(rows.map((x) => [x.feature.id, x]));

  // Problems that don't depend on memory: links, disk speed, dependencies.
  for (const row of rows) {
    const f = row.feature;
    if (f.needs && !byId[f.needs]?.on) row.issues.push({ code: "needs_feature", tone: "bad", params: { feature: byId[f.needs].feature.name } });
    if (f.internetMbps) {
      if (internet === undefined) row.issues.push({ code: "internet_unknown", tone: "info", params: { need: f.internetMbps } });
      else if (internet < f.internetMbps) row.issues.push({ code: "internet_slow", tone: "warn", params: { need: f.internetMbps, have: internet } });
    }
    if (f.lanMbps && lan !== undefined && lan < f.lanMbps) row.issues.push({ code: "lan_slow", tone: "warn", params: { need: f.lanMbps, have: lan } });
    if (f.diskMbps && disk !== undefined && disk < f.diskMbps) row.issues.push({ code: "disk_slow", tone: "warn", params: { need: f.diskMbps, have: Math.round(disk) } });
  }

  // Disk space: features on take theirs first (in priority order); the rest must fit what's left.
  if (free !== undefined) {
    let left = free;
    const order = [...rows].sort((a, b) => b.feature.priority - a.feature.priority);
    for (const row of order.filter((x) => x.on)) {
      if (row.diskGb > left) row.issues.push({ code: "disk_full", tone: "bad", params: { need: row.diskGb, free: Math.max(0, Math.round(left * 10) / 10) } });
      left -= row.diskGb;
    }
    for (const row of order.filter((x) => !x.on)) {
      if (row.diskGb > Math.max(0, left)) row.issues.push({ code: "disk_full", tone: "bad", params: { need: row.diskGb, free: Math.max(0, Math.round(left * 10) / 10) } });
    }
  }

  const sum = (xs: Row[]) => xs.reduce((a, x) => a + x.memMb, 0);
  const onRows = rows.filter((x) => x.on);
  const totalMb = sum(onRows);
  const containerMb = sum(onRows.filter((x) => x.feature.inContainer));
  const limit = r?.memory.limit_mb ?? undefined;
  // Container limit: only the features inside the mdm container count against it.
  const containerBudget = limit ? limit - headroomMb(limit) : Infinity;

  // Memory: turn off the least important optional features until the rest fits.
  let kept = totalMb;
  let keptContainer = containerMb;
  const optional = onRows.filter((x) => !x.feature.required).sort((a, b) => a.feature.priority - b.feature.priority);
  for (const row of optional) {
    if (kept <= budget && keptContainer <= containerBudget) break;
    if (row.feature.switch === "external" && keptContainer > containerBudget && kept <= budget) continue;
    row.advice = "turn_off";
    kept -= row.memMb;
    if (row.feature.inContainer) keptContainer -= row.memMb;
  }
  // Features on that don't work here (missing dependency, no disk) are better off.
  for (const row of onRows) {
    if (row.advice === "keep" && row.issues.some((x) => x.tone === "bad")) row.advice = "turn_off";
  }

  // Features that save disk: recommended once free space drops below their threshold (the server
  // turns them on by itself then, PLAN.md "Pass-through downloads").
  if (free !== undefined) {
    for (const row of rows) {
      const below = row.feature.autoBelowFreeGb;
      if (below !== undefined && free < below) row.issues.push({ code: "disk_low_auto", tone: "info", params: { free: Math.round(free), below } });
    }
  }

  // Features off: suggest those that fit in what's left, defaults first.
  let left = budget - kept;
  let leftContainer = containerBudget - keptContainer;
  const off = rows.filter((x) => !x.on).sort((a, b) => b.feature.priority - a.feature.priority);
  for (const row of off) {
    const fitsMem = row.memMb <= left && (!row.feature.inContainer || row.memMb <= leftContainer);
    const blocked = row.issues.some((x) => x.tone === "bad" && x.code !== "needs_feature") || (row.feature.needs && !byId[row.feature.needs].on);
    if (!fitsMem) {
      row.advice = "leave_off";
      row.issues.push({ code: "memory_short", tone: "warn", params: { need: row.memMb, left: Math.max(0, round(left)) } });
    } else if (blocked) {
      row.advice = "leave_off";
    } else {
      const lowDisk = row.issues.some((x) => x.code === "disk_low_auto");
      row.advice = (row.feature.defaultOn || lowDisk) && row.feature.availability === "built" ? "turn_on" : "can_turn_on";
      if (row.advice === "turn_on") {
        left -= row.memMb;
        if (row.feature.inContainer) leftContainer -= row.memMb;
      }
    }
  }

  return {
    targetMb,
    targetSource: source,
    containerLimitMb: limit,
    headroomMb: head,
    totalMb,
    containerMb,
    diskGb: Math.round(onRows.reduce((a, x) => a + x.diskGb, 0) * 10) / 10,
    freeGb: free,
    rows,
    fits: totalMb <= budget && containerMb <= containerBudget,
    internetMbps: internet,
    lanMbps: lan,
    diskMbps: disk,
  };
}
