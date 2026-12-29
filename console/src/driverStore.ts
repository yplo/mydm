// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** A Windows device's driver packages (inventory section `driver_store`, docs/contracts/v1.md §76):
 * reading the section, the reasons in words, and what to send to remove some. */
import { t } from "./i18n";

export interface StorePackage {
  inf: string;
  original_name: string;
  provider?: string;
  class?: string;
  version?: string;
  date?: string;
  size?: number;
  verdict: string;
  why: string;
  newer?: string;
  last_connected?: string;
  /** Absent devices whose Windows record goes with it (`remove_device_records`). */
  devices?: string[];
}

export interface RemovedPackage {
  inf: string;
  original_name: string;
  provider?: string;
  version?: string;
  size?: number;
  why: string;
  at: string;
}

export interface DriverStore {
  setting: { mode?: string; superseded?: boolean; absent_hardware?: boolean; absent_days?: number; keep_previous?: number };
  from_policy: boolean;
  packages: StorePackage[];
  removed: RemovedPackage[];
}

/** Packages one request may name (`mdm_core::driver_store::MAX_PER_RUN`). */
export const AT_ONCE = 25;

/** The section, or null when the device doesn't report it (an older agent or Windows). */
export function driverStoreOf(data: unknown): DriverStore | null {
  const d = data as Partial<DriverStore> | null | undefined;
  if (!d || !Array.isArray(d.packages)) return null;
  return { setting: d.setting ?? {}, from_policy: d.from_policy === true, packages: d.packages, removed: d.removed ?? [] };
}

/** What may go, largest first, and what stays, by name. */
export function split(s: DriverStore): { removable: StorePackage[]; kept: StorePackage[]; bytes: number } {
  const removable = s.packages.filter((p) => p.verdict === "removable").sort((a, b) => (b.size ?? 0) - (a.size ?? 0));
  const kept = s.packages.filter((p) => p.verdict !== "removable").sort((a, b) => a.original_name.localeCompare(b.original_name) || (b.version ?? "").localeCompare(a.version ?? ""));
  return { removable, kept, bytes: removable.reduce((n, p) => n + (p.size ?? 0), 0) };
}

/** Why a package may go or stays; a reason this console doesn't know is shown as sent. */
export function whyText(p: { why: string; newer?: string; last_connected?: string }): string {
  switch (p.why) {
    case "superseded":
      return p.newer ? t("Older version: {version} is in use", { version: p.newer }) : t("Older version of a driver in use");
    case "hardware_gone":
      return p.last_connected ? t("Its hardware was last connected on {date}", { date: p.last_connected }) : t("Its hardware is gone");
    case "in_use":
      return t("A connected device uses it");
    case "boot_critical":
      return t("Windows needs it to start");
    case "previous":
      return t("Previous version, kept to go back to");
    case "recently_connected":
      return p.last_connected ? t("Its hardware was connected recently, on {date}", { date: p.last_connected }) : t("Its hardware was connected recently");
    case "mydm":
      return t("Approved in MyDM, or needed to roll back");
    case "printer":
      return t("A printer driver uses it");
    case "firmware":
      return t("Firmware");
    case "service":
      return t("A Windows service runs from it");
    case "restart_pending":
      return t("Windows waits for a restart");
    case "not_selected":
      return t("Not needed, but the policy leaves this kind alone");
    case "refused":
      return t("Windows refused to remove it");
    case "device_record":
      return p.last_connected ? t("Windows still remembers its hardware, last connected on {date}", { date: p.last_connected }) : t("Windows still remembers its hardware");
    case "undetermined":
      return t("Can't tell whether it is needed");
    default:
      return p.why.replace(/_/g, " ");
  }
}

/** The old devices whose Windows record goes with these packages, each name once. */
export function deviceNames(l: StorePackage[]): string {
  return [...new Set(l.flatMap((p) => p.devices ?? []))].join(", ");
}

/** The request's packages for these numbers, at most what one request takes. */
export function request(removable: StorePackage[], chosen: Set<string>): { inf: string; original_name: string; version?: string }[] {
  return removable
    .filter((p) => chosen.has(p.inf))
    .slice(0, AT_ONCE)
    .map(({ inf, original_name, version }) => ({ inf, original_name, version }));
}
