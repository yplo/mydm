// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The steps of an app's way onto a device as the API answers them, and their words.
import { t } from "./i18n";

export type Signer = "unsigned" | { by: string } | null;

/** What the device reported; an absent field was not reported. */
export interface Trace {
  app_key: string;
  name: string;
  version?: string | null;
  channel: string;
  origin?: string | null;
  by?: string | null;
  installed_at?: string | null;
  app_signer?: Signer;
  installer?: { file?: string | null; sha256?: string | null; signer?: Signer } | null;
  programs?: { path: string; sha256?: string | null }[] | null;
  programs_total?: number | null;
  /** What MyDM installed before something else updated the app. */
  first?: { app_id: string; version?: string | null; at?: string | null; sha256?: string | null } | null;
  /** Updates MyDM didn't make, oldest first. */
  updates?: { from?: string | null; to: string; at: string; same_signer?: boolean | null; signers?: string[] }[];
}

/** Whether MyDM installed the app, also when something else updated it since. */
export const fromMydm = (x: Trace) => x.channel === "mdm" || !!x.first;

export interface Chain {
  device_id: string;
  hostname?: string | null;
  traced: boolean;
  feed?: { feed_id: string; feed_name: string; package_id: string; version: string; approved_by?: string | null; approved_at?: string | null } | null;
  app?: { id: string; name: string } | null;
  policy?: { id: string; name: string; version: number; published_by: string; published_at: string; deleted: boolean } | null;
  package?: { sha256: string; filename?: string | null; size: number } | null;
  trace: Trace;
}

/** How the app was installed, in words. */
export function installedBy(channel: string): string {
  const m: Record<string, string> = {
    mdm: "MyDM", // i18n-ignore
    wsus: "Windows Update", // i18n-ignore
    winget: "winget", // i18n-ignore
    snap: "Snap", // i18n-ignore
    flatpak: "Flatpak", // i18n-ignore
    adb: "adb", // i18n-ignore
    store: t("App store of the system"),
    other_store: t("Another app store"),
    user_installer: t("An installer somebody ran"),
    package_repo: t("Package repository"),
    local_package: t("A package file installed by hand"),
    sideload: t("An app file installed by hand"),
  };
  return m[channel] ?? t("Not known");
}

/** A file's name, from a Windows or a Linux path. */
export function programName(path: string): string {
  return path.split(/[\\/]/).pop() || path;
}

export function signerText(s?: Signer): string {
  if (!s) return "";
  return s === "unsigned" ? t("Not signed") : t("Signed by {signer}", { signer: s.by });
}

/** Whether an app, its policy or one of its programs matches what was typed (a name, path or hash). */
export function matchesSearch(c: Chain, q: string): boolean {
  const s = q.trim().toLowerCase();
  if (!s) return true;
  const x = c.trace;
  return [x.name, x.app_key, c.policy?.name, c.feed?.package_id, x.installer?.sha256, x.first?.sha256, ...(x.programs ?? []).flatMap((p) => [p.path, p.sha256])].some((v) => v?.toLowerCase().includes(s));
}

export interface Difference {
  kind: string;
  found: string;
  usual: string[];
}

/** Answer of `GET /apps/{id}/usual-origin`. */
export interface UsualOrigin {
  installs: number;
  watched: number;
  enough: boolean;
  agreement_percent: number;
  usual: { kind: string; value: string; installs: number }[];
  differing_total: number;
  differing: { device_id: string; hostname?: string | null; version?: string | null; installed_at?: string | null; differences: Difference[]; sensitive: boolean }[];
  more: boolean;
}

/** What a compared value is about. */
export function factLabel(kind: string): string {
  const m: Record<string, string> = {
    channel: t("Came from"),
    origin: t("Source"),
    app_signer: t("App signature"),
    installer_signer: t("Installer signature"),
    started_by: t("Installer started by"),
    change: t("Changed by the install"),
  };
  return m[kind] ?? kind;
}

/** A compared value in words: signers arrive as "unsigned" or "by <name>". */
export function factValue(kind: string, value: string): string {
  if (kind === "channel") return installedBy(value);
  if (kind === "app_signer" || kind === "installer_signer") return value === "unsigned" ? t("Not signed") : t("Signed by {signer}", { signer: value.replace(/^by /, "") });
  return value;
}
