// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// An app's files over all devices and what approves each, as the API answers them for the app's tree
// (appFileTree.tsx) and for App control's list (allowedFiles.tsx): the same data and words in both.
import { t } from "./i18n";
import type { Signer } from "./provenance";
import type { Rule } from "./appControl";

export interface Build {
  version?: string | null;
  sha256?: string | null;
  signer?: Signer;
  channel: string;
  devices: number;
  /** What approves it; absent: no entry covers it. */
  by?: string | null;
  /** It came into the app's folder, or changed there, after the install. */
  later?: boolean;
  /** What a device's anti-malware found in it. */
  malware?: string | null;
  refused?: boolean;
}

/** A build no entry covers and nobody has refused. */
export const isOpen = (b: Build) => !b.by && !b.refused;

export interface AppFolder {
  path: string;
  devices: number;
  /** Devices where every program in it is approved, not only those of the install. */
  whole: number;
}

export interface AppFile {
  path?: string | null;
  builds: Build[];
}

export interface AppFiles {
  devices: number;
  folders: AppFolder[];
  files: AppFile[];
  more_files: boolean;
  lists: string[];
  deviations: number;
}

export interface Allowed {
  app_id?: string | null;
  name: string;
  action: string;
  published: boolean;
  rules: Rule[];
  devices: number;
  folders: AppFolder[];
  files: AppFile[];
  more_files: boolean;
  deviations: number;
}

/** What approves a file, in words. */
export function byText(by?: string | null): string {
  switch (by) {
    case "folder":
      return t("In the app's folder");
    case "hash":
      return t("File hash");
    case "package":
      return t("Unchanged file of the package");
    case "rule":
      return t("Another entry: signer, path or package");
    case "not_reported":
      return t("Folder or hash (an older agent doesn't say)");
    default:
      return t("Not approved");
  }
}

/** The files with the builds that match what was typed (a path, version, hash or signer). */
export function searchFiles(files: AppFile[], q: string): AppFile[] {
  const s = q.trim().toLowerCase();
  if (!s) return files;
  const has = (v?: string | null) => !!v?.toLowerCase().includes(s);
  return files.flatMap((f) => {
    if (has(f.path)) return [f];
    const builds = f.builds.filter((b) => has(b.version) || has(b.sha256) || (!!b.signer && b.signer !== "unsigned" && has(b.signer.by)));
    return builds.length ? [{ ...f, builds }] : [];
  });
}
