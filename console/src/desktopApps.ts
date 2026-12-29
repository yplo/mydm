// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Desktop package import: what the console shows and suggests for an uploaded MSI, EXE or MSIX package.
import { t } from "./i18n";

export type PkgInfo = {
  format: string;
  name?: string;
  package_name?: string;
  version?: string;
  product_code?: string;
  manufacturer?: string;
  architecture?: string;
  install_scope?: "machine" | "user" | "dual";
  installer?: "nsis" | "inno" | "wix-burn";
  msix?: { kind: "package" | "bundle" | "framework"; package_family_name: string; signer: string; needs: { package_family_name: string; min_version?: string }[] };
};

export const MSI_SCOPE: Record<string, string> = {
  machine: t("All users (per machine, ALLUSERS=1)"),
  user: t("Per user (no ALLUSERS)"),
  dual: t("Either (dual-purpose, ALLUSERS=2)"),
};
export const INSTALLER: Record<string, string> = { nsis: "NSIS", inno: "Inno Setup", "wix-burn": "WiX bundle" }; // i18n-ignore: product names

/** Apply the import options to the suggested desktop.applications@1 value (what the server does
 * for the options sent with the upload, so they can still be changed afterwards). */
export function withImportOptions(setting: Record<string, unknown>, info: PkgInfo, allUsers: boolean, removeShortcuts: boolean) {
  if (info.format !== "msi" && info.format !== "exe") return setting;
  const s: Record<string, unknown> = { ...setting, install_scope: allUsers ? "machine" : "package", remove_desktop_shortcuts: removeShortcuts };
  if (info.format === "exe" && info.installer === "inno" && Array.isArray(s.install_args)) {
    const args = (s.install_args as string[]).filter((a) => a !== "/ALLUSERS");
    s.install_args = allUsers ? [...args, "/ALLUSERS"] : args;
  }
  return s;
}
