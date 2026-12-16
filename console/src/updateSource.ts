// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.

/**
 * Which update settings the Windows Update server choice leaves in use. The Windows Update server
 * section shows only the fields of the chosen source (owner, 15 Dec 2026), with the ones most
 * sites never change under Advanced. With their own WSUS server MyDM takes in no catalog and
 * handles no drivers (owner, 13 Dec 2026), so those sections stay, greyed out with the reason.
 * Values are kept for a later change (docs/WEB-ADMIN.md, "Where PCs get Windows updates").
 */
import { t } from "./i18n";

/** Why `key` is greyed out while PCs get updates from `source`, or null when it is used. */
export function unusedBecause(key: string, source: unknown): string | null {
  const catalogOrDrivers = key.startsWith("os_catalog.") || key.startsWith("drivers.");
  return source === "wsus" && catalogOrDrivers ? t("Not used with your own WSUS server") : null;
}

/** Where the Windows Update server section shows `key`, given the source and install choices. */
export function placement(key: string, source: unknown, install: unknown): "shown" | "advanced" | "hidden" {
  switch (key) {
    case "windows_update.wsus_url":
      return source === "wsus" ? "shown" : "hidden";
    case "windows_update.mydm_url":
      // Empty is right for most: PCs then use the address they enroll with.
      return source === "mydm" ? "advanced" : "hidden";
    case "windows_update.block_microsoft":
      return source === "mydm" ? "advanced" : "hidden";
    case "windows_update.install":
      return source === "unmanaged" ? "hidden" : "shown";
    case "windows_update.install_hour":
      return source === "unmanaged" || install !== "automatic" ? "hidden" : "shown";
  }
  return "shown";
}
