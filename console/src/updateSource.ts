// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.

/**
 * Which update settings the Windows Update server choice makes unused (owner, 13 Dec 2026):
 * with their own WSUS server MyDM takes in no catalog and handles no drivers, and each server's
 * own fields mean nothing for the others. The settings page greys these out and keeps their
 * values for a later change (docs/WEB-ADMIN.md, "Where PCs get Windows updates").
 */
import { t } from "./i18n";

/** Why `key` does nothing while PCs get updates from `source`, or null when it is used. */
export function unusedBecause(key: string, source: unknown): string | null {
  const own = t("Not used with your own WSUS server");
  if (source === "wsus" && (key.startsWith("os_catalog.") || key.startsWith("drivers."))) return own;
  switch (key) {
    case "windows_update.wsus_url":
      return source === "wsus" ? null : t("Only used with your own WSUS server");
    case "windows_update.mydm_url":
    case "windows_update.block_microsoft":
      return source === "mydm" ? null : t("Only used with MyDM's WSUS function");
    case "windows_update.install":
    case "windows_update.install_hour":
      return source === "unmanaged" ? t("Not used while Windows updates aren't managed") : null;
  }
  return null;
}
