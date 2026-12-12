// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Downloads held back on a device (docs/contracts/v1.md §45.4): the inventory section `downloads`
// as one line for the device page. Devices that don't send it show nothing (rule 5).
import { fmtDateTime, t, tn } from "./i18n";

export interface HeldItem {
  kind: string;
  id: string;
  bytes?: number;
}

export interface DownloadsSection {
  network?: { roaming?: boolean; metered?: boolean };
  pause_until?: string;
  held?: HeldItem[];
}

/** The line for the device page, or null when the device doesn't report the section. */
export function downloadsLine(sec: unknown, now: Date = new Date()): string | null {
  if (!sec || typeof sec !== "object") return null;
  const d = sec as DownloadsSection;
  const held = d.held ?? [];
  const parts: string[] = [];
  if (d.pause_until && new Date(d.pause_until) > now) {
    parts.push(t("Paused by the user until {when}", { when: fmtDateTime(d.pause_until) }));
  }
  if (held.length > 0) {
    if (d.network?.roaming) parts.push(t("Held back: roaming"));
    else if (d.network?.metered) parts.push(t("Held back: metered network"));
    parts.push(tn(held.length, "{n} download waiting", "{n} downloads waiting"));
  }
  return parts.length ? parts.join(" · ") : t("Nothing held back");
}

/** One held item as text: "org.example.app (12 MB)". */
export function heldText(h: HeldItem): string {
  const name = h.kind === "agent" ? t("MyDM agent {version}", { version: h.id }) : h.id;
  return typeof h.bytes === "number" ? `${name} (${Math.max(1, Math.round(h.bytes / 1048576))} MB)` : name;
}
