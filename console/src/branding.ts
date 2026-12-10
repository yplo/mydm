// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Branding and helpdesk contact from the public settings (GET /api/v1/auth/branding), applied to
// the whole console: product name in the header and tab title, accent colour, sign-in message.
// (PLAN.md, Configurable settings -> Global server settings page.)

import { useEffect, useState } from "react";

export interface Branding {
  "branding.product_name"?: string;
  "branding.organization"?: string;
  "branding.accent_color"?: string;
  "branding.sign_in_message"?: string;
  "helpdesk.name"?: string;
  "helpdesk.email"?: string;
  "helpdesk.phone"?: string;
  "helpdesk.url"?: string;
  "helpdesk.hours"?: string;
  "locale.default"?: string;
  /** Added 6 Dec 2026 (empty: not set yet, see region.ts); missing from older servers. */
  "locale.region"?: string;
}

let current: Branding = {};
const listeners = new Set<(b: Branding) => void>();

export function productName(b: Branding = current): string {
  return b["branding.product_name"] || "MyDM";
}

/** Relative luminance of #rrggbb (WCAG), to pick readable text on the accent colour. */
export function luminance(hex: string): number {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}

function apply(b: Branding) {
  const root = document.documentElement.style;
  const accent = b["branding.accent_color"];
  if (accent && /^#[0-9a-f]{6}$/i.test(accent)) {
    root.setProperty("--accent", accent);
    root.setProperty("--accent-text", luminance(accent) > 0.4 ? "#0b1020" : "#ffffff");
    root.setProperty("--accent-soft", `color-mix(in srgb, ${accent} 16%, transparent)`);
  } else {
    root.removeProperty("--accent");
    root.removeProperty("--accent-text");
    root.removeProperty("--accent-soft");
  }
  document.title = productName(b);
}

/** Fetch the public settings again (after sign-in or a change on the Settings page). */
export async function loadBranding(): Promise<Branding> {
  try {
    const r = await fetch("/api/v1/auth/branding");
    if (r.ok) current = (await r.json()) as Branding;
  } catch {
    // Offline or an older server: keep the defaults.
  }
  apply(current);
  listeners.forEach((l) => l(current));
  return current;
}

export function useBranding(): Branding {
  const [b, setB] = useState(current);
  useEffect(() => {
    listeners.add(setB);
    return () => {
      listeners.delete(setB);
    };
  }, []);
  return b;
}
