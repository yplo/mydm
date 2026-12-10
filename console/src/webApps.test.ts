// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { bodyOf, iconFor, iconState, lookingForIcon, type IconRef, type WebApp } from "./webApps";

const icon = (px: number, format: IconRef["format"] = "png", purpose: IconRef["purpose"] = "any"): IconRef => ({ sha256: `${format}${purpose}${px}`, size: 1, px, format, purpose });

describe("web apps", () => {
  it("sends empty optional fields as null and keeps name and address", () => {
    const b = bodyOf({ name: " Intranet ", start_url: "https://intra/ ", short_name: "", description: " ", publisher: "IT", category: "", scope: "", display: "standalone", theme_color: "#112233", background_color: "" });
    expect(b).toMatchObject({ name: "Intranet", start_url: "https://intra/", short_name: null, description: null, publisher: "IT", scope: null, theme_color: "#112233" });
  });
  it("previews the closest plain PNG, never the .ico or a maskable one", () => {
    const set = [icon(16), icon(32), icon(48), icon(192, "png", "maskable"), icon(256, "ico")];
    expect(iconFor(set, 24)?.px).toBe(16);
    expect(iconFor(set, 40)?.px).toBe(32);
    expect(iconFor(set, 200)?.px).toBe(48);
    expect(iconFor([], 32)).toBeUndefined();
  });
  it("says where the icon comes from", () => {
    const w = (o: Partial<WebApp>): WebApp => ({ id: "1", version: 1, name: "Wiki", start_url: "https://wiki/", scope: "https://wiki/", display: "standalone", icons: [], ...o });
    const lookup = (status: NonNullable<WebApp["icon_lookup"]>["status"], o = {}) => ({ status, updated_at: "2026-12-07T00:00:00Z", ...o });
    expect(lookingForIcon(w({ icon_lookup: lookup("fetching") }))).toBe(true);
    expect(lookingForIcon(w({ icon_lookup: lookup("failed") }))).toBe(false);
    // An older server sends neither field.
    expect(lookingForIcon(w({}))).toBe(false);
    expect(iconState(w({}))).toMatch(/^A drawn icon/);
    expect(iconState(w({ icon_source_sha256: "a" }))).toBe("From your uploaded icon.");
    expect(iconState(w({ icon_origin: "detected", icon_source_sha256: "a", icon_lookup: lookup("applied", { found_url: "https://wiki/i.png" }) }))).toBe("From the site: https://wiki/i.png");
    expect(iconState(w({ icon_lookup: lookup("failed", { error: "no icon" }) }))).toContain("No icon found on the site (no icon). A drawn");
  });
});
