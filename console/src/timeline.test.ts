// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { asOfParam, bytes, rowText } from "./timeline";

describe("device timeline", () => {
  it("shows an app update as old → new version", () => {
    const r = rowText({
      at: "2026-12-09T10:00:00Z",
      kind: "apps",
      title_key: "inventory.changed",
      params: { section: "apps", count: 1, changes: [{ item: "chrome", change: "changed", old: { name: "Chrome", version: "130" }, new: { name: "Chrome", version: "131" } }] },
    });
    expect(r.title).toBe("Apps: 1 change");
    expect(r.lines).toEqual(["Chrome: 130 → 131"]);
  });

  it("lists component swaps and says how many more there were", () => {
    const r = rowText({
      at: "2026-12-09T10:00:00Z",
      kind: "hardware",
      title_key: "inventory.changed",
      params: {
        section: "hardware",
        count: 3,
        changes: [
          { item: "disk:A", change: "removed", old: { model: "Samsung 980", capacity: 500e9 } },
          { item: "disk:B", change: "added", new: { model: "WD SN770", capacity: 1e12 } },
        ],
      },
    });
    expect(r.title).toBe("Hardware: 3 changes");
    expect(r.lines).toEqual(["disk:A removed", "disk:B added", "… and 1 more"]);
  });

  it("names management rows after the audit action and its actor", () => {
    const r = rowText({ at: "2026-12-09T10:00:00Z", kind: "management", title_key: "audit.device.enroll", params: {}, actor: "token:abc" });
    expect(r.title).toBe("Device enroll");
    expect(r.lines).toEqual(["by token:abc"]);
  });

  it("formats sizes and the as-of time", () => {
    expect(bytes(17_179_869_184)).toBe("17.2 GB");
    expect(bytes(512e6)).toBe("512 MB");
    expect(asOfParam("")).toBeNull();
    const iso = asOfParam("2026-11-01T12:00")!;
    expect(new Date(iso).getTime() - new Date("2026-11-01T12:00").getTime()).toBe(59_999);
  });
});
