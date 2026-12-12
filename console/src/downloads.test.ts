// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { downloadsLine, heldText } from "./downloads";

describe("downloads line", () => {
  const now = new Date("2026-12-10T12:00:00Z");
  it("shows nothing for devices that don't report it", () => {
    expect(downloadsLine(undefined, now)).toBeNull();
    expect(downloadsLine(null, now)).toBeNull();
  });
  it("names the pause, the reason and the count", () => {
    const line = downloadsLine({ network: { roaming: true }, pause_until: "2026-12-11T12:00:00Z", held: [{ kind: "app", id: "a" }, { kind: "app", id: "b" }] }, now)!;
    expect(line).toContain("Paused by the user until");
    expect(line).toContain("Held back: roaming");
    expect(line).toContain("2 downloads waiting");
  });
  it("ignores a pause that already ended", () => {
    expect(downloadsLine({ pause_until: "2026-12-09T12:00:00Z", held: [] }, now)).toBe("Nothing held back");
    expect(downloadsLine({ network: { metered: true }, held: [{ kind: "app", id: "a" }] }, now)).toBe("Held back: metered network · 1 download waiting");
  });
  it("describes held items", () => {
    expect(heldText({ kind: "app", id: "org.example", bytes: 12 * 1048576 })).toBe("org.example (12 MB)");
    expect(heldText({ kind: "agent", id: "26.12.10" })).toBe("MyDM agent 26.12.10");
  });
});
