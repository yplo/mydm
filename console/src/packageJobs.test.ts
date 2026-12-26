// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { iconSize } from "./appIcon";
import { packageTitle, waitText } from "./packageJobs";

describe("packages waiting to be read", () => {
  it("says why a package waits", () => {
    const text = (state: string, asked = false) => waitText({ state, asked, large: true });
    expect(text("queued")).toBe("Next in line");
    expect(text("busy")).toBe("Waits until the server is less busy");
    expect(text("busy", true)).toBe("Next in line");
    expect(text("memory", true)).toBe("Waits until more memory is free");
    expect(text("reading")).toBe("Being read");
  });

  it("names it after its app, else its file", () => {
    const p = { package: "0123456789abcdef", filename: "cad.msi", apps: [{ id: "1", name: "CAD", platform: "windows", version: "4.5" }] };
    expect(packageTitle(p)).toBe("CAD 4.5");
    expect(packageTitle({ ...p, apps: [] })).toBe("cad.msi");
    expect(packageTitle({ ...p, apps: [], filename: null })).toBe("0123456789ab");
  });
});

describe("icon sizes", () => {
  it("asks for the pixels the screen has", () => {
    expect(iconSize(20, 1)).toBe(32);
    expect(iconSize(20, 2)).toBe(48);
    expect(iconSize(32, 1.5)).toBe(48);
    expect(iconSize(64, 3)).toBe(256);
    expect(iconSize(400, 3)).toBe(512);
  });
});
