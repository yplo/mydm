// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { type ReinstallView, StartChoices, startBody, startStatus, usableChoice } from "./networkStart";

const view = (v: Partial<ReinstallView> = {}): ReinstallView => ({
  armed_until: null,
  obstacle: null,
  obstacle_text: null,
  entry: { number: "0003", name: "EFI Network" },
  reported_at: null,
  network_start: null,
  ...v,
});
const start = (state: string, restart = "now", detail: string | null = null) => startStatus(view({ network_start: { state, restart, detail, asked_at: "" } }));

describe("starting a reinstall from the network", () => {
  it("falls back to starting by hand where the computer can't", () => {
    expect(usableChoice("now", view(), true)).toBe("now");
    expect(usableChoice("now", view({ obstacle: "secure_boot" }), true)).toBe("hand");
    expect(usableChoice("next", null, true)).toBe("hand");
    // Remote erasing needs the permission to wipe.
    expect(usableChoice("now", view(), false)).toBe("hand");
  });

  it("asks for nothing new when somebody starts it by hand", () => {
    expect(startBody("hand")).toEqual({});
    expect(startBody("now")).toEqual({ network_start: true, restart: "now" });
    expect(startBody("next")).toEqual({ network_start: true, restart: "never" });
  });

  it("says why, and offers only what works", () => {
    const html = renderToStaticMarkup(<StartChoices view={view({ obstacle: "legacy_bios" })} value="now" canWipe onChange={() => {}} />);
    expect(html).toContain("older BIOS");
    expect(html.match(/disabled/g)).toHaveLength(2);
    const ok = renderToStaticMarkup(<StartChoices view={view()} value="now" canWipe onChange={() => {}} />);
    expect(ok).toContain("EFI Network");
    expect(ok).not.toContain("disabled");
  });

  it("tells where an armed reinstall stands", () => {
    expect(startStatus(view()).text).toContain("(PXE)");
    expect(start("set").text).not.toBe(start("set", "never").text);
    expect(start("missed").tone).toBe("bad");
    expect(start("failed", "now", "Secure Boot is on").text).toContain("Secure Boot is on");
  });
});
