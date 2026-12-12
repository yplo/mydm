// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { listOf, lostModeBody, placeText, triggerText } from "./location";

describe("location", () => {
  it("names the place by site, then coordinates", () => {
    expect(placeText({ site_name: "Depot", lat: null, lon: null })).toBe("Depot");
    expect(placeText({ site_name: "Office", lat: 1.28, lon: 103.85 })).toBe("Office · 1.28000, 103.85000");
    expect(placeText({ lat: 1.3521, lon: 103.8198, accuracy_m: 12.4 })).toBe("1.35210, 103.81980 (±12 m)");
    expect(placeText({})).toBe("No position in this report");
  });
  it("words triggers and keeps unknown ones", () => {
    expect(triggerText("last_gasp")).toBe("Battery nearly empty");
    expect(triggerText("something_new")).toBe("something_new");
  });
  it("splits lists and builds the lost-mode body", () => {
    expect(listOf("aa:bb:cc:dd:ee:01, aa:bb:cc:dd:ee:02\n\n10.0.0.0/8")).toEqual(["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "10.0.0.0/8"]);
    expect(lostModeBody(" Call IT ", "", false)).toEqual({ message: "Call IT", play_sound: false });
    expect(lostModeBody("x", " +65 6123 ", true)).toEqual({ message: "x", play_sound: true, phone: "+65 6123" });
  });
});
