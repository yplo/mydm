// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { bestUnit, formatDuration, fromBase, toBase, unitsFor } from "./duration";

describe("durations", () => {
  it("offers the base unit and larger ones that fit the maximum", () => {
    expect(unitsFor("minutes", 99999)).toEqual(["minutes", "hours", "days", "weeks", "months"]);
    expect(unitsFor("days", 365)).toEqual(["days", "weeks", "months", "years"]);
    expect(unitsFor("seconds", 600)).toEqual(["seconds", "minutes"]);
    expect(unitsFor("hours")).toEqual(["hours", "days", "weeks", "months", "years"]);
  });
  it("shows a stored value in its largest whole unit", () => {
    const u = unitsFor("minutes", 99999);
    expect(bestUnit(10080, "minutes", u)).toBe("weeks");
    expect(bestUnit(90, "minutes", u)).toBe("minutes");
    expect(bestUnit(120, "minutes", u)).toBe("hours");
    expect(bestUnit(undefined, "minutes", u)).toBe("minutes");
    expect(bestUnit(365, "days", unitsFor("days", 365))).toBe("years");
    expect(bestUnit(30, "days", unitsFor("days", 365))).toBe("months");
  });
  it("converts to and from the stored unit", () => {
    expect(toBase(2, "weeks", "days")).toBe(14);
    expect(toBase(1.5, "hours", "minutes")).toBe(90);
    expect(toBase(1, "years", "days")).toBe(365);
    expect(toBase(1, "months", "hours")).toBe(720);
    expect(fromBase(3600, "hours", "seconds")).toBe(1);
  });
  it("formats durations for hints", () => {
    expect(formatDuration(10080, "minutes")).toBe("1 week");
    expect(formatDuration(3600, "seconds")).toBe("1 hour");
    expect(formatDuration(998, "days")).toBe("998 days");
    expect(formatDuration(1, "days")).toBe("1 day");
  });
});
