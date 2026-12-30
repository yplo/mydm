// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { portText, preselected, rulesOf, suggestionKey, trainedDays, uncovered, type Suggestion } from "./ports";

const used = (over: Partial<Suggestion> = {}): Suggestion => ({
  platform: "linux",
  rule: { name: "nginx", protocol: "tcp", ports: ["443"], program: "nginx" },
  networks: ["192.0.2.0/24"],
  devices: 3,
  excepted: 0,
  connections: 9,
  blocked: 0,
  first_day: "2026-12-01",
  last_at: "2026-12-20T00:00:00Z",
  flags: [],
  ...over,
});

describe("listening ports", () => {
  it("counts whole days of training", () => {
    const now = Date.parse("2026-12-20T12:00:00Z");
    expect(trainedDays("2026-12-06T12:00:01Z", now)).toBe(13);
    expect(trainedDays("2026-12-21T00:00:00Z", now)).toBe(0);
    expect(trainedDays(null, now)).toBe(0);
  });

  it("ticks what is in use, but not what needs a second look", () => {
    expect(preselected(used())).toBe(true);
    expect(preselected(used({ excepted: 3 }))).toBe(false);
    expect(preselected(used({ flags: ["from_internet"] }))).toBe(false);
    expect(preselected(used({ flags: ["user_folder"] }))).toBe(false);
    // An exception on two of three devices still leaves one without.
    expect(uncovered(used({ excepted: 2 }))).toBe(true);
  });

  it("writes a rule found on two platforms once, and never narrower than asked", () => {
    const a = used();
    const b = used({ platform: "windows", networks: ["198.51.100.0/24"] });
    expect(rulesOf([a, b], new Set())).toEqual([a.rule]);
    expect(rulesOf([a, b], new Set([a, b].map(suggestionKey)))).toEqual([{ ...a.rule, remote: ["192.0.2.0/24", "198.51.100.0/24"] }]);
    expect(rulesOf([a, b], new Set([suggestionKey(a)]))).toEqual([a.rule]);
    // Without a known network there is nothing to limit the rule to.
    expect(rulesOf([used({ networks: [] })], new Set([suggestionKey(a)]))).toEqual([a.rule]);
  });

  it("names a port", () => {
    expect(portText({ protocol: "udp", port: 53, dynamic: false })).toBe("UDP 53");
    expect(portText({ protocol: "tcp", port: 0, dynamic: true })).toBe("Changing port (TCP)");
  });
});
