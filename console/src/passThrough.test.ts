// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What the pass-through panel says (passThrough.tsx).

import { describe, expect, it } from "vitest";
import { itemName, passThroughState, problemText, type PassThroughStatus, type UpstreamItem } from "./passThrough";

const base: PassThroughStatus = {
  setting: "off",
  auto_below_gb: 50,
  cache_gb: 5,
  auto_on: false,
  free_gb: 200,
  changed_at: null,
  active: false,
  upstream: 0,
  upstream_bytes: 0,
  problems: [],
};

const item: UpstreamItem = {
  sha256: "a".repeat(64),
  size: 1024,
  media_type: "application/octet-stream",
  filename: "app-setup.exe",
  upstream_status: "changed",
  store_requested: false,
  created_at: "2026-12-16T00:00:00Z",
};

describe("passThroughState", () => {
  it("says why pass-through is on or off", () => {
    expect(passThroughState(base)).toMatch(/^Off: .*below 50 GB free/);
    expect(passThroughState({ ...base, auto_below_gb: 0 })).toBe("Off: files are kept in the content store.");
    expect(passThroughState({ ...base, setting: "on", active: true })).toMatch(/^On: /);
    expect(passThroughState({ ...base, active: true, auto_on: true, free_gb: 31.6 })).toMatch(/^On by itself: .* 32 GB free, below 50 GB/);
  });
});

describe("upstream items", () => {
  it("names the file and what happened at its source", () => {
    expect(itemName(item)).toBe("app-setup.exe");
    expect(itemName({ ...item, filename: null })).toBe("aaaaaaaaaaaa…");
    expect(problemText(item)).toBe("Changed at its source");
    expect(problemText({ ...item, upstream_status: "failed" })).toBe("Could not be fetched");
  });
});
