// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { renderToString } from "react-dom/server";
import { DownCard, isServerDown, LoadingView, loadingText } from "./systemStatus";
import type { WatchState } from "./serverWatch";

const ok: WatchState = { phase: "ok", status: null, unreachable: false, updated: false };
const view = (w: Partial<WatchState>, level: 0 | 1 | 2 = 0, reading = true) => renderToString(<LoadingView watch={{ ...ok, ...w }} slow={{ level, reading }} />);

describe("server status", () => {
  it("treats only the supervisor's 503 answers as the API being away", () => {
    expect(isServerDown(503, "starting", true)).toBe(true);
    expect(isServerDown(503, "unavailable", true)).toBe(true);
    expect(isServerDown(503, "stopping", true)).toBe(true);
    expect(isServerDown(503, "busy", true)).toBe(false);
    expect(isServerDown(500, "starting", true)).toBe(false);
  });

  it("leaves the API's own 'unavailable' (an identity provider that doesn't answer) to the page", () => {
    expect(isServerDown(503, "unavailable", false)).toBe(false);
  });

  it("shows nothing while answers come quickly, a bar when slow, and words when very slow", () => {
    expect(view({})).not.toContain("loading-bar");
    expect(view({}, 1)).toContain("loading-bar");
    expect(view({}, 1)).not.toContain("Still loading");
    expect(view({}, 2)).toContain("Still loading…");
    expect(view({}, 2, false)).toContain("Still working…");
    expect(loadingText("checking", { level: 1, reading: true })).toBeNull();
  });

  it("says at once that the server is busy, and never that it is down", () => {
    const html = view({ phase: "busy" });
    expect(html).toContain("The server is busy. Still loading…");
    expect(html).not.toContain("server-down");
  });

  it("leaves a server that is down to the overlay", () => {
    expect(view({ phase: "down" }, 2)).not.toContain("loading-bar");
    expect(renderToString(<DownCard status={null} unreachable />)).toContain("reach the server");
  });

  it("offers the reload after an update instead of doing it", () => {
    expect(view({ updated: true })).toContain("Reload<");
  });
});
