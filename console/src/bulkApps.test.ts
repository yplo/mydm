// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Several apps at once: which packages go into a policy, and what an app's row says (bulkApps.ts).
import { describe, expect, it } from "vitest";
import type { CatalogApp } from "./apps";
import { chosenApps, daysLeft, policyPlatforms, proposed, tickedEntries, versionNews, whereLive, type Ticked } from "./bulkApps";

const app = (id: string, platform: string, feed: string, more: Record<string, unknown> = {}) =>
  ({ id, name: id, platform, policies: [], sources: [{ id: `s-${id}`, feed_id: feed, feed_name: feed, approved_version: "1.0", ...((more.source as object) ?? {}) }], ...more }) as unknown as CatalogApp;
const win = app("win", "windows", "winget");
const deb = app("deb", "linux", "debian");
const alma = app("alma", "linux", "alma");
const inPolicy = (id: string, platform: string, feed: string) => app(id, platform, feed, { policies: [{ id: "p", name: "P" }] });
const zip = (apps: CatalogApp[], whole = true): Ticked => ({ key: "zip", name: "7-Zip", apps, whole });
const sent = (t: Ticked[], catalog: CatalogApp[], platforms = ["windows", "linux"]) => chosenApps(proposed(t, catalog, "p"), platforms).map((a) => a.id);

describe("ticked apps", () => {
  it("know whether the whole app is ticked", () => {
    const e = [
      { key: "zip", name: "7-Zip", members: [win, deb] },
      { key: "x", name: "X", members: [alma] },
    ] as unknown as Parameters<typeof tickedEntries>[0];
    const one = tickedEntries(e, new Map([["win", win]]));
    expect(one.map((x) => [x.key, x.whole])).toEqual([["zip", false]]);
    expect(tickedEntries(e, new Map([["win", win], ["deb", deb]]))[0].whole).toBe(true);
  });
});

describe("packages for a policy", () => {
  it("are one for each platform, from the feed the policy uses", () => {
    expect(sent([zip([win, deb, alma])], [win, deb, alma])).toEqual(["win", "deb"]);
    expect(sent([zip([win, deb, alma])], [win, deb, alma, inPolicy("other", "linux", "alma")])).toEqual(["win", "alma"]);
  });
  it("prefer one with an approved version, and leave out other platforms and untracked apps", () => {
    const none = app("none", "linux", "debian", { source: { approved_version: null } });
    expect(sent([zip([none, alma])], [])).toEqual(["alma"]);
    expect(sent([zip([win, deb])], [], ["windows"])).toEqual(["win"]);
    expect(proposed([zip([app("old", "windows", "winget", { untracked_at: "2026-01-01" })])], [], "p")).toEqual([]);
  });
  it("are never a chart or an image, which only count as watched", () => {
    const of = (id: string, kind: string) => app(id, "linux", kind, { source: { feed_kind: kind } });
    const [chart, image] = [of("chart", "helm"), of("image", "oci")];
    expect(sent([zip([chart, image, deb])], [])).toEqual(["deb"]);
    expect(sent([zip([chart], false)], [])).toEqual([]);
    const open = [chart, image].map((a) => ({ source_id: `s-${a.id}`, version: "2", status: "ready" }));
    expect(versionNews([chart, image], open, []).ready.map((v) => v.source_id)).toEqual(["s-chart"]);
  });
  it("are all that were ticked one by one", () => {
    expect(sent([zip([deb, alma], false)], [])).toEqual(["deb", "alma"]);
  });
  it("are for the platforms of the policy's apps", () => {
    expect(policyPlatforms([inPolicy("a", "windows", "winget"), inPolicy("b", "windows", "winget"), deb], "p")).toEqual(["windows"]);
  });
});

describe("news of an app's versions", () => {
  it("are its own only, the quarantine that ends first in front", () => {
    const v = (source_id: string, version: string, status: string, ready_at?: string) => ({ source_id, version, status, ready_at });
    const n = versionNews(
      [win, app("held", "windows", "winget", { source: { halted_reason: "paused" } })],
      [v("s-win", "2", "ready"), v("s-win", "4", "quarantined", "2026-02-02T00:00:00Z"), v("s-win", "3", "quarantined", "2026-02-01T00:00:00Z"), v("s-deb", "9", "needs_review")],
      [{ source_id: "s-deb" }] as unknown as Parameters<typeof versionNews>[2],
    );
    expect([n.ready.length, n.review.length, n.quarantined?.version, n.behind.length, n.halted]).toEqual([1, 0, "3", 0, "paused"]);
  });
  it("count whole days, never below 0", () => {
    const now = Date.parse("2026-01-10T00:00:00Z");
    expect([daysLeft("2026-01-11T01:00:00Z", now), daysLeft("2026-01-01T00:00:00Z", now), daysLeft(null, now)]).toEqual([2, 0, null]);
  });
});

it("says on which groups a published version is live", () => {
  const groups = [{ moves: true }, { moves: false }];
  expect(whereLive(groups, true)).toEqual({ live: [{ moves: true }], held: [{ moves: false }] });
  expect(whereLive(groups, false).live).toEqual([]);
});
