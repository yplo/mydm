// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Tests of versionGroups.ts: one row per app, its states and its versions.
import { expect, test } from "vitest";
import { stateCounts, upstreamVersion, upstreamVersions, versionGroups } from "./versionGroups";

const of = (key: string, platform = "linux") => ({ key, name: key, platform });
const row = (source_id: string, version: string, status = "ready", group?: ReturnType<typeof of>) => ({ source_id, version, name: `name ${source_id}`, status, group });

test("versions of one app stand together, in the list's order", () => {
  const rows = [row("1", "0.84-1.fc44", "ready", of("putty")), row("2", "3.0", "ready", of("vlc")), row("3", "0.78-2", "ready", of("putty")), row("1", "0.83-4.fc44", "ready", of("putty"))];
  const g = versionGroups(rows);
  expect(g.map((x) => [x.key, x.members.length])).toEqual([
    ["putty", 3],
    ["vlc", 1],
  ]);
  expect(g[0].members).toEqual([rows[0], rows[2], rows[3]]);
});

test("without a group each tracked app stands alone", () => {
  expect(versionGroups([row("1", "1.0"), row("2", "1.0"), row("1", "2.0")]).map((g) => g.members.length)).toEqual([2, 1]);
});

test("states, what waits for a person first", () => {
  expect(stateCounts([row("1", "1", "quarantined"), row("2", "1", "needs_review"), row("3", "1"), row("4", "1")])).toEqual([
    ["ready", 2],
    ["needs_review", 1],
    ["quarantined", 1],
  ]);
});

test("a distribution's additions are left out of a version", () => {
  for (const [v, want] of [
    ["0.84-1.fc44", "0.84"],
    ["0.78-2+deb12u1", "0.78"],
    ["0.85-r0", "0.85"],
    ["1:9.2p1-2", "9.2p1"],
    ["3.0.20+dfsg-1", "3.0.20"],
  ])
    expect(upstreamVersion(v, "linux")).toBe(want);
  expect(upstreamVersion("1.0-beta", "windows")).toBe("1.0-beta");
  expect(upstreamVersions([row("1", "0.9-1", "ready", of("a")), row("2", "0.10-1", "ready", of("a")), row("3", "0.9-2", "ready", of("a"))])).toEqual(["0.10", "0.9"]);
  expect(upstreamVersions([row("1", "0.84.0.0", "ready", of("a", "windows")), row("2", "0.84-1", "ready", of("a")), row("3", "2.0-1", "ready", of("a"))])).toEqual(["2.0", "0.84"]);
});
