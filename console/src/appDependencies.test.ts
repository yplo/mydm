// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What a tracked app needs: summaries and ranges in words.
import { describe, expect, it } from "vitest";
import { approvable, rangeWords, releaseName, summary, type Need, type VersionNeeds } from "./appDependencies";

const need = (n: Partial<Need>): Need => ({ package_id: "a", name: "A", state: "ready", change: "same", holds: false, ...n });
const version = (needs: Need[], recorded = true): VersionNeeds => ({ version: "1.0", recorded, needs, removed: [] });

describe("app dependencies", () => {
  it("tells unknown from nothing", () => {
    expect(summary(undefined)).toBe("unknown");
    expect(summary(version([], false))).toBe("unknown");
    expect(summary(version([]))).toBe("nothing");
    expect(summary(version([need({}), need({ state: "not_needed" })]))).toBe("ready");
    expect(summary(version([need({}), need({ state: "waiting" })]))).toBe("missing");
  });

  it("approves together only what waits for a decision", () => {
    const v = version([need({ state: "waiting", pending_status: "ready" }), need({ state: "waiting", pending_status: "needs_review" }), need({ state: "untracked" }), need({})]);
    expect(approvable(v)).toHaveLength(1);
  });

  it("puts ranges in words", () => {
    expect(rangeWords(undefined)).toBe("");
    expect(rangeWords("1.2")).toBe("1.2 or later");
    expect(rangeWords("[1.2]")).toBe("exactly 1.2");
    expect(rangeWords("[1.0,2.0)")).toBe("1.0 or later, before 2.0");
    expect(rangeWords("(,2.0]")).toBe("up to 2.0");
  });

  it("names distribution releases", () => {
    expect(["noble", "el9", "alpine3.23", "alpine-edge"].map(releaseName)).toEqual(["Ubuntu 24.04 (noble)", "Enterprise Linux 9", "Alpine 3.23", "Alpine edge"]);
  });
});
