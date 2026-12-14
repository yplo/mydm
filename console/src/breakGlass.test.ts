// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Which sign-ins with the emergency account still warn, and the link to what was done in one.
import { describe, expect, it } from "vitest";

(globalThis as { localStorage?: unknown }).localStorage ??= { getItem: () => null, setItem: () => {}, removeItem: () => {} };

// Loaded here, not in the tests: loading the pages can take longer than a test may on a busy disk.
const { auditRoute, openUses } = await import("./breakGlass");

const use = { id: "1", username: "emergency", used_at: "2026-12-09T01:00:00Z", until: "2026-12-09T02:00:00Z" };

describe("emergency account", () => {
  it("warns about every use nobody has confirmed, also after the account is gone", () => {
    const o = { account: null, uses: [use, { ...use, id: "2", confirmed_at: "2026-12-09T03:00:00Z" }], max_age_days: 365, you: false, bootstrap_token: false };
    expect(openUses(o).map((u) => u.id)).toEqual(["1"]);
    expect(openUses(null)).toEqual([]);
  });

  it("links to the session's audit entries, in an address the page can take apart", () => {
    const parts = auditRoute(use).replace(/^#\//, "").split("/");
    expect(parts[0]).toBe("audit");
    expect(parts.slice(1).map(decodeURIComponent)).toEqual(["user:emergency", use.used_at, use.until]);
  });
});
