// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** What the group's "Downloads at once" field takes. */
import { describe, expect, it } from "vitest";
import { parseAtOnce } from "./groupPacing";

describe("parseAtOnce", () => {
  it("takes whole numbers up to the server's limit, and empty for its setting", () => {
    expect(parseAtOnce("")).toBeNull();
    expect(parseAtOnce(" 0 ")).toBe(0);
    expect(parseAtOnce("10000")).toBe(10_000);
    for (const s of ["10001", "-1", "2.5", "two"]) expect(parseAtOnce(s)).toBeUndefined();
  });
});
