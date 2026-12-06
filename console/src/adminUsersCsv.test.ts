// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { accountsFromCsv } from "./adminUsersCsv";

describe("accountsFromCsv", () => {
  it("maps headers, splits groups and reads the security key column", () => {
    const rows = accountsFromCsv("Name,Login,Role,Groups,Security key,Office\nAlice Tan,alice,Helpdesk,Lab; Sales,yes,HQ\n,bob,read_only,,\n");
    expect(rows).toEqual([
      { username: "alice", display: "Alice Tan", role: "Helpdesk", device_groups: ["Lab", "Sales"], require_phishing_resistant: true },
      { username: "bob", role: "read_only", device_groups: [], require_phishing_resistant: false },
    ]);
  });
  it("needs username and role columns", () => {
    expect(() => accountsFromCsv("name,role\nAlice,admin\n")).toThrow();
    expect(() => accountsFromCsv("username,name\nalice,Alice\n")).toThrow();
  });
});
