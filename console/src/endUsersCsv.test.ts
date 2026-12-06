// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { parseCsv, usersFromCsv } from "./endUsersCsv";

describe("parseCsv", () => {
  it("handles quotes, doubled quotes, newlines in quotes and CRLF", () => {
    expect(parseCsv('a,b\r\n"x, y","say ""hi""\nthere"\r\n')).toEqual([
      ["a", "b"],
      ["x, y", 'say "hi"\nthere'],
    ]);
  });
  it("detects semicolons and drops blank lines and a BOM", () => {
    expect(parseCsv("﻿user;name\n\nalice;Alice\n")).toEqual([
      ["user", "name"],
      ["alice", "Alice"],
    ]);
  });
});

describe("usersFromCsv", () => {
  it("maps headers by name and ignores other columns", () => {
    const rows = usersFromCsv("Name,E-mail,Login,Office\nAlice Tan,alice@example.com,alice,HQ\n,,bob,\n");
    expect(rows).toEqual([
      { username: "alice", display_name: "Alice Tan", email: "alice@example.com" },
      { username: "bob" },
    ]);
  });
  it("needs a username column", () => {
    expect(() => usersFromCsv("name,email\nAlice,a@b.c\n")).toThrow();
  });
});
