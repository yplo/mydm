// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// CSV import of console accounts (PLAN.md, User management in the console). The console reads the
// file and sends the rows as JSON to POST /api/v1/users/import (first with dry_run); the server
// checks every row again and makes each new account's first password.

import { parseCsv } from "./endUsersCsv";

export interface AccountRow {
  username: string;
  display?: string;
  role: string;
  /** Device group names; empty = every group. */
  device_groups: string[];
  require_phishing_resistant: boolean;
}

// Header names accepted for each field (lower case, spaces and dashes as underscores).
const HEADERS = {
  username: ["username", "user", "login", "user_name", "account"],
  display: ["display", "name", "full_name", "display_name", "displayname"],
  role: ["role"],
  device_groups: ["device_groups", "groups", "group", "scope", "device_group"],
  require_phishing_resistant: ["require_security_key", "security_key", "require_phishing_resistant"],
} as const;

const YES = ["1", "yes", "y", "true", "x"];

/** Map CSV records to accounts by their header row. Groups are split on `;` or `|`. Throws when the username or role column is missing. */
export function accountsFromCsv(text: string): AccountRow[] {
  const [head, ...body] = parseCsv(text);
  if (!head) return [];
  const norm = head.map((h) => h.trim().toLowerCase().replace(/[\s-]+/g, "_"));
  const col = (k: keyof typeof HEADERS) => norm.findIndex((h) => (HEADERS[k] as readonly string[]).includes(h));
  const [u, d, r, g, k] = [col("username"), col("display"), col("role"), col("device_groups"), col("require_phishing_resistant")];
  if (u < 0) throw new Error("no username column");
  if (r < 0) throw new Error("no role column");
  const cell = (row: string[], i: number) => (i < 0 ? "" : (row[i] ?? "").trim());
  return body.map((row) => {
    const a: AccountRow = {
      username: cell(row, u),
      role: cell(row, r),
      device_groups: cell(row, g)
        .split(/[;|]/)
        .map((x) => x.trim())
        .filter(Boolean),
      require_phishing_resistant: YES.includes(cell(row, k).toLowerCase()),
    };
    const name = cell(row, d);
    if (name) a.display = name;
    return a;
  });
}
