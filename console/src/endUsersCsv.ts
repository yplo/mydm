// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// CSV import of device users (PLAN.md, Device users). The console reads the file and sends the rows
// as JSON to POST /api/v1/end-users/import; the server checks every row again.

export interface UserRow {
  username: string;
  display_name?: string;
  email?: string;
  department?: string;
  employee_id?: string;
  notes?: string;
}

/** Split CSV text into records (RFC 4180: quoted fields, doubled quotes, newlines inside quotes; `,` or `;`). */
export function parseCsv(text: string): string[][] {
  const src = text.replace(/^﻿/, "");
  const first = src.split(/\r?\n/, 1)[0] ?? "";
  const sep = (first.match(/;/g)?.length ?? 0) > (first.match(/,/g)?.length ?? 0) ? ";" : ",";
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (quoted) {
      if (c === '"' && src[i + 1] === '"') {
        field += '"';
        i++;
      } else if (c === '"') {
        quoted = false;
      } else {
        field += c;
      }
    } else if (c === '"' && field === "") {
      quoted = true;
    } else if (c === sep) {
      row.push(field);
      field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && src[i + 1] === "\n") i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += c;
    }
  }
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.some((f) => f.trim() !== ""));
}

// Header names accepted for each field (lower case, spaces and dashes as underscores).
const HEADERS: Record<keyof UserRow, string[]> = {
  username: ["username", "user", "login", "user_name", "account", "samaccountname", "upn", "user_principal_name"],
  display_name: ["display_name", "name", "full_name", "displayname"],
  email: ["email", "e_mail", "mail", "email_address"],
  department: ["department", "dept", "team"],
  employee_id: ["employee_id", "employee_number", "employeeid", "staff_id", "id_number"],
  notes: ["notes", "note", "comment", "comments"],
};

/** Map CSV records to users by their header row. Unknown columns are ignored. Throws when there's no username column. */
export function usersFromCsv(text: string): UserRow[] {
  const [head, ...body] = parseCsv(text);
  if (!head) return [];
  const norm = head.map((h) => h.trim().toLowerCase().replace(/[\s-]+/g, "_"));
  const col = Object.fromEntries(
    (Object.keys(HEADERS) as (keyof UserRow)[]).map((k) => [k, norm.findIndex((h) => HEADERS[k].includes(h))]),
  ) as Record<keyof UserRow, number>;
  if (col.username < 0) throw new Error("no username column");
  return body.map((r) => {
    const u: UserRow = { username: (r[col.username] ?? "").trim() };
    for (const k of Object.keys(HEADERS) as (keyof UserRow)[]) {
      if (k === "username" || col[k] < 0) continue;
      const v = (r[col[k]] ?? "").trim();
      if (v) u[k] = v;
    }
    return u;
  });
}
