// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { accountName, nameProblems } from "./companyAdmin";
import { publishBody, type PolicyReview, type Review } from "./companyAdminReview";

const vectors = JSON.parse(readFileSync(new URL("../../schema/test-vectors/company-admin.json", import.meta.url), "utf8")) as { names: { organization: string; account: string }[] };
const RESERVED = ["administrator", "mdm-admin"];

describe("company administrator", () => {
  it("makes the same name as the server", () => {
    for (const v of vectors.names) expect(accountName(v.organization, RESERVED), v.organization).toBe(v.account);
  });

  it("checks a typed name", () => {
    expect(nameProblems("acme-admin", RESERVED)).toEqual([]);
    for (const bad of ["", "Acme", "1acme", "acme admin", "a".repeat(21), "administrator"]) expect(nameProblems(bad, RESERVED), bad).toHaveLength(1);
  });

  it("publishes only what is ticked and missing", () => {
    const none = { count: 0, items: [] };
    const policy = (platform: string, over: Partial<PolicyReview> = {}): PolicyReview => ({ platform, policy_id: platform, name: platform, version: 1, admin: null, signin: false, adds: [], devices: 3, existing: none, at_risk: none, old_agents: 0, builtin_enabled: none, ...over });
    const r: Review = { decided: null, name: "acme-admin", name_problem: null, suggested: "acme-admin", users: [], profiles: [], policies: [policy("windows", { admin: "it" }), policy("linux"), policy("freebsd", { signin: null })] };
    const all = { admin: { windows: true, linux: true, freebsd: true }, signin: { windows: true, linux: false, freebsd: true }, accept: {}, builtin: true, profiles: [] };
    expect(publishBody(r, " acme-admin ", all)).toEqual({
      name: "acme-admin",
      platforms: [
        { platform: "windows", admin: false, signin: true, accept_old_agents: false },
        { platform: "linux", admin: true, signin: false, accept_old_agents: false },
        { platform: "freebsd", admin: true, signin: false, accept_old_agents: false },
      ],
      // Windows keeps the administrator it has, so its built-in account stays as it is.
      disable_builtin: false,
      profiles: [],
    });
    // Devices whose agent would take an account over need their own tick.
    const risk: Review = { ...r, policies: [policy("windows", { at_risk: { count: 1, items: [] } })] };
    expect(publishBody(risk, "acme-admin", all)).toMatchObject({ platforms: [{ admin: false, signin: true }], disable_builtin: false });
    expect(publishBody(risk, "acme-admin", { ...all, accept: { windows: true } })).toMatchObject({ platforms: [{ admin: true, accept_old_agents: true }], disable_builtin: true });
  });
});
