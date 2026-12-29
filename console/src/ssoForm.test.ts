// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { isEntraIssuer, ssoBody, ssoForm } from "./ssoForm";

describe("single sign-on form", () => {
  it("opens a new provider with the server's defaults and no subject mode", () => {
    const f = ssoForm(null, "https://mdm.example");
    expect(f).toMatchObject({ redirect_uri: "https://mdm.example/api/v1/auth/oidc/callback", subject_mode: "", roles_claim: "roles", graph_tenant_id: "", graph_base_url: "https://graph.microsoft.com" });
    const b = ssoBody({ ...f, issuer: " https://idp.example ", client_id: "mydm" });
    expect(b.subject_mode).toBeUndefined();
    expect(b.client_secret).toBeUndefined();
    expect(b.graph_tenant_id).toBe("");
  });
  it("opens a saved provider with its own values and sends them back", () => {
    const f = ssoForm(
      { issuer: "https://login.microsoftonline.com/t/v2.0", client_id: "c", redirect_uri: "https://m/cb", groups_claim: "groups", role_mappings: [{ group: "IT", role: "admin" }], subject_mode: "entra_oid", roles_claim: "app_roles", graph_tenant_id: null, graph_base_url: "https://graph.microsoft.us" },
      "https://ignored",
    );
    expect(f.graph_tenant_id).toBe("");
    const b = ssoBody({ ...f, graph_tenant_id: " 0000-tid ", maps: [...f.maps, { group: " ", role: "read_only" }] });
    expect(b).toMatchObject({ subject_mode: "entra_oid", roles_claim: "app_roles", graph_tenant_id: "0000-tid", graph_base_url: "https://graph.microsoft.us", role_mappings: [{ group: "IT", role: "admin" }] });
  });
  it("keeps how MyDM proves itself, the client secret unless saved otherwise", () => {
    expect(ssoBody(ssoForm(null, "")).client_auth).toBe("client_secret");
    const p = { issuer: "https://i", client_id: "c", redirect_uri: "https://m/cb", groups_claim: "groups", role_mappings: [] };
    expect(ssoBody(ssoForm({ ...p, client_auth: "private_key_jwt" }, "")).client_auth).toBe("private_key_jwt");
    expect(ssoBody(ssoForm(p, "")).client_auth).toBe("client_secret");
  });
  it("falls back to the defaults for cleared fields", () => {
    const b = ssoBody({ ...ssoForm(null, ""), roles_claim: " ", graph_base_url: "", groups_claim: "" });
    expect(b).toMatchObject({ roles_claim: "roles", graph_base_url: "https://graph.microsoft.com", groups_claim: "groups" });
  });
  it("tells Entra issuers apart", () => {
    expect(isEntraIssuer("https://login.microsoftonline.com/abc/v2.0")).toBe(true);
    expect(isEntraIssuer("https://LOGIN.microsoftonline.com/abc")).toBe(true);
    expect(isEntraIssuer("https://login.microsoftonline.com.evil.example/")).toBe(false);
    expect(isEntraIssuer("not a url")).toBe(false);
  });
});
