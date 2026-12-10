// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What the SSO apps page sends: apps made from a template and cleaned-up input.
import { describe, expect, it } from "vitest";
import { fill, fromTemplate, hostOf, input, lines, signedInWith, type Template } from "./ssoApps";

const grafana: Template = {
  id: "grafana",
  name: "Grafana",
  description: "",
  client_type: "confidential",
  auth_method: "client_secret_basic",
  scopes: ["openid", "groups"],
  redirect_example: "https://<host>/login/generic_oauth",
  post_logout_example: "https://<host>/login",
  backchannel_example: null,
  claims: { groups_as: "names", roles: {} },
  app_side: "auth_url = <issuer>/authorize",
};

describe("SSO apps", () => {
  it("takes a host name out of a pasted address", () => {
    expect(hostOf(" https://grafana.example.com:3000/login?x=1 ")).toBe("grafana.example.com:3000");
    expect(hostOf("grafana.lan")).toBe("grafana.lan");
    expect(hostOf("https://")).toBe("");
  });

  it("fills a template and lets nobody in until someone is picked", () => {
    const a = fromTemplate(grafana, "Dashboards", "grafana.lan");
    expect(a.redirect_uris).toEqual(["https://grafana.lan/login/generic_oauth"]);
    expect(a.post_logout_uris).toEqual(["https://grafana.lan/login"]);
    expect(a.backchannel_logout_uri).toBeNull();
    expect(a.allow_everyone).toBe(false);
    expect(a.allowed_groups).toEqual([]);
    expect(fill(grafana.app_side, "", "https://mdm.lan/sso")).toBe("auth_url = https://mdm.lan/sso/authorize");
  });

  it("sends only what the API takes", () => {
    const a = { ...fromTemplate(grafana, " Dashboards ", "grafana.lan"), id: "x", client_id: "y", secrets: [], claims: { roles: { g1: ["Admin", " Editor", ""], g2: [""] } } };
    const sent = input(a);
    expect(sent.name).toBe("Dashboards");
    expect(sent).not.toHaveProperty("id");
    expect(sent).not.toHaveProperty("secrets");
    expect(sent.claims.roles).toEqual({ g1: ["Admin", "Editor"] });
  });

  it("reads one address per line", () => {
    expect(lines(" https://a/ \n\nhttps://b/\n")).toEqual(["https://a/", "https://b/"]);
  });
});

describe("signedInWith", () => {
  it("names a managed device's session by the device, with or without a second factor", () => {
    expect(signedInWith({ amr: ["device", "pwd"] }, true)).toBe("Managed device");
    expect(signedInWith({ amr: ["device"], device_session_id: "x" })).toBe("Managed device");
    expect(signedInWith({ amr: ["device", "device_mfa"], device_session_id: "x" })).toBe("Managed device and second factor");
    expect(signedInWith({ amr: ["device", "otp", "mfa"], device_session_id: "x" })).toBe("Managed device and second factor");
  });
  it("keeps the words for other sign-ins", () => {
    expect(signedInWith({ amr: ["pwd"] })).toBe("Password");
    expect(signedInWith({ amr: ["pwd", "otp", "mfa"] })).toBe("Password and second factor");
    expect(signedInWith({ amr: ["pwd"], upstream: true })).toBe("Identity provider");
  });
});
