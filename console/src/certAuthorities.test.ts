// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The certificate authorities page's decisions (docs/design/root-ca-rotation.md).
import { describe, expect, it } from "vitest";
import { blockState } from "./blockedCas";
import { type Ca, cachedFor, devicesInRefusal, HEALTH_REFRESH_MS, healthDue, healthWarnings, missingForCompromised, missingForSwitch, parseRoot, phase, type PkiOverview, rsaRootWithdrawable, signedBy, signInCertWarning, type ServerCert, serverCertWarnings, withdrawals } from "./certAuthorities";

const ca = (id: string, role: string, status: string, cross?: string): Ca => ({ id, role, status, created_at: "", cross_cert_pem: cross });
const overview = (...authorities: Ca[]): PkiOverview => ({
  authorities,
  rotation: { trust_version: 2, devices: { current: 5, behind: 2, not_reported: 3 }, signed_by: [{ intermediate_id: "i1", root_id: "r1" }] },
});

describe("certificate authorities", () => {
  it("withdraws only what nothing depends on", () => {
    const rsa = (c: Ca): Ca => ({ ...c, key_family: "rsa" });
    expect(withdrawals(ca("i", "device_identity", "pending"))).toEqual(["cancel"]);
    // ECDSA in use: replaced with a new intermediate, never withdrawn.
    expect(withdrawals(ca("i", "device_identity", "active"))).toEqual([]);
    expect(withdrawals(rsa(ca("i", "server_tls", "active")))).toEqual(["withdraw", "revoke"]);
    expect(withdrawals(ca("i", "device_identity", "retired"))).toEqual(["revoke"]);
    expect(withdrawals(ca("i", "device_identity", "revoked"))).toEqual([]);
    const o = overview(ca("r1", "root", "active"), rsa(ca("r2", "root", "active")));
    expect(rsaRootWithdrawable(o.authorities[0], o)).toBe(false);
    expect(rsaRootWithdrawable(o.authorities[1], o)).toBe(true);
    expect(devicesInRefusal("3 devices hold a certificate from this intermediate and would have to be enrolled again: wait for them, or confirm that number")).toBe(3);
    expect(devicesInRefusal("this intermediate is already revoked")).toBeNull();
  });
  it("counts who a switch leaves behind", () => {
    const r = overview().rotation;
    expect(missingForSwitch(ca("r2", "root", "next", "PEM"), r)).toBe(2);
    expect(missingForSwitch(ca("r2", "root", "next"), r)).toBe(5);
    expect(missingForSwitch(ca("r2", "root", "next", "PEM"), { ...r, trust_version: null })).toBe(7);
    expect(missingForCompromised(r)).toBe(5);
  });
  it("knows the step of a rotation", () => {
    expect(phase(overview(ca("r1", "root", "active")))).toBe("none");
    expect(phase(overview(ca("r1", "root", "active"), ca("r2", "root", "next")))).toBe("announced");
    expect(phase(overview(ca("r1", "root", "retiring"), ca("r2", "root", "active")))).toBe("switched");
  });
  it("names the intermediates a root still signs", () => {
    const o = overview(ca("r1", "root", "retiring"), ca("r2", "root", "active"), ca("i1", "server_tls", "active"));
    expect(signedBy(o.authorities[0], o).map((c) => c.id)).toEqual(["i1"]);
    expect(signedBy(o.authorities[1], o)).toEqual([]);
  });
  it("takes the printed line or a certificate, never a key", () => {
    const pem = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----";
    expect(parseRoot(JSON.stringify({ certificate_pem: pem, cross_certificate_pem: "X", sha256: "s" }))).toEqual({ certificate_pem: pem, cross_certificate_pem: "X" });
    expect(parseRoot(pem)).toEqual({ certificate_pem: pem });
    expect(parseRoot(JSON.stringify({ certificate_pem: pem, key: "secret" }))).toHaveProperty("error");
    expect(parseRoot("-----BEGIN PRIVATE KEY-----")).toHaveProperty("error");
    expect(parseRoot("{}")).toHaveProperty("error");
  });
});

describe("healthWarnings", () => {
  const ca = (role: string, days: number | null, warn: boolean, state = "ending_soon") => ({ id: role, role, status: "active", days_left: days, state, warn });
  const health = (authorities: ReturnType<typeof ca>[]) => ({ ca_warn_days: 180, cert_warn_days: 30, authorities, issued: [], server_renew_days: 30 });

  it("names only the CAs admins are warned about, the soonest first", () => {
    const w = healthWarnings(health([ca("root", 90, true), ca("device_identity", 400, false, "ok"), ca("server_tls", 1, true)]));
    expect(w).toHaveLength(2);
    expect(w[0]).toContain("1 day.");
    expect(w[1]).toContain("root CA");
    expect(w[1]).toContain("90 days");
  });

  it("says when a CA has ended", () => {
    expect(healthWarnings(health([ca("root", -2, true, "ended")]))).toEqual(["The root CA has ended."]);
  });

  it("warns about the client certificate for single sign-on on its own", () => {
    const h = (warn: boolean, state: string, days_left: number) => ({ ...health([]), oidc_client: { kid: "oidc-client-1", warn, state, days_left } });
    expect(signInCertWarning(health([]))).toBeNull();
    expect(signInCertWarning(h(false, "ok", 400))).toBeNull();
    expect(signInCertWarning(h(true, "ending_soon", 10))).toContain("10 days");
    expect(signInCertWarning(h(true, "ended", 0))).toContain("has ended");
    expect(healthWarnings(h(true, "ended", 0))).toEqual([]);
  });

  it("is empty when nothing ends soon", () => {
    expect(healthWarnings(health([ca("root", 4000, false, "ok")]))).toEqual([]);
  });
});

describe("serverCertWarnings", () => {
  const cert = (state: string, days: number | null, warn = true): ServerCert => ({ service: "device_api", host: "mdm", address: "0.0.0.0:8443", source: "ca", names: ["mdm.lan"], state, days_left: days, warn });
  const health = (server_certs?: ServerCert[]) => ({ ca_warn_days: 180, cert_warn_days: 30, authorities: [], issued: [], server_renew_days: 16, server_certs });

  it("says what is wrong with each, the worst first", () => {
    const w = serverCertWarnings(health([cert("ending_soon", 9), cert("failing", 12), cert("ok", 40, false), cert("ended", -3), cert("no_certificate", null)]));
    expect(w).toEqual([
      "The certificate of Device API (mdm) has ended.",
      "Device API (mdm) has no certificate.",
      "The certificate of Device API (mdm) comes from files and ends in 9 days.",
      "The certificate of Device API (mdm) can't be replaced.",
    ]);
  });

  it("is empty for a server that doesn't report them", () => {
    expect(serverCertWarnings(health())).toEqual([]);
  });
});

describe("certificate health cache", () => {
  const h = { ca_warn_days: 180, cert_warn_days: 30, authorities: [], issued: [], server_renew_days: 30 };
  const cache = { at: 1000, session: "mdmses_a", h };

  it("loads once, then at most hourly", () => {
    expect(healthDue(null, "mdmses_a", 0)).toBe(true);
    expect(healthDue(cache, "mdmses_a", 1000 + HEALTH_REFRESH_MS - 1)).toBe(false);
    expect(healthDue(cache, "mdmses_a", 1000 + HEALTH_REFRESH_MS)).toBe(true);
  });

  it("never hands one session's answer to another", () => {
    // Signed out and in as someone else in the same tab, or acting as another account.
    expect(healthDue(cache, "mdmses_b", 1001)).toBe(true);
    expect(healthDue(cache, null, 1001)).toBe(true);
    expect(cachedFor(cache, "mdmses_a")).toBe(h);
    expect(cachedFor(cache, "mdmses_b")).toBeNull();
    expect(cachedFor(cache, null)).toBeNull();
    expect(cachedFor(null, "mdmses_a")).toBeNull();
  });
});

describe("blocking a revoked CA", () => {
  const c = (over: Partial<Ca>): Ca => ({ ...ca("i", "code_signing", "revoked"), cert_pem: "PEM", ...over });
  it("is offered for a revoked intermediate only", () => {
    expect(blockState(c({ status: "active" }))).toBe("none");
    expect(blockState(c({ status: "retired" }))).toBe("none");
    expect(blockState(c({ role: "root" }))).toBe("none");
    expect(blockState(c({ cert_pem: null }))).toBe("none");
  });
  it("knows what was chosen, and what nobody chose yet", () => {
    expect(blockState(c({ blocked_at: "2026-12-29T00:00:00Z", block_decided_at: "2026-12-29T00:00:00Z" }))).toBe("blocked");
    expect(blockState(c({ block_decided_at: "2026-12-29T00:00:00Z" }))).toBe("allowed");
    expect(blockState(c({}))).toBe("undecided");
  });
});
