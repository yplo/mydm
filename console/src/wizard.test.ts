// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { accountProblems, applyBody, internetNote, proxyProblems, stepProblems, type WizardForm } from "./wizard";

const account = (username: string, password: string, confirm = password) => ({ username, display: "", password, confirm });
const form = (over: Partial<WizardForm> = {}): WizardForm => ({
  code: "abcd-efgh-jklm",
  owner: account("Alex", "correct horse battery"),
  second: null,
  organization: { name: " Example Ltd ", region: "SG", time_zone: "Asia/Singapore", language: "en-SG" },
  require_second_factor: true,
  feeds_off: [],
  proxy_url: "",
  no_proxy: "",
  groups: ["windows"],
  windows_updates: { source: "unmanaged", wsus_url: "", catalog: true, drivers: true },
  device_admin: { admin: true, name: null, disable_builtin: true, signin: true },
  ...over,
});

describe("first-run wizard", () => {
  it("accepts only plain http(s) proxies", () => {
    expect(proxyProblems("")).toEqual([]);
    expect(proxyProblems("http://proxy.example:3128")).toEqual([]);
    expect(proxyProblems("https://proxy.example")).toEqual([]);
    expect(proxyProblems("http://user:secret@proxy.example")).toHaveLength(1);
    expect(proxyProblems("socks5://proxy.example")).toHaveLength(1);
    expect(proxyProblems("proxy.example")).toHaveLength(1);
  });

  it("says whether the server reaches the internet, only where staging looks", () => {
    expect(internetNote({ staging: "off", internet: "waiting" })).toBeNull();
    expect(internetNote({ staging: undefined, internet: "failed" })).toBeNull();
    expect(internetNote({ staging: "connected", internet: null })).toBeNull();
    expect(internetNote({ staging: "connected", internet: "waiting" })?.bad).toBe(false);
    expect(internetNote({ staging: "connected", internet: "reached" })?.bad).toBe(false);
    expect(internetNote({ staging: "connected", internet: "failed" })?.text).toContain("enter it below");
    expect(internetNote({ staging: "connected", internet: "failed", proxy_locked: true })?.text).toContain("MDM_PROXY");
  });

  it("checks accounts like the server does", () => {
    expect(accountProblems(account("alex", "correct horse battery"), 10)).toEqual([]);
    expect(accountProblems(account("a", "correct horse battery"), 10)).toHaveLength(1);
    expect(accountProblems(account("alex", "short"), 10)).toHaveLength(1);
    expect(accountProblems(account("alex", "correct horse battery", "other"), 10)).toHaveLength(1);
    expect(accountProblems(account("longusername", "LongUsername"), 10)).toHaveLength(1);
  });

  it("blocks each step until it is filled in", () => {
    expect(stepProblems(form(), 10)).toEqual([[], [], [], [], [], [], [], []]);
    expect(stepProblems(form({ proxy_url: "ftp://proxy" }), 10)[5]).toHaveLength(1);
    expect(stepProblems(form({ code: "abcd" }), 10)[0]).toHaveLength(1);
    expect(stepProblems(form({ second: account("alex", "another long password") }), 10)[1]).toHaveLength(1);
    expect(stepProblems(form({ second: account("sam", "another long password") }), 10)[1]).toEqual([]);
  });

  it("asks for the address of an own WSUS server, and sends it only for that choice", () => {
    const wu = (source: "unmanaged" | "mydm" | "wsus", wsus_url: string) => form({ windows_updates: { source, wsus_url, catalog: true, drivers: false } });
    expect(stepProblems(wu("mydm", ""), 10)[7]).toEqual([]);
    expect(stepProblems(wu("wsus", ""), 10)[7]).toHaveLength(1);
    expect(stepProblems(wu("wsus", "wsus.example:8531"), 10)[7]).toHaveLength(1);
    expect(stepProblems(wu("wsus", "http://wsus.example:8530"), 10)[7]).toEqual([]);
    expect(applyBody(wu("wsus", " http://wsus.example:8530 ")).windows_updates).toEqual({ source: "wsus", wsus_url: "http://wsus.example:8530", catalog: true, drivers: false });
    expect(applyBody(wu("mydm", "http://old.example")).windows_updates.wsus_url).toBe("");
  });

  it("sends trimmed, lower-case usernames and leaves the second administrator out when not wanted", () => {
    const b = applyBody(form());
    expect(b.owner).toEqual({ username: "alex", display: null, password: "correct horse battery" });
    expect(b.second_admin).toBeNull();
    expect(b.organization.name).toBe("Example Ltd");
    expect(b.require_second_factor).toBe(true);
    expect(b.groups).toEqual(["windows"]);
  });

  it("names the administrator on devices after the organization until somebody types a name", () => {
    expect(applyBody(form()).device_admin).toEqual({ admin: true, name: "example-ltd-admin", disable_builtin: true, signin: true });
    const da = (over: Partial<WizardForm["device_admin"]>) => form({ device_admin: { admin: true, name: null, disable_builtin: true, signin: true, ...over } });
    expect(applyBody(da({ name: "it-team" })).device_admin.name).toBe("it-team");
    expect(stepProblems(da({ name: "" }), 10)[3]).toHaveLength(1);
    expect(stepProblems(da({ name: "root" }), 10, ["root"])[3]).toHaveLength(1);
    // Without the administrator its name doesn't matter, and the built-in account stays.
    expect(stepProblems(da({ admin: false, name: "" }), 10)[3]).toEqual([]);
    expect(applyBody(da({ admin: false, signin: false })).device_admin).toEqual({ admin: false, name: "", disable_builtin: false, signin: false });
  });
});
