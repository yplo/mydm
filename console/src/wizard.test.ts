// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { accountProblems, applyBody, proxyProblems, stepProblems, type WizardForm } from "./wizard";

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

  it("checks accounts like the server does", () => {
    expect(accountProblems(account("alex", "correct horse battery"), 10)).toEqual([]);
    expect(accountProblems(account("a", "correct horse battery"), 10)).toHaveLength(1);
    expect(accountProblems(account("alex", "short"), 10)).toHaveLength(1);
    expect(accountProblems(account("alex", "correct horse battery", "other"), 10)).toHaveLength(1);
    expect(accountProblems(account("longusername", "LongUsername"), 10)).toHaveLength(1);
  });

  it("blocks each step until it is filled in", () => {
    expect(stepProblems(form(), 10)).toEqual([[], [], [], [], [], [], []]);
    expect(stepProblems(form({ proxy_url: "ftp://proxy" }), 10)[4]).toHaveLength(1);
    expect(stepProblems(form({ code: "abcd" }), 10)[0]).toHaveLength(1);
    expect(stepProblems(form({ second: account("alex", "another long password") }), 10)[1]).toHaveLength(1);
    expect(stepProblems(form({ second: account("sam", "another long password") }), 10)[1]).toEqual([]);
  });

  it("asks for the address of an own WSUS server, and sends it only for that choice", () => {
    const wu = (source: "unmanaged" | "mydm" | "wsus", wsus_url: string) => form({ windows_updates: { source, wsus_url, catalog: true, drivers: false } });
    expect(stepProblems(wu("mydm", ""), 10)[6]).toEqual([]);
    expect(stepProblems(wu("wsus", ""), 10)[6]).toHaveLength(1);
    expect(stepProblems(wu("wsus", "wsus.example:8531"), 10)[6]).toHaveLength(1);
    expect(stepProblems(wu("wsus", "http://wsus.example:8530"), 10)[6]).toEqual([]);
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
});
