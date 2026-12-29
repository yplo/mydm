// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The home page's counts (dashboard.tsx; docs/design/compliance-configuration.md, "Fleet dashboard").
import { describe, expect, it } from "vitest";
import { renderToString } from "react-dom/server";
import { Attention, type Dashboard, DashboardView, inState, stateLabel } from "./dashboard";
import { devicesHref, parseDeviceFilter, type DeviceFilter } from "./deviceFilters";
import { setLinkPermissions } from "./navTree";

setLinkPermissions(["*"]);

const d: Dashboard = {
  not_seen_days: 7,
  devices: {
    total: 6,
    by_platform: [{ key: "windows", devices: 6 }],
    by_compliance: [
      { key: "compliant", devices: 3 },
      { key: "not_reporting", devices: 2 },
      { key: "non_compliant", devices: 1 },
    ],
    not_seen: 1,
    never_seen: 2,
  },
  compliance: { by_profile: [], by_group: [], not_reporting: [] },
};

describe("dashboard", () => {
  it("counts devices per state, and none for a state nobody is in", () => {
    expect(inState(d, "compliant")).toBe(3);
    expect(inState(d, "non_compliant")).toBe(1);
    expect(inState(d, "not_reporting")).toBe(2);
    expect(inState(d, "pending")).toBe(0);
  });

  it("names not reporting apart from not compliant", () => {
    expect(stateLabel("not_reporting")).not.toBe(stateLabel("non_compliant"));
    expect(stateLabel("something_new")).toBe("something_new");
  });
});

const full: Dashboard = {
  not_seen_days: 7,
  devices: {
    total: 9,
    by_platform: [
      { key: "windows", devices: 5 },
      { key: "linux", devices: 3 },
      { key: "freebsd", devices: 1 },
    ],
    by_compliance: [
      { key: "compliant", devices: 4 },
      { key: "pending", devices: 2 },
      { key: "not_reporting", devices: 2 },
      { key: "non_compliant", devices: 1 },
    ],
    not_seen: 1,
    never_seen: 2,
  },
  compliance: {
    by_profile: [{ profile_id: "cis-windows11-l1", platform: "windows", devices: 4, compliant: 3, non_compliant: 1, unknown: 0 }],
    by_group: [],
    not_reporting: [{ platform: "linux", devices: 3 }],
  },
};

/** Every link on the home page with its text (tags removed), in page order. */
function links(d: Dashboard): { href: string; text: string }[] {
  const html = renderToString(<DashboardView d={d} go={() => {}} />);
  return [...html.matchAll(/<a [^>]*href="([^"]+)"[^>]*>(.*?)<\/a>/gs)].map((m) => ({
    href: m[1].replace(/&amp;/g, "&"),
    text: m[2].replace(/<[^>]+>/g, "").replace(/<!-- -->/g, ""),
  }));
}

describe("dashboard links", () => {
  const all = links(full);
  const devices = all.filter((l) => l.href.startsWith("#/devices"));
  const filters = (pred: (f: DeviceFilter) => boolean) => devices.map((l) => parseDeviceFilter(l.href)).filter(pred);

  it("opens the device list with the filter of each tile", () => {
    expect(devices[0].href).toBe("#/devices");
    for (const f of [{ compliance: "compliant" }, { compliance: "non_compliant" }, { compliance: "not_reporting" }, { seen: "not_seen" }, { seen: "never" }])
      expect(devices.map((l) => l.href)).toContain(devicesHref(f));
  });

  it("opens the device list for each platform and state row, Pending included", () => {
    for (const p of full.devices.by_platform) expect(filters((f) => f.platform === p.key)).toHaveLength(2); // both cells of the row
    for (const c of full.devices.by_compliance) expect(filters((f) => f.compliance === c.key).length).toBeGreaterThanOrEqual(2);
    expect(filters((f) => f.compliance === "pending")).toHaveLength(2);
  });

  it("hides the device tiles that count nothing, but always shows the total", () => {
    const none = links({ ...full, devices: { total: 0, by_platform: [], by_compliance: [], not_seen: 0, never_seen: 0 } });
    expect(none.filter((l) => l.href.startsWith("#/devices")).map((l) => l.href)).toEqual(["#/devices"]);
    const seen = links({ ...full, devices: { ...full.devices, not_seen: 0 } }).map((l) => l.href);
    expect(seen).not.toContain(devicesHref({ seen: "not_seen" }));
    expect(seen).toContain(devicesHref({ seen: "never" }));
  });

  it("opens each compliance profile at its platform", () => {
    const profile = all.filter((l) => l.href.startsWith("#/compliance/"));
    expect(new Set(profile.map((l) => l.href))).toEqual(new Set(["#/compliance/profile/cis-windows11-l1/windows"]));
  });

  it("links nowhere the caller may not go", () => {
    setLinkPermissions(["group.view"]);
    expect(links(full)).toEqual([]);
    setLinkPermissions(["device.view"]);
    expect(links(full).filter((l) => !l.href.startsWith("#/devices") && !l.href.startsWith("#/compliance/"))).toEqual([]);
    setLinkPermissions(["*"]);
  });

  it("round-trips every filter through its address, and drops values the list doesn't know", () => {
    const cases: DeviceFilter[] = [{}, { platform: "android" }, { compliance: "pending", seen: "recent" }, { unassigned: true, held: true }, { platform: "windows", appKey: "win:7-zip 26.05 (x64)", appVersion: "26.05" }, { securityProduct: "defender", appVersion: "" }, { agentVersion: "26.12.27" }];
    for (const f of cases) expect(parseDeviceFilter(devicesHref(f).slice(2))).toEqual(f);
    expect(parseDeviceFilter("devices?compliance=failed&seen=soon&platform=amiga")).toEqual({});
    expect(parseDeviceFilter("devices")).toEqual({});
    expect(parseDeviceFilter("devices?app_version=1.0&app_source=x")).toEqual({}); // a version of nothing
  });
});

describe("needs attention", () => {
  const html = (part: Partial<Dashboard>) => renderToString(<Attention d={{ ...d, ...part }} />);
  const hrefs = (h: string) => [...h.matchAll(/href="([^"]+)"/g)].map((m) => m[1]);
  const quiet: Partial<Dashboard> = {
    certificates: { authorities: [{ warn: false }], keys: [{ warn: false }], issued: [{ kind: "device", ending_soon: 0, ended: 0 }] },
    approvals: [{ kind: "store", waiting: 0 }, { kind: "script", waiting: 0 }],
    failed_commands: { days: 7, commands: 0, by_type: [] },
  };

  it("shows only what has something to review", () => {
    const h = html({ ...quiet, approvals: [{ kind: "store", waiting: 0 }, { kind: "script", waiting: 2 }] });
    expect(hrefs(h)).toEqual(["#/scripts"]);
    expect(h).not.toContain("Nothing needs your attention.");
    expect(hrefs(html({ ...quiet, certificates: { ...quiet.certificates!, keys: [{ warn: true }] } }))).toEqual(["#/settings/signing-keys"]);
    const env = html({ ...quiet, certificates: { ...quiet.certificates!, environment_keys: [{ warn: true }, { warn: false }] } });
    expect(hrefs(env)).toEqual(["#/settings/signing-keys"]);
    expect(env).toContain("Keys in the server");
    const server = html({ ...quiet, certificates: { ...quiet.certificates!, server_certs: [{ warn: true }, { warn: false }] } });
    expect(hrefs(server)).toEqual(["#/settings/cert-authorities"]);
    expect(server).toContain("Server certificates to look at");
    expect(hrefs(html({ ...quiet, failed_commands: { days: 7, commands: 1, by_type: [] } }))).toEqual(["#/failed-commands"]);
  });

  it("says so when nothing is left", () => {
    const h = html(quiet);
    expect(hrefs(h)).toEqual([]);
    expect(h).toContain("Nothing needs your attention.");
  });

  it("shows no section when the caller may see none of it", () => {
    expect(html({})).toBe("");
  });
});
