// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { setLinkPermissions } from "./navTree";
import { deviceFilterQuery, filterChips } from "./deviceFilters";
import { AgentVersion, OnDevices } from "./onDevices";

setLinkPermissions(["*"]);

const on = (n: number) => Array.from({ length: n }, (_, i) => ({ device_id: `id-${i}`, hostname: `pc${i}` }));

describe("the devices of an app's version", () => {
  it("links each device to its page", () => {
    const h = renderToStaticMarkup(<OnDevices sourceId="s1" installed={[{ version: "2.7.12", devices: 1, on: on(1) }]} />);
    expect(h).toContain("2.7.12");
    expect(h).toMatch(/<a href="#\/device\/id-0"[^>]*>pc0<\/a>/);
    expect(h).not.toContain("<details>");
  });
  it("folds a long list away, and says what the server left out", () => {
    const h = renderToStaticMarkup(<OnDevices sourceId="s1" installed={[{ version: "1", devices: 300, on: on(200) }]} />);
    expect(h).toContain("and 295 more");
    expect(h).toContain("and 100 more");
    expect(h.match(/<a href="#\/device\//g)).toHaveLength(200);
  });
  it("shows the number alone to someone who may not see devices", () => {
    expect(renderToStaticMarkup(<OnDevices sourceId="s1" installed={[{ version: "", devices: 2 }]} />)).toContain("2 devices");
  });
  it("opens the device list from a version, also from one that isn't known", () => {
    const h = renderToStaticMarkup(<OnDevices sourceId="s1" installed={[{ version: "2.7+1", devices: 1 }, { version: "", devices: 1 }]} />);
    expect(h).toContain('href="#/devices?app_source=s1&amp;app_version=2.7%2B1"');
    expect(h).toContain('href="#/devices?app_source=s1&amp;app_version="');
    expect(renderToStaticMarkup(<AgentVersion v={{ platform: "linux", agent_version: "26.12.27", devices: 3 }} />)).toContain('href="#/devices?platform=linux&amp;agent_version=26.12.27"');
    expect(renderToStaticMarkup(<AgentVersion v={{ platform: "linux", agent_version: null, devices: 3 }} />)).not.toContain("<a ");
  });
  it("asks the server for that version, and says in words what the list shows", () => {
    const f = { platform: "windows", appKey: "win:7-zip", appVersion: "" };
    expect(deviceFilterQuery(f)).toBe("&platform=windows&app_key=win%3A7-zip&app_version=");
    const chip = filterChips(f, undefined, undefined, "7-Zip").find((c) => c.key === "app")!;
    expect(chip.label).toBe("Installed: 7-Zip unknown version");
    expect(deviceFilterQuery(chip.without)).toBe("&platform=windows");
  });
});
