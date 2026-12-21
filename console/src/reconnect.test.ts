// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** The reconnect notice's words and the device list's filter for it. */
import { describe, expect, it } from "vitest";
import { deviceFilterQuery, devicesHref, filterChips, parseDeviceFilter } from "./deviceFilters";
import { reconnectText } from "./reconnect";

describe("devices asking to come back", () => {
  it("says who asks, and nothing for other devices", () => {
    const when = (iso?: string | null) => iso ?? "?";
    expect(reconnectText({ state: "none" }, when)).toBeNull();
    expect(reconnectText({ state: "waiting", certificate_ended_at: "A", last_try_at: "B", address: "192.0.2.7" }, when)).toMatch(/ended on A.*on B from 192\.0\.2\.7/);
    expect(reconnectText({ state: "allowed", allowed_until: "C", allowed_by: "local:1" }, when)).toMatch(/until C \(allowed by local:1\)/);
  });
  it("has one address, which the home page opens", () => {
    expect(devicesHref({ reconnect: true })).toBe("#/devices?reconnect=waiting");
    expect(parseDeviceFilter("devices?reconnect=waiting")).toEqual({ reconnect: true });
    expect(parseDeviceFilter("devices?reconnect=other")).toEqual({});
    expect(deviceFilterQuery({ reconnect: true })).toBe("&reconnect=waiting");
    expect(filterChips({ reconnect: true })[0]!.without).toEqual({});
  });
});
