// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The Services page: what Add to policy writes into a policy's settings, and what the picker lists.
import { describe, expect, it } from "vitest";
import type { Setting } from "./api";
import { type CatalogEntry, catalogEntry, pickerRows, serviceChangeOf, serviceSettingId, withService } from "./services";

const other: Setting = { type: "desktop.firewall@1", id: "default", value: { enabled: true } };

describe("adding a service to a policy", () => {
  it("adds one Windows-only setting named after the service", () => {
    const next = withService("windows", [other], "Spooler", { startup: "disabled", state: "stopped", permissions: "" });
    expect(next).toEqual([other, { type: "windows.service@1", id: "spooler", platforms: ["windows"], value: { name: "Spooler", startup: "disabled", state: "stopped" } }]);
    expect(serviceChangeOf("windows", [other], "Spooler")).toBeUndefined();
  });
  it("changes the setting a policy has already and keeps its other options", () => {
    const had: Setting = { type: "windows.service@1", id: "spooler", platforms: ["windows"], value: { name: "Spooler", startup: "disabled", state: "stopped", recovery: { first: "restart" }, permissions: { preset: "custom", sddl: "D:(A;;GA;;;SY)" } } };
    expect(serviceChangeOf("windows", [had], "SPOOLER")).toEqual({ startup: "disabled", state: "stopped", permissions: "custom" });
    const next = withService("windows", [had, other], "spooler", { startup: "automatic", state: "", permissions: "custom" });
    expect(next).toHaveLength(2);
    expect(next[0].value).toEqual({ name: "Spooler", startup: "automatic", recovery: { first: "restart" }, permissions: { preset: "custom", sddl: "D:(A;;GA;;;SY)" } });
    expect((withService("windows", [had], "Spooler", { startup: "", state: "", permissions: "locked" })[0].value as { permissions: unknown }).permissions).toEqual({ preset: "locked" });
  });
});

describe("Linux services", () => {
  const entry = (name: string, also: string[] = []): CatalogEntry => ({ name, display_name: `The ${name}`, flags: [], what_breaks: "x", also });
  const catalog = [entry("ssh.service", ["sshd.service"]), entry("cups.service", ["cups.socket"]), entry("serial-getty@.service")];
  it("keep their name as it is and never touch a Windows service of the same name", () => {
    const win: Setting = { type: "windows.service@1", id: "networkmanager.service", value: { name: "NetworkManager.service" } };
    const next = withService("linux", [win], "NetworkManager.service", { startup: "masked", state: "stopped", permissions: "" });
    expect(next).toEqual([win, { type: "linux.systemd_unit@1", id: "NetworkManager.service", platforms: ["linux"], value: { name: "NetworkManager.service", startup: "masked", state: "stopped" } }]);
    expect(serviceChangeOf("linux", next, "NetworkManager.service")?.startup).toBe("masked");
    expect(serviceSettingId("linux.systemd_unit@1", { name: " Foo.service " })).toBe("Foo.service");
    expect(serviceSettingId("windows.service@1", { name: "Spooler" })).toBe("spooler");
  });
  it("are found in the catalogue by every name", () => {
    expect(catalogEntry(catalog, "sshd.service")).toBe(catalog[0]);
    expect(catalogEntry(catalog, "serial-getty@ttyS0.service")).toBe(catalog[2]);
    expect(catalogEntry(catalog, "other@x.service")).toBeUndefined();
  });
  it("are listed under the names devices have", () => {
    const rows = pickerRows(catalog, [{ name: "sshd.service", display_name: "OpenSSH server", devices: 3 }], "");
    expect(rows.map((r) => [r.name, r.devices])).toEqual([
      ["sshd.service", 3],
      ["cups.service", undefined],
    ]);
    expect(rows[0].entry).toBe(catalog[0]);
    expect(pickerRows(catalog, [], "cup")).toHaveLength(1);
  });
});
