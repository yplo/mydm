// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { accountsBySource, accountSourceLabel, columnsOf, engineName, filterRows, formatBytes, inventoryOrder, isRows, labelFor, scalarText, skewText, usedPercent } from "./readable";

describe("readable JSON", () => {
  it("formats sizes in binary steps", () => {
    expect(formatBytes(0)).toBe("0 byte");
    expect(formatBytes(17179869184)).toBe("16 GB");
    expect(formatBytes(1536)).toBe("1.5 kB");
  });

  it("formats scalars by field name", () => {
    expect(scalarText("removable", true)).toBe("Yes");
    expect(scalarText("removable", false)).toBe("No");
    expect(scalarText("memory_bytes", 8 * 1024 ** 3)).toBe("8 GB");
    expect(scalarText("encryption", "file_based")).toBe("File based");
    expect(scalarText("hostname", "file_based")).toBe("file_based");
    expect(scalarText("serial", null)).toBe("—");
    expect(scalarText("addresses", ["10.0.0.2/24", "fe80::1/64"])).toBe("10.0.0.2/24, fe80::1/64");
    expect(scalarText("boot_time", 1764489600)).toBe(new Date(1764489600 * 1000).toLocaleString());
    expect(scalarText("cpu_count", 8)).toBe("8");
    expect(scalarText("version_code", 636771938)).toBe("636771938");
    expect(scalarText("source", "os")).toBe("System");
  });

  it("labels known fields and falls back to the wire name", () => {
    expect(labelFor("memory_bytes")).toBe("Memory");
    expect(labelFor("some_new_field")).toBe("Some new field");
  });

  it("turns lists of objects into table rows with every column", () => {
    const rows = [{ name: "eth0", mac: "aa" }, { name: "wlan0", addresses: ["10.0.0.2/24"] }];
    expect(isRows(rows)).toBe(true);
    expect(isRows([])).toBe(false);
    expect(isRows(["a"])).toBe(false);
    expect(columnsOf(rows)).toEqual(["name", "mac", "addresses"]);
  });

  it("searches rows by every word", () => {
    const apps = [{ name: "Mozilla Firefox", version: "133.0" }, { name: "7-Zip", version: "24.08" }];
    expect(filterRows(apps, "firefox 133")).toHaveLength(1);
    expect(filterRows(apps, "zip")).toEqual([apps[1]]);
    expect(filterRows(apps, "  ")).toBe(apps);
  });

  it("works out disk usage only when both sizes are there", () => {
    expect(usedPercent({ total_bytes: 100, free_bytes: 25 })).toBe(75);
    expect(usedPercent({ total_bytes: 100 })).toBeNull();
    expect(usedPercent({ total_bytes: 0, free_bytes: 0 })).toBeNull();
  });

  it("orders inventory sections and keeps unknown ones from newer agents", () => {
    expect(inventoryOrder(["zeta", "apps", "mdm", "hardware", "security_tools", "os"], ["security_tools"])).toEqual(["hardware", "os", "apps", "mdm", "zeta"]);
  });

  it("names container engines by kind and machine or user", () => {
    expect(engineName({ key: "podman:machine:podman-machine-default", kind: "podman", machine: "podman-machine-default", user: "yplo" })).toBe("Podman · podman-machine-default");
    expect(engineName({ key: "docker:user:alice", kind: "docker", user: "alice" })).toBe("Docker · alice");
    expect(engineName({ key: "docker", kind: "docker" })).toBe("Docker");
    expect(inventoryOrder(["mdm", "containers", "apps"])).toEqual(["apps", "containers", "mdm"]);
  });

  it("says how far a device clock is off", () => {
    expect(skewText(0)).toBe("in step with the server");
    expect(skewText(7200)).toBe("2 h fast");
    expect(skewText(7500)).toBe("2 h 5 min fast");
    expect(skewText(-45)).toBe("45 s slow");
    expect(skewText(-788918400)).toBe("9,131 d slow");
  });
});

describe("directory accounts", () => {
  it("names each account source, keeping an unknown one as sent", () => {
    expect(accountSourceLabel("local")).toBe("Local");
    expect(accountSourceLabel("sssd_idp")).toBe("SSSD (identity provider)");
    expect(accountSourceLabel("kanidm")).toBe("kanidm");
    expect(accountSourceLabel(undefined)).toBe("—");
  });
  it("counts accounts per source, most first", () => {
    const rows = [{ source: "local" }, { source: "himmelblau" }, { source: "himmelblau" }, { source: "mydm" }];
    expect(accountsBySource(rows)).toEqual([
      { source: "himmelblau", count: 2 },
      { source: "local", count: 1 },
      { source: "mydm", count: 1 },
    ]);
  });
});
