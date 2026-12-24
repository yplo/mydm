// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { accountsBySource, accountSourceLabel, clusterName, columnsOf, engineName, filterRows, formatBytes, hardwareName, inventoryOrder, isPlaceholder, isRows, labelFor, scalarText, serialSourceText, skewText, usedPercent, withoutPlaceholders } from "./readable";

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
    expect(engineName({ key: "containerd:k3s", kind: "containerd", cluster: "k3s" }, new Map([["k3s", "K3s"]]))).toBe("containerd · K3s");
    expect(engineName({ key: "crio", kind: "crio" })).toBe("CRI-O");
    // A newer agent's kind is shown as it is.
    expect(engineName({ key: "new", kind: "new" })).toBe("new");
    expect(clusterName({ key: "k3s", distribution: "k3s" })).toBe("K3s");
    expect(clusterName({ key: "kind:docker/dev", distribution: "kind", name: "dev" })).toBe("kind · dev");
    expect(clusterName({ key: "x", distribution: "rancher_desktop", user: "alice" })).toBe("Rancher Desktop · alice");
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

describe("hardware name and serial source", () => {
  it("shows the maker once", () => {
    expect(hardwareName({ manufacturer: "Micro Computer (HK) Tech Limited", model: "Venus series" })).toBe("Micro Computer (HK) Tech Limited Venus series");
    expect(hardwareName({ manufacturer: "HP", product_name: "HP EliteBook 840 G8", model: "HP EliteBook 840 G8" })).toBe("HP EliteBook 840 G8");
    expect(hardwareName({ manufacturer: "LENOVO", model: "20XWCTO1WW", product_name: "ThinkPad X1 Carbon Gen 9" })).toBe("LENOVO ThinkPad X1 Carbon Gen 9");
    expect(hardwareName({ manufacturer: null, model: "Pixel 8" })).toBe("Pixel 8");
    expect(hardwareName(undefined)).toBe("");
  });
  it("hides firmware placeholders", () => {
    for (const s of ["Default string", "To Be Filled By O.E.M.", "System Product Name", "", "00000000", "None", null]) expect(isPlaceholder(s), String(s)).toBe(true);
    for (const s of ["Venus series", "K7BSC784042A1040988", "X1", 0, false]) expect(isPlaceholder(s), String(s)).toBe(false);
    expect(withoutPlaceholders({ model: "Venus series", serial: "Default string", asset_tag: null, cpu_count: 16, disks: [{ mount: "C:", removable: false }] })).toEqual({
      model: "Venus series",
      cpu_count: 16,
      disks: [{ mount: "C:", removable: false }],
    });
    expect(hardwareName({ manufacturer: "System manufacturer", model: "Venus series" })).toBe("Venus series");
  });
  it("names where a serial comes from", () => {
    expect(serialSourceText("baseboard")).toBe("Mainboard serial number");
    expect(serialSourceText(undefined)).toBe("");
  });
});
