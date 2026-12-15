// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { isGuestTools, machineLabel } from "./virtualMachines";

describe("virtual machines", () => {
  it("names the machine, also for hosts a newer agent may report", () => {
    expect(machineLabel("vm", "kvm")).toBe("Virtual machine (KVM)");
    expect(machineLabel("container", "lxc")).toBe("Container (LXC)");
    expect(machineLabel("physical", undefined)).toBe("Physical computer");
    expect(machineLabel("vm", "something_new")).toBe("Virtual machine (another hypervisor)");
    expect(machineLabel(undefined, undefined)).toBe("—");
  });
  it("knows guest tools by package ID", () => {
    for (const p of ["RedHat.VirtIO", "vmware-tools", "VMware Tools", "virtualbox-guest-additions-guest.install", "qemu-guest-agent"]) expect(isGuestTools(p)).toBe(true);
    for (const p of ["VMware.WorkstationPro", "Oracle.VirtualBox", undefined]) expect(isGuestTools(p)).toBe(false);
  });
});
