// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Virtual machines and containers (docs/design/virtual-machine-guests.md): names for what the agents
// report, and which tracked apps are a hypervisor's guest tools (mdm_core::virtualization).
import { t } from "./i18n";

/** The hypervisor or container engine, as people know it. */
export function hostLabel(host: unknown): string {
  const names: Record<string, string> = {
    kvm: "KVM", // i18n-ignore
    vmware: "VMware", // i18n-ignore
    hyperv: "Hyper-V", // i18n-ignore
    virtualbox: "VirtualBox", // i18n-ignore
    xen: "Xen", // i18n-ignore
    amazon: "Amazon EC2", // i18n-ignore
    google: "Google Cloud", // i18n-ignore
    lxc: "LXC", // i18n-ignore
    docker: "Docker", // i18n-ignore
    podman: "Podman", // i18n-ignore
    wsl: "WSL", // i18n-ignore
  };
  return typeof host === "string" ? (names[host] ?? t("another hypervisor")) : "";
}

/** What kind of machine it is, in words: `Virtual machine (KVM)`. */
export function machineLabel(kind: unknown, host: unknown): string {
  const on = hostLabel(host);
  switch (kind) {
    case "physical":
      return t("Physical computer");
    case "vm":
      return on ? t("Virtual machine ({host})", { host: on }) : t("Virtual machine");
    case "container":
      return on ? t("Container ({host})", { host: on }) : t("Container");
    default:
      return "—";
  }
}

/** Whether a tracked app is guest tools for virtual machines, by its package ID or name
 * (`suggested_environment` on the server). */
export function isGuestTools(...names: (string | null | undefined)[]): boolean {
  return names.some((n) => /virtio|qemu[- ]guest|vmware[- ]tools|virtualbox[- ]guest/i.test(n ?? ""));
}
