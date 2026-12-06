# Dependency checks and automatic setup

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Before any option is turned on, the MDM checks what it depends on, on the server and on each device, sets up whatever it safely can, and blocks the rest with a clear reason. Nothing is half-enabled.

**Declared dependencies:** every plugin and server feature lists its requirements in its manifest, each with a check, an optional setup action, and whether setup needs a restart. For example:

| Option | Server-side dependencies | Device-side dependencies |
| --- | --- | --- |
| Network home folders (Linux, SMB) | File share defined; NAS helper reachable over SSH | `cifs-utils` and `pam_mount` (or `autofs`) installed; share reachable |
| Windows Offline Files | File share defined | Offline Files service enabled (restart needed); Pro edition or above |
| `mdm-files` cloud files | `mdm-files` service running; storage back end reachable with free space | Windows 10 1809+ for the Cloud Files API; Linux `fuse3`; cache space within the storage budget |
| eBPF app control | None | Kernel with BTF; BPF LSM enabled (boot setting, restart needed) |
| Time sync | `mdm-time` running with a time source | chrony or systemd-timesyncd on Linux; Windows Time service |
| Location | Site map for Wi-Fi locations (optional) | Location service enabled; GPS present for satellite fixes |
| Lost mode with disk recovery | Recovery key escrowed | BitLocker or LUKS active with TPM unlock |
| Mesh VPN | Headscale running; DERP relay reachable | Tailscale client installed from the catalog |
| Android shared devices | None | Fully managed mode; model supports several users |
| Compliance with CIS content | Rules imported from your CIS membership | Platform and edition match the profile |

**Capabilities from devices:** agents report a capability list at enrollment and whenever it changes: OS edition and build, kernel features, TPM and GPS, desktop environment, installed packages and Windows features that plugins care about, Android API level, management mode and model limits. The server predicts readiness from this without asking each device.

**What happens when an admin turns an option on:**

1. **Preflight in the console:** before publishing, a readiness report shows, per device and group: ready, will be set up automatically (and whether a restart is needed), or blocked, with the reason and the fix. Server-side gaps are shown first.
2. **Server setup:** `mdm-supervisor` starts the optional services needed (for example `mdm-time` or `mdm-files`), creates CAs or keys, runs migrations and checks connections to NAS, storage or the identity provider. Host-level changes it can't make itself, such as opening a firewall port, are listed as steps for the admin.
3. **Device setup:** the agent checks again locally, installs missing packages from the MDM's mirror or catalog, enables Windows features or services, and sets boot options. Steps run in dependency order, each verified afterwards.
4. **Restarts:** setup that needs a restart goes through the normal install prompt with snooze limits and a deadline; the option turns on after the restart.
5. **Enable:** only when every dependency is verified does the option itself apply.

**States per device and option:** requested → checking → setting up → waiting for restart → enabled, or blocked (reason) / failed (retried with backoff). Blocked devices are reported separately from non-compliant ones, so a missing TPM isn't treated like a policy violation.

**Turning an option off:** the agent removes what the MDM installed for it (tracked as installed-by-MDM), unless something else still needs it; anything that existed before is left alone.

**Controls per group:** automatic setup on or off; approval required before installing packages or changing boot settings (useful on servers); whether restarts for setup are allowed; and a preflight-only mode that reports readiness without changing anything.
