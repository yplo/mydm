# Embedded Linux (Yocto Project)

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Devices built with the Yocto Project (poky or any OpenEmbedded-Core distribution) run the same Linux agent; there is no second agent. The Yocto layer `yocto/meta-mydm` (built 1 Dec 2026, branch `feature/yocto`; usage in `yocto/README.md`) packages it.

- **Same binary:** the recipe installs the static (musl) `mdm-agent` that the MDM ships as package flavour `static-<arch>`, checked against `MDM_AGENT_SHA256`, so no Rust toolchain is needed in the image build and every supported Yocto release (scarthgap 5.0 LTS to wrynose 6.0 LTS) works. A source recipe with the `cargo` class is a later option.
- **Service:** systemd units or a SysV init script (POSIX shell, BusyBox is enough, restarts the agent after a failure), chosen by `DISTRO_FEATURES`.
- **Enrollment:** by hand (`mdm-agent enroll`) or unattended by `mdm-provision` at boot from a provisioning file in the state directory, on the boot partition or baked into the image (separate package `mdm-agent-enroll`). The file is parsed, never run; the token is deleted after use where writable; a `provisioned` marker survives unenroll so a device never enrolls itself again until its state is wiped.
- **State:** `MDM_STATE_DIR` (default `/var/lib/mdm`) must be persistent and writable; images with a read-only root put it on a data partition and get `/var/lib/mdm` as a link.
- **Image marker** `/usr/lib/mdm/built-in`: the agent then never updates itself (flavour `image-<arch>`, which no release lists; the image's OTA updater or a reflash brings new agents), never removes its own files on unenroll (it stops and waits), and reports the inventory section `image` (build system, machine, distro and layer revisions from `/etc/buildinfo`, build stamp, device-tree board model, read-only root, OTA updater state from RAUC, Mender or SWUpdate). Older servers ignore the section; older agents don't send it (AGENTS.md rule 5).
- **Embedded differences handled in the agent:** installed software also from `opkg`; reboot without `shutdown` (BusyBox) and messages without `wall`. Settings whose tools are missing from an image report `failed` or `unsupported` as on any Linux; settings that write `/etc` need a writable `/etc` on read-only images.
- **Later:** AArch64 (and 32-bit ARM) static builds in CI; settings for the OTA updaters (install a RAUC bundle or SWUpdate image from the content store, with the MDM's approval and rollout); OTA state in compliance conditions.
