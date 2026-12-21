# MyDM agent on Yocto Project images

`meta-mydm` puts the MyDM agent into images built with the Yocto Project (poky or any
distribution on OpenEmbedded-Core). It reuses the Linux agent as it is: the same static (musl)
`mydm-agent` binary the MDM ships to Debian, RHEL and SUSE devices, so an embedded device
enrolls, verifies signed policies and commands, and reports inventory exactly like a desktop.

Layer compatibility: scarthgap (5.0 LTS) to wrynose (6.0 LTS). Machines: x86-64 and AArch64.
Tested: poky scarthgap (yocto-5.0.21) on `qemux86-64` with SysV init (see "Lab test").

<!-- toc:begin -->
**Contents**

- [Layout](#layout)
- [Adding the agent to a product image](#adding-the-agent-to-a-product-image)
- [Enrollment on the device](#enrollment-on-the-device)
- [How the agent behaves on an image](#how-the-agent-behaves-on-an-image)
- [Lab test](#lab-test)
- [Not yet](#not-yet)
<!-- toc:end -->

## Layout

```
yocto/
  meta-mydm/
    conf/layer.conf
    recipes-mdm/mydm-agent/mydm-agent.bb      the agent, its service and provisioning
    recipes-mdm/mydm-agent/files/            mydm-provision, mydm-agent.init (SysV),
                                              mydm-agent.service, mydm-provision.service, agent.conf
    recipes-core/images/mydm-image-minimal.bb lab/reference image (core-image-minimal + agent)
  kas/mydm-qemux86-64.yml                     reference build (kas)
  kas/lab.yml                                 the dev PC's build limits
```

## Adding the agent to a product image

1. Build the agent binary for the target architecture: `sh agent/packaging/build.sh linux`
   writes `agent/dist/mydm-agent-<version>-linux-x86_64`; CI builds the same file for releases.
   AArch64 binaries are not built yet (see "Not yet"), although the recipe already takes them.
2. Add the layer (`bitbake-layers add-layer .../yocto/meta-mydm`, or a kas `repos` entry) and in
   `local.conf` or your distro configuration:

   ```
   IMAGE_INSTALL:append = " mydm-agent"
   MDM_AGENT_VERSION = "0.3.1"
   MDM_AGENT_SHA256 = "<sha256 of mydm-agent-0.3.1-linux-<arch>>"
   # Where the binary is (default: agent/dist next to the layer), or fetch it:
   # MDM_AGENT_DIST = "/path/to/dist"
   # MDM_AGENT_URI = "https://files.example/mdm-agent-0.3.1-aarch64;downloadfilename=${MDM_AGENT_FILE}"
   # Read-only root file system: keep the agent's state on a persistent data partition.
   # MDM_STATE_DIR = "/data/mdm"
   INHERIT += "image-buildinfo"    # optional: distro and layer revisions in the inventory
   ```

   The recipe refuses a binary whose SHA-256 differs from `MDM_AGENT_SHA256`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `MDM_AGENT_VERSION` | `0.0.0` | Agent version (the package version and the binary's file name) |
| `MDM_AGENT_SHA256` | (required) | SHA-256 of the binary; checked in `do_install` |
| `MDM_AGENT_DIST` | `<layer>/../../agent/dist` | Directory with `mydm-agent-<version>-linux-<arch>` |
| `MDM_AGENT_URI` | `file://${MDM_AGENT_FILE}` | Any fetcher URI instead (then also checked by the fetcher) |
| `MDM_STATE_DIR` | `/var/lib/mydm` (`/var/lib/mdm` links to it) | Enrollment, device key, held policy. Must be writable and persistent; when it is elsewhere, `/var/lib/mdm` becomes a link to it |
| `MDM_SERVER`, `MDM_CA_SHA256`, `MDM_ENROLL_TOKEN` | empty | Optional enrollment baked into the package `mydm-agent-enroll` (`/etc/mydm/enroll.conf`) |

The init system follows `DISTRO_FEATURES`: systemd units (`mydm-agent.service`,
`mydm-provision.service`) or the SysV script `/etc/init.d/mydm-agent`, which needs only a POSIX
shell (BusyBox is enough) and restarts the agent 30 s after a failure.

## Enrollment on the device

Interactive: `mydm-agent enroll --server https://mdm.example:8443 --token <token> --ca-sha256 <hash>`
(the console's **Enroll** page shows the values).

Unattended, at boot, `mydm-provision` enrolls once from the first file it finds:

| File | Use |
| --- | --- |
| `<state dir>/enroll.conf` | Written by a factory or provisioning tool |
| `/boot/mydm-enroll.conf`, `/boot/firmware/mydm-enroll.conf` | Copied onto the boot partition from any PC |
| `/etc/mydm/enroll.conf` | Baked into the image (`mydm-agent-enroll`) |

```
server=https://mdm.example:8443
token=mdmenr_...
ca_sha256=<64 hex>
```

The file is parsed, never run. Enrollment retries with backoff (15 s up to 15 minutes) until the
server answers. Afterwards the writable copies are deleted, because the token is a secret, and
the marker `provisioned` stays in the state directory. Unenroll keeps the marker, so an
unenrolled device doesn't enroll itself again; wiping the state directory (a factory reset)
clears it. A token baked into the image ends up in build logs, shared state and package feeds:
use one per production batch with a short expiry and a limited number of uses, or prefer the
boot partition file.

## How the agent behaves on an image

The recipe writes `/usr/lib/mydm/built-in` (`/usr/lib/mdm/built-in` in images built before 2 Dec 2026). An agent that finds it (`agent/mdm-agent/src/image.rs`):

- **never updates itself.** Its package flavour is `image-<arch>`, which no agent release lists,
  and it doesn't ask for releases. The agent changes with the image: a new image through the
  device's OTA updater (RAUC, SWUpdate, Mender) or a reflash.
- **stays installed on unenroll.** It undoes its settings and forgets the enrollment like
  everywhere else, then stops; the files belong to the (often read-only) root file system.
- **reports the inventory section `image`**: `agent_built_in`, `build_system`, `machine`,
  `distro`, `distro_version` and `layers` (from `/etc/buildinfo`, `INHERIT += "image-buildinfo"`),
  `build` (`/etc/version`), `board_model` (device tree), `read_only_root`, and `ota`: RAUC's
  compatible string, booted slot and each slot's state and bundle version
  (`rauc status --output-format=json`), Mender's artifact name, or SWUpdate's `/etc/sw-versions`.
  The section is optional on both sides: older servers ignore it, and the agent leaves it out of
  enrollment (`inventory::NEWER_SECTIONS`).

Also for embedded images in general: installed software comes from dpkg, rpm or `opkg
list-installed` (ipk packaging); images without a package database report none. Without
`shutdown` (BusyBox) the reboot command reboots after a minute from a detached shell; without
`wall` a message goes to the system console only.

Settings work where the tools they need are in the image, and report `failed` or `unsupported`
otherwise, the same as on any Linux: `linux.sysctl@1` (writes `/etc/sysctl.d`), the nftables
firewall (needs `nftables`), CA certificates (needs `ca-certificates` and
`update-ca-certificates`), time (chrony or systemd-timesyncd), Wi-Fi and 802.1X (NetworkManager),
password rules (PAM modules), the credential vault (`chpasswd`). With a read-only root file
system, settings that write to `/etc` need a writable `/etc` (an overlay such as
`overlayfs-etc`); the rest work.

## Lab test

`sh server/deploy/lab-yocto-test.sh build` builds the static agent and `mydm-image-minimal` with
kas in podman (the first build fetches the public shared state from sstate.yoctoproject.org);
`test` boots it in QEMU (KVM when the Podman machine has `/dev/kvm`), enrolls it against the lab
server from a provisioning file, applies a policy, corrects drift, runs message and reboot
commands, unenrolls, and checks the agent stays idle; `clean` removes the build volume and the
caches. 2 Dec 2026: 18/18 against the lab server (enrolment from the provisioning file, token deleted,
certificate login, sysctl applied and drift put back, `image` section stored, no self-update,
message and reboot commands, service back after the reboot, unenroll leaving the agent idle with
no re-enrolment). The first build took about 3 hours with 4 threads: sstate.yoctoproject.org had
no matching shared state, so all 4641 tasks were built (build volume about 6 GB with `rm_work`).
QEMU boots with `snapshot`, so a run never changes the built image.

## Not yet

- A source recipe (`cargo` class) building the agent with the image's own Rust: needs the
  workspace's dependency list as a crates `.inc` and a Rust toolchain recent enough for it.
- AArch64 binaries from `agent/packaging/build.sh` (a musl cross toolchain in the build
  container) and a `qemuarm64` run.
- Settings for the OTA updaters (e.g. installing a RAUC bundle from the content store).
- A systemd image run (`DISTRO_FEATURES` with systemd) in the lab.
