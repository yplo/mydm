# agent/packaging: agent packages

Scripts that build every desktop agent package in containers, for x86_64, aarch64 and i686: static binaries, `.deb` and `.rpm` (the headless `mydm-agent` and the desktop add-on `mydm-agent-desktop` with the tray), and MSIs built on Linux with msitools' `wixl` (`mdm-agent.wxs`), optionally Authenticode-signed with `osslsigncode`. Every package ships `LICENSE`, `LICENSE.GPL-3.0` and `NOTICE`. Lab helpers show the tray on a Linux desktop in a container and give a systemd "machine" for install tests.

<!-- toc:begin -->
**Contents**

- [Build](#build)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Build

```sh
sh agent/packaging/build.sh linux      # .deb, .rpm, static (ARCHES=x86_64 for just one)
sh agent/packaging/build.sh windows    # cross-built exes and unsigned MSIs
```

`MDM_AGENT_VERSION` sets the version (CI sets it from the release tag); `MDM_BUILD_JOBS` limits the build (default 4).

## See also

[`agent/README.md`](../../agent/README.md) "Architectures" and "Names on devices".

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `build-freebsd-cross.sh` | Cross-build the FreeBSD agent packages on Linux, in a rust:1-bookworm container (CI and the dev PC): dist/mydm-agent-<version>-freebsd-<arch>.pkg for every architecture in ARCHES (default: x86_64 aarch64) docker run --rm -v "$PWD:/src" … |
| `build-freebsd.sh` | Build the FreeBSD agent package (docs/design/freebsd-agent.md): dist/mydm-agent-<version>-freebsd-<arch>.pkg pkg(8) package: /usr/local/sbin/mydm-agent, the rc.d service mydm_agent, licence texts On FreeBSD: run from the repository root … |
| `build-linux.sh` | Build the Linux agent packages inside a rust:1-bookworm container (see build.sh), for every architecture in ARCHES (default: x86_64 aarch64 i686), cross-compiled from an x86_64 host: dist/mydm-agent-<version>-<arch> static (musl) binary … |
| `build-msi.sh` | Build (and optionally Authenticode-sign) the Windows agent MSI inside a debian:bookworm-slim container with msitools' wixl and osslsigncode (see build.sh). |
| `build-windows-cross.sh` | Cross-build the Windows agent and tray on Linux and wrap them in an unsigned MSI, for each architecture in ARCHES (default: x86_64 i686 aarch64). |
| `build.sh` | Build the agent packages in containers, from the repository root: sh agent/packaging/build.sh linux .deb, .rpm and static binaries (x86_64, aarch64, i686) sh agent/packaging/build.sh windows MinGW/llvm-mingw cross-built exes and unsigned … |
| `lab-codesign.sh` | Lab only: a self-signed Authenticode code-signing certificate for test MSIs, in $LAB (default /src/.lab, git-ignored): codesign.p12, codesign.pass, codesign.cer. |
| `linux-desktop-setup.sh` | Lab only: installs the desktop, the virtual screen and a browser inside linux-desktop.Containerfile's image. |
| `sign-rpm.sh` | Signs .rpm packages with the release OpenPGP key (rpmsign --addsign), so dnf, yum and zypper can check them with gpgcheck=1 once the public key is imported (docs/design/key-inventory-and-rotation.md, "Release signing"). |
| `tray-desktop.sh` | Lab only: show mdm-tray on an Ubuntu 24.04 desktop in a container and take screenshots, without a desktop VM. |
| `make-freebsd-pkg.py` | Write a FreeBSD package (.pkg) without FreeBSD's `pkg create` (docs/design/freebsd-agent.md). |
| `tray-fake-agent.py` | Lab only: answers agent_local@1 on a Unix socket with a fixed, enrolled status, so the tray can be shown on a desktop container without an enrolled agent (agent/packaging/tray-desktop.sh). |
| `tray-menu.py` | Lab only: list the tray's dbusmenu items, or click one by label (python3 menu.py [label]). |
| `build-win7.ps1` | Build the Windows 7, 8 and 8.1 agent and tray (PLAN.md "Windows 7, 8 and 8.1 agent"). |
| `tray-fake-agent.ps1` | Lab only: the Windows twin of tray-fake-agent.py. |
| `linux-desktop.Containerfile` | Lab only: a Linux "PC" for the guides' pictures: systemd as PID 1, a desktop on a virtual screen and a browser for the tray's pages, ready for the real agent packages (server/deploy/lab-linux-tour.py). |
| `systemd-rocky.Containerfile` | A throwaway Rocky Linux 9 "machine" with systemd as PID 1, for the container deployment test (deploy/container-test.sh), like systemd-test.Containerfile for Debian. |
| `systemd-test.Containerfile` | A throwaway Linux "machine" with systemd as PID 1, for testing the one-line install and the agent service without a VM: podman build -f agent/packaging/systemd-test.Containerfile -t mydm/systemd-debian . podman run -d --name mdm-it … |
| `tray-desktop.Containerfile` | Lab only: an Ubuntu 24.04 desktop on a virtual screen (Xvfb) for trying and screenshotting mdm-tray on Linux without a desktop VM. |
| `mdm-agent.wxs` | MSI for the Windows agent, built on Linux with msitools' wixl (build-msi.sh): the server side never needs Windows (AGENTS.md). |
<!-- modules:end -->
