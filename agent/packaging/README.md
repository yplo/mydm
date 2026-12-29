# agent/packaging: agent packages

Scripts that build every desktop agent package in containers, for x86_64, aarch64 and i686: static binaries, `.deb` and `.rpm` (the headless `mydm-agent` and the desktop add-on `mydm-agent-desktop` with the tray), and MSIs built on Linux with msitools' `wixl` (`mdm-agent.wxs`), optionally Authenticode-signed with `osslsigncode`. Every package ships `LICENSE`, `LICENSE.GPL-3.0` and `NOTICE`. Lab helpers show the tray on a Linux desktop in a container and give a systemd "machine" for install tests.

<!-- toc:begin -->
**Contents**

- [Build](#build)
- [Windows 7 import check](#windows-7-import-check)
- [Signing the Windows agent](#signing-the-windows-agent)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Build

```sh
sh agent/packaging/build.sh linux      # .deb, .rpm, static (ARCHES=x86_64 for just one)
sh agent/packaging/build.sh windows    # cross-built exes and unsigned MSIs
```

`MDM_AGENT_VERSION` sets the version (CI sets it from the release tag); `MDM_BUILD_JOBS` limits the build (default 4).
Without it the programs and packages carry the commit's date in the form of a release (`26.12.27`, `version.sh`).
Two builds of one day therefore have the same version, also as that day's release: set the version yourself, a higher
one each time, for packages you install over one another. Windows doesn't install an MSI over one of the same version,
dnf leaves the package that is there, and the agent's updater takes only a newer release. An agent also doesn't notice that a second build of the day
replaced it, so its full round comes at the usual time, and a phone refuses an app built without the variable over
one built with it (version code 1).

## Windows 7 import check

`build-win7.ps1` checks each program it builds with `win7-imports.ps1`: every function in the import
table (and the delay-load table) must be in `win7-exports.txt`, the exports of Windows 7 SP1's
system DLLs. Otherwise the build fails and names the function. A program that imports a function
from a later Windows (`IsProcessCritical`, Windows 8.1) links fine but doesn't start on Windows 7;
look such a function up at run time with `GetProcAddress` instead
(`agent/mdm-agent/src/ransomware/windows.rs`). Check any file by hand with
`powershell -ExecutionPolicy Bypass -File agent\packaging\win7-imports.ps1 <exe or dll> ...`.

**Updating the list.** A build that imports from a DLL the list doesn't have yet fails with "DLL not
in the Windows 7 list". The list was made on 16 Dec 2026 from Microsoft's own downloads, for the
64-bit and 32-bit (WOW64) DLLs: the last public monthly rollup (KB4534310, January 2020) and
Windows 7 SP1 (KB976932), both from the Microsoft Update Catalog, and for the DLLs neither replaced
since Windows 7 came out (dwmapi, hid, powrprof, psapi, uxtheme) the import libraries of the
Windows 7 SDK 7.1 (`GRMSDKX_EN_DVD.iso`) and WDK 7.1 (`GRMWDK_EN_7600_1.ISO`, `hid.lib`). To add a
DLL that exists on Windows 7, put its DLL (or its `.lib`) in a folder with the others and run:

```powershell
expand.exe -F:<name>.dll <package>.cab <folder>      # from the rollup's or SP1's cab; handles the rollup's deltas
powershell -ExecutionPolicy Bypass -File agent\packaging\win7-imports.ps1 -Generate <folder> -Dlls <name>.dll
```

`-Generate` rewrites the whole list from the folder, for the DLLs it already names plus `-Dlls`, so
the folder needs all of them. A DLL found as a `.dll` there is read from it; `.lib` files only
fill in DLLs the folder has no copy of. Or use `System32` and `SysWOW64` of a Windows 7 SP1 machine.

## Signing the Windows agent

`build-msi.sh` signs the programs it puts into the MSI and then the MSI, with the provider in
`SIGN_PROVIDER` (`p12` through osslsigncode, `azure` through jsign; the script's header lists the
variables). SignPath signs the finished MSIs in CI instead (`signpath/agent-msi.xml`). Check a
result on Windows with `powershell -ExecutionPolicy Bypass -File check-signatures.ps1 -Path <folder>
-Require`. To try the Azure path without an account, sign with the lab certificate through the same
jsign command: `SIGN_PROVIDER=azure SIGN_JSIGN_STORETYPE=PKCS12 SIGN_P12=… SIGN_PASS_FILE=…`.
Design: [Release signing](../../docs/design/key-inventory-and-rotation.md#signing-the-windows-agent).

## See also

[`agent/README.md`](../../agent/README.md) "Architectures" and "Names on devices".

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `build-freebsd-cross.sh` | Cross-build the FreeBSD agent packages on Linux, in a rust:1-bookworm container (CI and the dev PC): dist/mydm-agent-<version>-freebsd-<arch>.pkg for every architecture in ARCHES (default: x86_64 aarch64 i686) docker run --rm -v … |
| `build-freebsd.sh` | Build the FreeBSD agent package (docs/design/freebsd-agent.md): dist/mydm-agent-<version>-freebsd-<arch>.pkg pkg(8) package: /usr/local/sbin/mydm-agent, the rc.d service mydm_agent, licence texts On FreeBSD: run from the repository root … |
| `build-linux-apps.sh` | Build the App Store and the MyDM window as an app of each desktop (ui/mdm-linux), for one architecture; build-linux.sh runs this in its container after the agent packages: dist/mydm-agent-<gnome\|kde\|xfce>-<version>-linux-<arch>.deb and … |
| `build-linux.sh` | Build the Linux agent packages inside a rust:1-bookworm container (see build.sh), for every architecture in ARCHES (default: x86_64 aarch64 i686), cross-compiled from an x86_64 host: dist/mydm-agent-<version>-linux-<arch> static (musl) … |
| `build-msi.sh` | Build (and optionally Authenticode-sign) the Windows agent MSI inside a debian:bookworm-slim container with msitools' wixl and osslsigncode (see build.sh). |
| `build-windows-cross.sh` | Cross-build the Windows agent and tray on Linux and wrap them in an unsigned MSI, for each architecture in ARCHES (default: x86_64 i686 aarch64). |
| `build.sh` | Build the agent packages in containers, from the repository root: sh agent/packaging/build.sh linux .deb, .rpm and static binaries (x86_64, aarch64, i686) sh agent/packaging/build.sh windows MinGW/llvm-mingw cross-built exes and unsigned … |
| `lab-codesign.sh` | Lab only: a self-signed Authenticode code-signing certificate for test MSIs, in $LAB (default /src/.lab, git-ignored): codesign.p12, codesign.pass, codesign.cer. |
| `linux-desktop-setup.sh` | Lab only: installs the desktop, the virtual screen and a browser inside linux-desktop.Containerfile's image. |
| `sign-rpm.sh` | Signs .rpm packages with the release OpenPGP key (rpmsign --addsign), so dnf, yum and zypper can check them with gpgcheck=1 once the public key is imported (docs/design/key-inventory-and-rotation.md, "Release signing"). |
| `tray-desktop.sh` | Lab only: show mdm-tray on an Ubuntu 24.04 desktop in a container and take screenshots, without a desktop VM. |
| `version.sh` | Sourced by the packaging scripts with SRC set to the repository. |
| `make-freebsd-pkg.py` | Write a FreeBSD package (.pkg) without FreeBSD's `pkg create` (docs/design/freebsd-agent.md). |
| `tray-fake-agent.py` | Lab only: answers agent_local@1 on a Unix socket with a fixed, enrolled status, so the tray can be shown on a desktop container without an enrolled agent (agent/packaging/tray-desktop.sh). |
| `tray-menu.py` | Lab only: list the tray's dbusmenu items, or click one by label (python3 menu.py [label]). |
| `build-win7.ps1` | Build the Windows 7, 8 and 8.1 agent and tray (PLAN.md "Windows 7, 8 and 8.1 agent"). |
| `check-signatures.ps1` | Checks the Authenticode signatures of agent MSIs and of the programs inside them, the way the Windows install script and Windows itself see them (docs/design/key-inventory-and-rotation.md, "Release signing"). |
| `tray-fake-agent.ps1` | Lab only: the Windows twin of tray-fake-agent.py. |
| `win7-imports.ps1` | Check that the Windows 7, 8 and 8.1 build imports only what Windows 7 SP1 has (PLAN.md "Windows 7, 8 and 8.1 agent"; TODO.md "Windows 7 build"). |
| `linux-desktop.Containerfile` | Lab only: a Linux "PC" for the guides' pictures: systemd as PID 1, a desktop on a virtual screen and a browser for the tray's pages, ready for the real agent packages (server/deploy/lab-linux-tour.py). |
| `systemd-rocky.Containerfile` | A throwaway Rocky Linux 9 "machine" with systemd as PID 1, for the container deployment test (deploy/container-test.sh), like systemd-test.Containerfile for Debian. |
| `systemd-test.Containerfile` | A throwaway Linux "machine" with systemd as PID 1, for testing the one-line install and the agent service without a VM: podman build -f agent/packaging/systemd-test.Containerfile -t mydm/systemd-debian . podman run -d --name mdm-it … |
| `tray-desktop.Containerfile` | Lab only: an Ubuntu 24.04 desktop on a virtual screen (Xvfb) for trying and screenshotting mdm-tray on Linux without a desktop VM. |
| `mdm-agent.wxs` | MSI for the Windows agent, built on Linux with msitools' wixl (build-msi.sh): the server side never needs Windows (AGENTS.md). |
<!-- modules:end -->
