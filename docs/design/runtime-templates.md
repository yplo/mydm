# Runtime templates (Visual C++, .NET)

Asked for by the owner on 12 Dec 2026: templates that deploy the latest Visual C++ runtime and the latest .NET on every supported platform, with the older version where Windows 7 needs one. Built on `feature/runtime-templates`. The user's side is in [App store management](../APP-STORE.md#runtime-templates-visual-c-and-net).

<!-- toc:begin -->
**Contents**

- [Why runtimes are not ordinary template apps](#why-runtimes-are-not-ordinary-template-apps)
- [Setting type `desktop.runtime@1`](#setting-type-desktopruntime1)
- [Several lines of one package](#several-lines-of-one-package)
- [Templates](#templates)
- [Linux](#linux)
- [Left for later](#left-for-later)
<!-- toc:end -->

## Why runtimes are not ordinary template apps

[Application templates](application-templates-pre-approved-app-bundles.md) offer apps in the App Store, and people install what they need. A runtime is different in three ways:

- **Nobody asks for it.** Programs need it, so it is installed on every device of the group.
- **The right version depends on the release.** The newest Visual C++ runs on Windows 10 1607 and later; Windows 7 stops at 14.44. One group often holds both.
- **Others install it too.** A program's setup, Visual Studio or Windows itself may bring a newer copy. Going back to the tracked version would break that program, so a newer copy is always enough, and nothing is ever removed.

## Setting type `desktop.runtime@1`

Windows and Linux (`schema/settings/desktop.runtime@1.schema.json`). It is a new type rather than new fields of `desktop.applications@1`, because an agent that ignored the release limits would install the wrong version; an older agent reports an unknown type `unsupported`, which counts as compliant (AGENTS.md rule 5).

| Field | Meaning |
| --- | --- |
| `runtime` | `vcredist`, `dotnet`, `dotnet_desktop`, `aspnetcore`, `dotnet_framework`, `package` (any other package, such as Docker: [Container hosts](container-hosts-and-build-runners.md)). A later value is reported `unsupported` |
| `arch` | The runtime's own processor: `x64`, `x86`, `arm64` |
| `release` | .NET Framework only: the smallest `Release` number that counts |
| `pc_architectures` | The devices it is for, by their own processor, exactly. `mdm.architectures` says what *can* run a package; this says who gets it |
| `os` | Releases it is for: `id` (`windows`, or the os-release `ID`), `min_version`, `max_version` (Windows build or `VERSION_ID`, both included), `role` (`client`, `server`) |
| `format`, `version`, `install_args`, `mdm` … | The package, as in `desktop.applications@1`, so rollouts, pins and trial stages treat it like any tracked app |

The rules are in `mdm_core::runtimes`, the detection in `agent/mdm-agent/src/runtimes.rs`, the decision in `plugins/runtimes.rs`:

```mermaid
flowchart TD
  A[Round] --> B{Release and processor named?}
  B -- no --> U[unsupported, with the reason]
  B -- yes --> C{Equal or newer installed?}
  C -- yes --> K[compliant, nothing done]
  C -- no --> R{Waiting for a restart?}
  R -- yes --> P[pending]
  R -- no --> D{Package downloaded?}
  D -- no --> P
  D -- yes --> H{Older copy, and the schedule or plan holds updates?}
  H -- yes --> P
  H -- no --> I[Install, look again]
  I -- enough --> K
  I -- restart asked for --> P
  I -- not found --> F[failed]
```

A package for another release is not downloaded either (`content.rs`).

**Detection on Windows** reads the keys Microsoft's installers keep for this, never the names in Installed apps, which change between versions:

| Runtime | Registry (64-bit and 32-bit view) |
| --- | --- |
| Visual C++ | `Microsoft\VisualStudio\14.0\VC\Runtimes\<arch>`: `Installed` = 1, `Version` |
| .NET, ASP.NET Core | `dotnet\Setup\InstalledVersions\<arch>\sharedfx\<framework>`: each value's name is a version. Only the same major counts; previews don't |
| .NET Framework | `Microsoft\NET Framework Setup\NDP\v4\Full`: `Release`, at least the setting's |

.NET's installers are listed as `10.0.16.50000` while the runtime is `10.0.16`, so only three parts are compared. On Linux the package itself is looked up, as for `desktop.applications@1`.

## Several lines of one package

`app_sources` allowed one row per feed and package. Two things need more: the last Visual C++ for older Windows comes from the same winget package as the newest, and one .NET package ID holds the x64, x86 and arm64 installers. `app_sources.variant` (migration `20261212000300`) names the line and is part of the unique key; the empty variant is the package as before, and the package browser, App Store requests and installed-app links look only at that one.

`prefs.version_below` is the line's ceiling: staging never takes in a version from that one on. Changing it doesn't withdraw versions already recorded.

## Templates

`runtimes` on a template app (`app_template_format` 1, additive) lists its packages: key, name, source (`winget`, `chocolatey`, `apt`, `dnf`), package, feed presets, variant, `prefs` and the runtime with its releases. `offer_approved` installs these with `desktop.runtime@1` in the template's policy instead of offering them. A Linux package always names its feed presets, because the same package name in another distribution's repository is another build; a missing feed is named in the preview.

| Template | Newest | Older releases |
| --- | --- | --- |
| `vcredist` | Visual C++ v14, x64 and x86, from Windows 10 1607 and Server 2016 (build 14393) | 14.44 on builds 7601 to 14392 (Windows 7 SP1, 8, 8.1, Server 2008 R2 to 2012 R2) |
| `dotnet` | .NET desktop runtime 10 and 11 for the PC's own processor; `dotnet-runtime` 10 and 11 on Linux | .NET 6 on Windows 7 SP1 and 8.1; .NET 10 also on Server 2012 and 2012 R2 |
| `dotnet` (.NET Framework) | 4.8.1 on Windows 10 20H2 to 22H2, Windows 11 21H2 and Server 2022 | 4.8 on Windows 7 SP1, 8.1, Windows 10 1607 to 2004, Server 2008 R2 to 2019. Windows 11 22H2 and Server 2025 have 4.8.1 built in |
| `aspnetcore` | ASP.NET Core 10 and 11 | ASP.NET Core 6 on Windows 7 SP1 and 8.1 |

Versions and their support were checked on 12 Dec 2026. That 14.44 is the last Visual C++ for Windows before 10 1607 is taken from 14.50 raising the minimum. The x64 Visual C++ package also installs the Arm64 runtime on Arm64 PCs, so Arm64 needs no entry of its own.

.NET 6 on Windows 7 SP1 and 8.1 needs the Visual C++ runtime and the Windows update KB3063858 ([Microsoft](https://learn.microsoft.com/dotnet/core/install/windows)). The first comes from the `vcredist` template; the second from Windows Update.

`Install-DotNetFramework` in Chocolatey scripts (`netfx-4.8`) is read like a download installer with fixed switches (`mdm_feeds::choco`). A dependency on a Windows update (`KB…`) is listed with what is left out instead of holding the version in review.

## Linux

| Release | .NET 10 | .NET 11 | From |
| --- | :-: | :-: | --- |
| Ubuntu 24.04, 26.04 | ✓ | — | Ubuntu's own archive |
| Rocky, AlmaLinux, RHEL 8 and 9 | ✓ | ✓ | Rocky AppStream |

x64 only. The device's own repositories supply the packages a runtime depends on. Not covered: Debian (only Microsoft's repository has .NET there, and its dependencies would have to come with it), Rocky 10 (no feed preset yet) and Fedora.

## Left for later

- A new major (.NET 12) is a change of the template files in a MyDM release; what groups already have stays.
- Debian, once the dependency work (`feature/app-dependencies`) ships package sets; Rocky 10 and Debian 13 feed presets.
- Lab runs on the Windows 7, 8.1 and 11 VMs and an Ubuntu VM.
