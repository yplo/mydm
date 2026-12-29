# Windows app packages (MSIX)

**Status:** spec of 27 Dec 2026, waiting for the owner's approval. Built on the branch `feature/msix-apps` along with it; not run on a Windows PC yet. Contract [§75](../contracts/v1.md) (proposed). Security path: it decides which programs get installed on Windows, so the owner reviews it before it is merged.

It covers "MSIX" wherever [App lifecycle and internal app store](app-lifecycle-and-internal-app-store.md) names it as a package format.

<!-- toc:begin -->
**Contents**

- [Goal](#goal)
- [Setting `windows.msix_app@1`](#setting-windowsmsix_app1)
- [What the server checks](#what-the-server-checks)
- [Reading winget (staging)](#reading-winget-staging)
- [Framework packages](#framework-packages)
- [On the device](#on-the-device)
  - [Removing](#removing)
- [App control and origin](#app-control-and-origin)
- [Older agents and servers](#older-agents-and-servers)
- [Not covered](#not-covered)
- [Tests](#tests)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## Goal

An app that comes as an MSIX or APPX package or bundle can be tracked, approved and installed like any other app. Before this, winget versions with the installer types `msix` and `appx` stopped in **needs review**, and an uploaded package was refused.

## Setting `windows.msix_app@1`

One setting per app. A new type, not a new format of `desktop.applications@1`, so older agents report it `unsupported` and stay compliant.

| Field | Meaning |
| --- | --- |
| `name`, `version` | Required. The version is that of the package or bundle: four numbers |
| `action` | `install` (default) or `remove` |
| `kind` | Required: `package` or `bundle` |
| `package_family_name` | Required: how Windows names the app (`Name_PublisherId`). It never changes for a setting |
| `min_windows` | The oldest Windows the package runs on |
| `needs` | At most 32 `{package_family_name, min_version}`: framework packages it depends on |
| `publisher`, `uninstall_on_removal`, `mdm` | As in `desktop.applications@1` |

The server reads all of it from the package.

## What the server checks

Crate `mdm-pkginfo` (`msix.rs`) reads the package in Rust; nothing from it runs. `mdm_codesign::appx` reads the signature. A package is refused unless all of this holds:

- It is signed, and the signature over the package's digests is valid for the certificate in it (SHA-256; RSA or ECDSA P-256).
- The signed digest of `AppxBlockMap.xml` matches the file, and the manifest matches its hashes in that block map. So the manifest the server reads is the one the publisher signed.
- The certificate's subject is the manifest's `Publisher`, and the certificate is for code signing.
- The manifest is for PCs. Resource packages and optional packages are refused.
- It stays within the limits: 100,000 files, a manifest of 4 MB, a block map of 16 MB, a signature of 1 MB. XML with a document type is refused.

**Left to Windows, which checks it at each install:** whether the device trusts the certificate, whether it was revoked, the time stamp, and the hash of every other file. The console shows who signed a package. It can't promise that devices trust them.

In a bundle, the names, needs and oldest Windows come from one of the packages inside. The server uses them to show the app and to explain problems early; Windows decides.

## Reading winget (staging)

- The installer types `msix` and `appx` convert when the manifest names a direct file for the processor. An MSI, EXE or portable program of the same version goes first.
- Staging reads the downloaded file and fills in the setting. If winget's `PackageFamilyName` differs from the package's, the version waits in review.
- A new version with another family name or another signer waits in review, also with automatic approval.
- Versions that waited because of the installer type are read once more after the update of the server. They stay in review until somebody approves them.

## Framework packages

An app often needs framework packages such as `Microsoft.VCLibs.140.00.UWPDesktop`. They aren't apps: publishing one as an app is refused. They are approved as versions of their own and reach the device as components of the app ([App dependencies](app-dependencies.md)). A device takes a framework from Windows where it is new enough, else from the app's components. It names the one that is missing.

## On the device

`agent/mdm-agent/src/plugins/msix_apps.rs`, for Windows 10 version 1809 (build 17763) and later. Older Windows reports the setting `unsupported`.

```mermaid
flowchart TD
  Q[Ask Windows for its copies of the app] --> H{This version or newer there?}
  H -- yes --> C[Compliant, nothing changes]
  H -- no --> G{Update schedule, prompts and install plan}
  G -- not now --> P[Pending]
  G -- go --> N{Framework packages there or sent along?}
  N -- no --> F[Failed, names the package]
  N -- yes --> I[Windows installs it for everyone]
  I --> K{Listed afterwards?}
  K -- yes --> A[Applied]
  K -- no --> E[Failed, with Windows' reason]
```

- **For everyone:** the package is provisioned (`Add-AppxProvisionedPackage -Online -SkipLicense`). People get the app when they next sign in. Someone who has it already gets the update the same way.
- **No shell injection:** the agent starts PowerShell with an encoded script. Family names are checked against a fixed pattern, and paths are quoted. The scripts use cmdlets only, so they also run where App Control limits PowerShell.
- **Only upwards:** a newer copy stays, for example of an app that updated itself.
- **Removed apps:** Windows remembers apps that somebody removed for everyone and doesn't give them to new people. The agent takes the app off that list before it installs.
- **What failed:** an untrusted certificate, a missing package, a policy against apps from elsewhere, a full disk and similar reasons are given in plain words with Windows' code.

### Removing

The agent marks what it installed under `HKLM\SOFTWARE\MyDM\MsixApps`. The mark is written before the install and taken back when nothing came of it. An app that was on the PC before is updated but never marked.

- Dropping the setting with **Uninstall when this setting is removed**, or `action: remove`, takes a marked app away for everyone. Windows closes it.
- `action: remove` on an app MyDM didn't install fails and points to `windows.remove_apps@1`, which removes any app.

## App control and origin

- The agent records the app's origin with the format `msix` and its family name.
- App control doesn't learn the programs of an MSIX app from its folder yet. On an enforced allow list, allow the publisher with a signer rule.

## Older agents and servers

An older agent reports the setting `unsupported`, which counts as compliant. An older server doesn't know the type and refuses to publish it. There is no migration.

## Not covered

- Offering MSIX apps in the App Store, and upgrading only where installed: they are installed by policy only.
- Installing for one person, optional packages, `.appinstaller` files and encrypted packages (`.eappx`).
- The app's own icon from the package: the feed's icon or the one for its category is shown.
- MyDM doesn't sign unsigned packages. The publisher name in the manifest would have to change with it.

## Tests

- `mdm-pkginfo` and `mdm-codesign`: small packages built and signed in the test, changed manifests, wrong publishers, limits.
- `mdm-feeds`, `mdm-staging`, `mdm-api`: winget conversion, the setting made from a file, refusals at publish.
- `mdm-agent`: install, update, no downgrade, removal, an app that was there before, an untrusted certificate, frameworks, old Windows, all with a fake Windows.
- `server/deploy/lab-win-msix-test.py` on the Windows 11 VM: written, not run.

## Decisions for the owner

1. Is it right that an unsigned package is refused rather than signed by MyDM? Recommended: yes.
2. May the server accept a signed package whose certificate no device trusts, with a note? Recommended: yes, since an organization's own certificate looks the same to the server.
3. Should an app that was there before stay when the setting goes? Recommended: yes, as built.
