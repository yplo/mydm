# Chosen apps as administrator without a prompt

**Status: approved by the owner on 30 Dec 2026 (risk accepted); being built on `feature/app-elevation` (contract §87): setting, server checks and the agent's checks, redirect, launcher and start are written and tested on the PC; console, guide, lab run with the real tools and the owner's security review left.** Asked for by the owner (29 Dec 2026: "for apps like gpu-z, cpu-z, hwmonitor, add auto-admin elevation for standard user (so user does not need to see uac prompt)" and "make it configurable"). Security path: it gives administrator rights to people who are not administrators.

<!-- toc:begin -->
**Contents**

- [In short](#in-short)
- [What MyDM has already](#what-mydm-has-already)
- [How it works](#how-it-works)
- [How a program is recognised](#how-a-program-is-recognised)
- [What the program gets](#what-the-program-gets)
- [What it doesn't protect against](#what-it-doesnt-protect-against)
- [Kernel drivers of hardware tools](#kernel-drivers-of-hardware-tools)
- [Which apps are refused](#which-apps-are-refused)
- [In the console](#in-the-console)
- [Updates, audit, older agents](#updates-audit-older-agents)
- [Tried on Windows 11](#tried-on-windows-11)
- [Build steps](#build-steps)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## In short

- An admin switches it on **for one app in one policy**. It is off by default, and User Account Control (UAC) stays on for everything else.
- The person starts the app from the Start menu as always. The agent checks the file and starts it with administrator rights on their desktop. They stay a standard user.
- Only apps that **MyDM installed from an approved package** qualify, and only while their files are exactly the ones that were installed.
- **The main risk can't be removed:** an app with administrator rights and a Save or Open window can be used to replace system files. Someone who tries can become administrator of that PC. Switch it on only for people you would trust with that.

## What MyDM has already

| Feature | What it does | Why it isn't enough |
| --- | --- | --- |
| [Temporary admin rights](temporary-admin-rights.md) (`desktop.temporary_admin@1`) | Makes a **person** administrator for a while, after a request | Covers every program during that time, and they still answer a prompt |
| Its Ask IT tile in Windows' prompt | The agent starts one approved program with administrator rights | The person must be in the Administrators group for that moment; every use starts with the prompt |
| [App control](application-allow-and-block-lists-app-control.md) and [install traces](app-provenance-tracing.md) | Know which files belong to an approved app, by path and SHA-256 | Decide whether a program may run, not with which rights |

The new part reuses the start code of the tile (`agent/mdm-agent/src/elevate.rs`), the recorded files of an app (`app_files.rs`) and the check that only administrators can change a file and every folder above it (`uninstall_guard.rs`).

## How it works

```mermaid
sequenceDiagram
  participant P as Person
  participant L as MyDM launcher (no rights)
  participant A as MyDM agent (SYSTEM)
  participant W as The app
  P->>L: opens CPU-Z in the Start menu
  L->>A: asks for this program, over the local socket
  A->>A: checks policy, person, files and folders
  alt everything matches
    A->>W: starts it on the person's desktop with administrator rights
    A->>A: writes the start down for the audit log
  else something differs
    A-->>L: refused, with the reason
    L->>P: Windows' usual prompt
  end
```

**Starting it as usual.** The agent sets a redirect in Windows (Image File Execution Options, limited to the program's full path), so opening the program starts MyDM's small launcher instead. It works from the Start menu, shortcuts and Explorer. The redirect is only for convenience: it grants nothing, and a copy of the program elsewhere isn't affected. The App Store and the MyDM window get an **Open** button that asks the agent directly.

**Who asks** comes from the socket connection, never from the request. The request names the program and nothing else. Only the person signed in to that desktop session counts.

## How a program is recognised

All of these must hold at every start. If one doesn't, Windows' normal prompt appears and the reason is reported.

1. The signed policy on the device switches it on for this app and names the program file.
2. MyDM installed the app for everyone, from a version approved in the catalog.
3. The program's path and SHA-256 are the ones recorded right after that install. **Every other program and library in the app's folder matches too**, so an added DLL stops it.
4. The program has a valid signature from the publisher and product shown to the admin when they switched it on. An unsigned program can't be switched on.
5. Only administrators can change the file, its folder and every folder above.

A renamed copy, a file swapped later, a portable copy in Downloads and an app installed for one person all fail.

A signature alone isn't enough. In April 2026 CPUID's download links were hijacked for some hours: the packages held the real, signed program beside a malicious `CRYPTBASE.dll` ([SecurityWeek](https://www.securityweek.com/cpuid-hacked-to-serve-trojanized-cpu-z-and-hwmonitor-downloads/amp/), [BleepingComputer](https://www.bleepingcomputer.com/news/security/supply-chain-attack-at-cpuid-pushes-malware-with-cpu-z-hwmonitor/amp/)).

## What the program gets

- **The person's own account**, with a temporary administrator token for this one program. Nobody is added to the Administrators group, no password is used, and it never runs as SYSTEM. The app keeps the person's own settings.
- **Fewer privileges.** Debugging other programs, taking ownership, backup and restore, and acting as other accounts are taken out of the token; loading a driver stays, since these tools need it. This limits accidents and simple attacks. It doesn't stop a determined person, since the Administrators group is enough to get the rest back.
- **No other programs.** The app can't start child programs, so a file window can't open a command prompt with administrator rights. Apps that need helper programs don't work with this option in the first version.
- **No arguments.** What the person or a shortcut adds to the command line is left out.
- **A clean environment.** Only the computer's own variables and the profile folders are passed on. A person's own `PATH` or .NET profiler variables could otherwise load their DLL into the program.

A separate hidden account, as Microsoft's Endpoint Privilege Management uses by default ([Microsoft](https://learn.microsoft.com/en-us/intune/epm/create-elevation-rules)), would also keep the person's registry and profile away from the program. It needs one more administrator account on every PC. I left it out of the first version; it can be added later without a change for admins.

## What it doesn't protect against

| Way in | With this design |
| --- | --- |
| Save and Open windows | **Stays open.** They can copy, rename and replace files anywhere, including in Windows' folders. CPU-Z, GPU-Z and HWMonitor can all save reports or pictures |
| Starting other programs | Blocked for direct children. A program can still ask Windows to start something through a service or scheduled task |
| DLLs beside the program | Blocked: the folder is checked at every start |
| DLLs and plug-ins from the person's profile or registry | **Stays open** for apps that load any. Such apps are refused where known, otherwise the console warns |
| Other programs of the same person steering the window | Windows blocks input from normal programs to elevated ones |
| A flaw in the program or its driver | **Stays open.** See the next part |

## Kernel drivers of hardware tools

CPU-Z, GPU-Z and HWMonitor read sensors through their own kernel driver, and loading it is why they need administrator rights. A driver with a flaw gives control of the whole PC, whoever loaded it.

- **It has happened:** CPU-Z's driver had two such flaws ([CVE-2017-15302](https://nvd.nist.gov/vuln/detail/CVE-2017-15302), [CVE-2017-15303](https://nvd.nist.gov/vuln/detail/CVE-2017-15303)), fixed since.
- **Windows' vulnerable driver blocklist** is on by default since Windows 11 2022 ([Microsoft](https://support.microsoft.com/en-us/kb/5020779)). The copy on a Windows 11 PC dated 11 Nov 2026 names `cpuz.sys`, `WinRing0.sys` and HWiNFO's drivers, which I read as the old versions. It doesn't name GPU-Z's. An old version of a tool may therefore start without sensor values; this feature never switches the blocklist or memory integrity off.
- **MyDM's own driver blocks** don't affect these drivers: they are about hardware drivers from Windows Update. App control leaves kernel drivers allowed.
- **What the design does:** the console says that the app loads a driver, asks to keep it updated, and warns for devices where the blocklist is off.

## Which apps are refused

The server refuses them when the policy is published, and the agent refuses them again.

| Refused | Why |
| --- | --- |
| Command prompts, PowerShell, terminals, script hosts, Python and other interpreters | They run anything |
| Installers, `msiexec`, package managers, updaters | They install anything |
| Browsers, mail and chat apps | They open content from the internet |
| File managers, archive programs, editors and development tools | They change any file or start programs |
| Registry Editor, Task Manager, management consoles and Windows' own programs | They are administration tools |
| Remote control tools | They pass the rights on to someone else |
| Unsigned programs and apps not installed by MyDM for everyone | They can't be recognised safely |

Everything else can be switched on after a warning that names the risk of file windows. A list can never be complete, so the warning shows for every app.

## In the console

In a policy, a Windows app's row gets one more choice below its version choices (agreed with the branch `feature/app-version-choices`):

- **Administrator rights: Ask as usual** (default)
- **Administrator rights: Start without asking**

Switching it on opens a dialog with the program file, publisher and product, the warning, and a required reason. The row then carries a shield. The dialogs that change several apps at once leave it out on purpose.

- **Rights:** a new permission `policy.app_elevation`, held by Owner and Admin. Someone without it can still edit and publish the policy as long as this part stays the same.
- **Setting:** a new type `windows.app_elevation@1` that names the app, its program files, publisher and product. Removing the app from the policy removes it too.
- **`mydmctl`** can show it, and set it with the same permission and a reason.

## Updates, audit, older agents

- **App updates:** a new version keeps the rights when MyDM installed it, it was approved, and publisher and product are unchanged. A version approved without quarantine keeps them only after an admin confirms it. An app that updated itself loses them until MyDM installs that version.
- **Audit log:** who switched it on or off and why; every start with device, person, app, version, SHA-256 and time; every refusal with its reason. Starts made offline are sent later.
- **Offline:** works, since the policy is signed and the files are on the device.
- **Older agents** report the setting as unsupported. That counts as compliant, and people see Windows' prompt as before.
- **Removing it** (policy, app or unenrollment) takes the redirect away. A program that is already running keeps its rights until it is closed.
- **Windows 10 and 11:** as described. **Windows 7 to 8.1:** the block on child programs doesn't exist there and needs another method (a job object). I suggest leaving these out of the first version.
- **Security products** watch the redirect setting, because malware uses it too. Some may report it.

## Tried on Windows 11

On 29 Dec 2026, on the lab VM `mdm-win11` (Windows 11 25H2, build 26200), with small test programs and a local standard user signed in on the screen (`agent/spikes/app-elevation/`):

| Question | Result |
| --- | --- |
| Can SYSTEM start a program as the person with administrator rights, without adding them to a group? | **Yes.** The program could write to `C:\Windows`, showed its window on their desktop and used their profile and registry. The Administrators group was the same before and after |
| Can privileges be taken out? | **Yes.** Only loading drivers and passing through folders were left. It was still an administrator and could still write to `C:\Windows` |
| Can child programs be blocked? | **Yes.** Starting one failed |
| Does the redirect avoid the prompt? | **Yes.** Without it Windows showed its prompt; with it the launcher started without rights and without a prompt |
| Is a copy in another folder affected? | **No.** It got the usual prompt |
| Can the agent start the real program while the redirect is on? | **Yes**, by starting it the way a debugger does and letting go at once |

**Not tried yet:** CPU-Z, GPU-Z and HWMonitor themselves and their drivers; domain and Microsoft Entra ID accounts, which sign in another way and may need the network or not work; Windows 10; Windows' new administrator protection; other antivirus products than Defender, which reported nothing.

## Build steps

1. Setting type, contract section, server checks, permission and audit, with tests.
2. Agent: first a trial with domain and Entra ID accounts, then checks, start, redirect and launcher; lab run on Windows 10 and 11 with the real tools, an older agent, and attempts to get around each check.
3. Console choice and warning, after `feature/app-version-choices` is merged; guide with pictures.
4. Security review by the owner before merging.

## Decisions for the owner

1. **Build it as described**, knowing that a determined person can become administrator through a file window?
2. Is **Windows 10 and 11 only** right for the first version?
