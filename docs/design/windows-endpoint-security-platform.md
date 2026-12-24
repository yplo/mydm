# Windows endpoint security platform (WESP)

Spec and spike, 22 Dec 2026 (asked for by the owner the same day). **Proposal: nothing here is built, and MyDM can't ship it today**, because Microsoft lets only members of its antivirus vendor program use the platform. This document says what the platform could do for the Windows agent, starting with tamper protection, what stands in the way, and what the lab trial showed. Today's protections are in [Windows service hardening](windows-service-hardening.md). The open work items are in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [What it is](#what-it-is)
- [Who may use it](#who-may-use-it)
- [What it would do for MyDM](#what-it-would-do-for-mydm)
- [Tamper protection](#tamper-protection)
- [Lab trial](#lab-trial)
- [Recommendation](#recommendation)
<!-- toc:end -->

## What it is

WESP is a driver that comes with Windows (`wesp.sys`) and a library (`espclient.dll`) through which a normal program can watch and block what happens on the PC: programs starting, files, registry keys, and handles to other processes. A security product then needs no kernel driver of its own. It is in Windows 11 25H2 from build 26200.9818 and 26H2 from build 26300.9818 (October 2026 update). Microsoft [announced it as generally available](https://techcommunity.microsoft.com/blog/windows-itpro-blog/whats-next-windows-endpoint-security-platform/4572663) in November 2026, while the [API overview](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-api-overview) still says preview. Neither page names Windows Server or Windows 10. There are no network events.

## Who may use it

From Microsoft's [developer page](https://learn.microsoft.com/en-us/windows/win32/wesp/windows-endpoint-security-platform-portal) and [requirements](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-requirements), read on 22 Dec 2026:

| Requirement | MyDM today |
| --- | --- |
| Member of the Microsoft Virus Initiative (MVI) | **No.** The [criteria](https://learn.microsoft.com/en-us/defender-xdr/virus-initiative-criteria) ask for a commercially available product that detects and removes malware, a certification by an independent lab within the last 12 months, a known name in the anti-malware industry, and an NDA |
| Signed with Azure Artifact Signing, certificate profile with the program type "Windows endpoint security platform" | No account yet. Artifact Signing itself is open to organizations in Singapore, among other countries, and is already one of the options for signing the agent ([key inventory](key-inventory-and-rotation.md), "Release signing") |
| Microsoft approves the profile and sends the approval to devices in a Code Integrity policy, through Windows Update | Not possible before the two above. Microsoft gives no lead time |
| Main program linked with `/INTEGRITYCHECK`, signature embedded in the file | Easy to do, in a program of its own |

Two consequences follow. A company that builds MyDM itself can't use WESP with its own certificate, since the approval belongs to one signer. And a PC that doesn't get the Windows policy update doesn't know the approval.

Microsoft writes that later updates will open some capabilities without MVI membership. It doesn't say which or when. **That is the change to wait for.**

## What it would do for MyDM

In this order. Every step needs Windows to report that the event can be blocked (`EspGetEventCapabilities`): not every event can.

1. **Tamper protection** (next section).
2. **Holding managed settings live:** refuse writes to the registry values that policies set, instead of putting them back in the next round.
3. **App control:** refuse programs and DLLs by rule. App Control for Business already does this well, also without the agent, so WESP would add little.
4. **Ransomware protection:** see file writes per process without polling.
5. **Security events** for the console. Last, because it brings the most data and privacy questions.

## Tamper protection

**Problem.** A local administrator can take the agent apart today: take ownership of the service, delete its files, end its process. The agent puts back what it can and reports it, and [the guide](../SERVICE-HARDENING.md) says so. A protected process (PPL) was out of reach because it needs an early-launch driver signed by Microsoft. Microsoft says WESP clients can get PPL without one.

**What would be refused**, for everyone except the callers under "Who stays allowed":

| Object | Events | Refused |
| --- | --- | --- |
| `C:\Program Files\MyDM`, the state folder in `%ProgramData%\MyDM` | file create and open for writing, rename and delete, security change | Changing, deleting, taking ownership |
| The service's registry key and the watchdog task's file | registry set, delete, rename, security change; file as above | Changing the start type, path or permissions; removing the task |
| The `mydm-agent.exe` service process | handle create and duplicate | Ending it, writing to its memory, suspending it |

**Who stays allowed:** the agent itself; Windows Installer, but only while the agent has opened an update window for a release whose signature it has checked; Windows' own servicing. A rule must never name a program by its path alone, since an administrator can put another program there.

**How the rules live.** They would be *persisted* rules, which stay in force while the agent isn't running and across restarts. That closes the gap that exists today, and it is also the danger: a faulty rule could make an agent impossible to repair or remove. So:

- Removal by policy, unenroll and self-update delete the rules first and check that they are gone.
- The unenroll and break-glass [offline codes](../OFFLINE-CODES.md) do the same without the server.
- A first version uses rules that end with the agent's connection. Persisted rules come only after the lab has shown that every way out works, safe mode included.
- Rules cover only MyDM's own files, keys and process. They never cover a folder that Windows or another product also uses.

**In policy.** A new setting type, not a new value in `mdm.agent_protection@1`, so that older agents report it `unsupported`, which counts as compliant (AGENTS.md rule 5). It starts with `report_only`. Where Windows is older or refuses the agent, the setting reports `unsupported` with the reason, and today's protections stay as they are.

**Where it runs.** In a small program of its own beside the agent, because the approval is tied to one signed program and the platform has its own start-up check. The agent must work the same when that program is missing. `espclient.dll` is loaded at run time, never linked, or the agent would no longer start on older Windows.

**What it still wouldn't stop:** someone who starts the PC from other media, turns Secure Boot off, or reinstalls Windows. Disk encryption and the console's list of silent devices cover those.

## Lab trial

A throwaway copy of the Windows 11 VM `mdm-win11-av` (`tmp-wesp-trial`): `server/deploy/lab-win-wesp-test.py`, which runs `agent/spikes/wesp/probe.ps1` as an administrator and as SYSTEM. The probe lists the clients, tries to register and connect, asks what each event allows, and unregisters. It makes no rule.

Run on 22 Dec 2026 on Windows 11 25H2, build 26200.9974, with Windows' protections as installed and test signing off:

| Step | As administrator | As SYSTEM, like the agent's service |
| --- | --- | --- |
| List registered and connected clients | Works, none there | Works, none there |
| Register as a client | Refused, access denied (`0x80070005`) | Refused, access denied (`0x80070005`) |
| Connect (as a client that isn't registered) | Refused, access denied | Refused, access denied |

This agrees with Microsoft's rule: SYSTEM rights are not enough without the approved signature. Listing the clients works for anyone with administrator rights, so the agent could show in the inventory which security products use WESP on a PC. That needs the published header too.

**Not run: whether the rules under "Tamper protection" really block.** Microsoft describes a [test mode](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-debug-process-tagging) for isolated machines (test signing on, Secure Boot and memory integrity off), and the owner approved it for the throwaway copy. It was not turned on, because a blocking test needs declarations that Microsoft hasn't published. The table under "Tamper protection" is therefore a plan, not a finding.

**Missing developer files.** Microsoft's page points to the latest Windows SDK, but the SDK's NuGet packages 10.0.28000.3231 and 10.0.26100.9457 contain no `espclient.h` or `espclient.lib` (their file lists checked on 22 Dec 2026). The probe's declarations follow [published research](https://github.com/marcosd4h/wesp-research) on the library; no code was taken from it, since it names no licence. Never ship code on declarations Microsoft hasn't published.

## Recommendation

1. **Don't build on WESP now.** Without MVI membership there is no way to ship it, and becoming an anti-malware vendor isn't MyDM's goal.
2. **Sign the agent first** with Azure Artifact Signing. It is needed anyway, and it is the same service WESP asks for.
3. **Look again when Microsoft opens capabilities without MVI**, or puts `espclient.h` in the SDK: check the developer page at each release.
4. **Until then**, tamper protection stays as it is: put back, report, and show devices that went silent.
