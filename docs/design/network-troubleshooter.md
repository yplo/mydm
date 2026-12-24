# Network troubleshooter on the device

Spec, 21 Dec 2026, asked for by the owner ("Add an agent based network troubleshooter that can flexibility unharden to regain network connectivity and assist diagnostics"). **Approved by the owner on 21 Dec 2026 ("Approve all"), with the recommended defaults; built on branch `feature/untrusted-template`.** It builds on [Keeping devices able to reach MyDM](server-access-policy.md), [Policy stacking and exceptions](policy-stacking.md) and [Offline codes](../OFFLINE-CODES.md).

<!-- toc:begin -->
**Contents**

- [Why](#why)
- [When it runs](#when-it-runs)
- [Diagnostics](#diagnostics)
- [Recovery ladder](#recovery-ladder)
- [The setting `mdm.network_recovery@1`](#the-setting-mdmnetwork_recovery1)
- [What people see](#what-people-see)
- [Reports and audit](#reports-and-audit)
- [Security](#security)
- [Older agents and servers](#older-agents-and-servers)
- [Build steps and exit tests](#build-steps-and-exit-tests)
- [Decisions (recommended in bold)](#decisions-recommended-in-bold)
<!-- toc:end -->

## Why

The MyDM connection policy keeps the way to MyDM open against MyDM's own settings. A device can still lose MyDM for reasons no rule foresaw: a hardening value that breaks name resolution or TLS, a wrong proxy, a captive portal, a VPN in lockdown, a route, a clock that is far off. Today the person sees "not syncing" and the helpdesk has nothing to go on. The troubleshooter finds out why on the device, and when allowed, relaxes MyDM's own settings step by step until MyDM answers again, then hands the decision back to the server.

## When it runs

- **By itself**, when the agent hasn't reached MyDM for `after_minutes` (default 60) while the device has a network link.
- **On request:** the tray's **Troubleshoot connection…**, the Android status screen's button, `mydm-agent netcheck [--recover]`, and a signed `network_check` command when MyDM can still reach the device some other way (MQTT up, HTTPS down). Whoever starts it, the ladder runs only while the agent itself can't open a connection to MyDM (`netcheck::reachable`, checked first and after each step); while MyDM answers, a run only diagnoses, so a person at the device can never use it to relax the hardening (owner, 23 Dec 2026: "Only if the mydm is unreachable via network").
- **With an offline code** (contract §27): the new action `network_recovery` lets the helpdesk start the whole ladder, including the steps that are off by default, from a phone call.
- At most once every `min_interval_minutes` (default 30) by itself; a person's or helpdesk's request always runs.

## Diagnostics

Each check is recorded with what it found, how long it took and a plain-language result. They run in order and stop being useful once one fails, but all run so the report is complete:

1. **Link and address:** interfaces up, IP addresses, default gateway, IPv6 router.
2. **Gateway:** the gateway answers (ARP or neighbour entry, ping where allowed).
3. **Name resolution:** each MyDM name through the system resolver, and directly to the configured DNS servers. Differences point at a hosts entry, a filtering resolver or Private DNS.
4. **Route:** which interface and gateway MyDM's addresses take, and whether a VPN captures them.
5. **Connection:** TCP to each endpoint and port, from the agent's own process (so a per-program firewall rule shows).
6. **Proxy:** the system and MyDM proxy settings, a PAC file's answer for MyDM's address, and a direct attempt.
7. **TLS:** the handshake with MyDM's pinned roots: wrong certificate (inspection proxy), expired, or the clock (`clock.rs`; a far-off clock triggers signed time first).
8. **Captive portal:** the platform's own check (Windows NCSI, NetworkManager connectivity, Android's validated network).
9. **Firewall:** which rules would drop MyDM's traffic, named by the MyDM setting that wrote them, or "not MyDM's" with the product found in the `security_tools` inventory.
10. **Other ways in:** the branch edges, the reverse proxy on 443, the MQTT broker.

## Recovery ladder

Only **MyDM's own settings** are ever relaxed: what the agent applied from the signed policy, through each plugin's existing undo. Nothing an admin or another product set on the device is touched. Steps go from narrow to broad. After each step the agent tries MyDM again, and stops at the first that works:

| Step | What it relaxes | On by default |
| --- | --- | --- |
| 1. Reapply | Applies `mdm.server_access@1` again, fills its dynamic addresses, falls back to the pinned and last-known addresses, tries the other endpoints (edges, 443) | Yes |
| 2. Clock | Signed time and the clock fix (contract §33) | Yes |
| 3. Proxy | Tries without the MyDM proxy setting, then with the system's | Yes |
| 4. Name resolution | Undoes MyDM's hosts entries, DNS and Private DNS settings | Yes |
| 5. Routes and VPN | Undoes MyDM's routes and takes an always-on VPN out of lockdown for the agent | Yes |
| 6. Firewall | Undoes MyDM's firewall settings (outbound first, then all), Windows firewall group policy values from the hardening templates included | Yes |
| 7. Network hardening | Undoes the other network values of the hardening templates (SMB, name resolution, TLS and cipher policy, IPv6 off) | Yes |

- **Every relaxation is temporary.** It lasts until the device has synced and taken the server's answer, or at most `max_relax_minutes` (default 120). Then the agent applies the held policy again in full, even without contact, so blocking MyDM never leaves a device relaxed for good.
- **When contact is back**, the agent reports what it found and what it relaxed, then applies the current policy. If the same step is needed again within a day, it doesn't repeat the cycle: it keeps that step relaxed until the server answers, and the console says so.
- The admin's fix is usually an exception on the stacked policy (policy stacking) or a change to the MyDM connection settings. The device report links to them.

## The setting `mdm.network_recovery@1`

A new setting type (older agents: `unsupported`). Fields: `enabled` (default true), `after_minutes`, `min_interval_minutes`, `max_relax_minutes`, `steps` (which of the ladder may run by itself; every step is on by default, owner 21 Dec 2026: "Make the agent unhardening parts optional, but default to on"; an admin turns single steps, or the whole ladder with `enabled`, off), `ask_person` (before a step that relaxes the firewall, the person is asked in the tray; default true where someone is signed in), `offline_code_steps` (the steps an offline code may run; default all). It goes in the four default policies, with the defaults. The untrusted device template carries it with the same defaults; an exception turns steps off.

## What people see

- **Tray and Android:** **Troubleshoot connection…** shows the checks as a list with ticks and crosses, in plain words ("Your network blocks the connection to IT. Ask the network owner, or call the helpdesk"), the helpdesk details, and a button to copy or save the report for the helpdesk. Translated like every other text.
- **Console:** the device page gets a **Connection** section: the last reports, which step brought it back, what was relaxed and for how long, with links to the setting or policy behind each relaxed value. A fleet list **Devices that needed recovery** shows the most common causes.
- **CLI:** `mydm-agent netcheck` prints the report; `mydmctl devices netcheck <id>` shows the server's copy and sends `network_check`.

## Reports and audit

- The agent keeps the last 10 reports locally (`state::log_dir`, `RotatingLog`) and sends them with the next sync (`POST /device/v1/network-reports`, deferrable, ingest queue). The server stores them (`device_network_reports`, insert-only, pruned by the history rules), and audits every relaxation as `device.network_relaxed` with the step and the settings.
- Reports hold no traffic, no passwords, no proxy credentials and no Wi-Fi keys. Addresses and names of the device's own network are kept, and are stripped on personal (BYOD) phones like other network data (`mdm_core::android_privacy`).

## Security

Relaxing by itself is what an attacker who can block MyDM would want. That's why the design has these limits:

- Only MyDM's own settings, only through their undo. Every step can be turned off per policy; the broad steps (firewall, network hardening) are on by default but ask the person first where someone is signed in.
- Every relaxation ends by itself after `max_relax_minutes`, and the policy comes back in full even without contact.
- When no step brings MyDM back (the server is down, or something MyDM doesn't control blocks it), the run puts everything back at once rather than leaving the device relaxed (`netcheck::run`).
- Inbound access is never opened. Step 6 removes MyDM's firewall settings but never adds an allow rule other than the MyDM connection's own outbound ones.
- The offline code action needs a code made by an admin with the vault permission, like the other offline codes, and is audited.
- Counted in the device's compliance: a device that is relaxed reports so, and compliance actions (contract §30) can quarantine it on the network until it is whole again.
- This is a security path and needs the owner's review before merging.

## Older agents and servers

New setting type, new command, new offline code action and new device route, all additive: older agents report the type `unsupported` and refuse the command as unknown (acked `unsupported`). An older server answers `404` to the report route, and the agent keeps the reports locally and shows them in the tray.

## Build steps and exit tests

1. `mdm_core::netcheck`: check results, the ladder and its rules (what may run, when it ends), and the report wire types, with vectors for the Java twin `core/NetCheck`.
2. Agent checks per platform, the ladder through the plugins' undo, the timer, tray and Android screens, `mydm-agent netcheck`.
3. Server: report route, table (migration), console Connection section and fleet list, `network_check` command, offline code action, `mydmctl`.
4. Lab: on each of the Windows 11 VM, an Ubuntu VM, FreeBSD and the emulator, break the connection in turn with a firewall setting, a hosts entry, a proxy, a wrong clock, a VPN in lockdown, and an outside firewall rule. Check that the right check names the cause, the right step brings MyDM back, and the policy is whole again after the sync and after `max_relax_minutes` without contact.
5. Guide (`docs/NETWORK-TROUBLESHOOTER.md` with screenshots), `docs/OFFLINE-CODES.md`, `docs/os-support.json`, `docs/UPGRADING.md`.

## Decisions (recommended in bold)

1. Steps that run by themselves: **every step, each one optional in the setting** (owner, 21 Dec 2026).
2. Before a firewall step: **ask the person in the tray where someone is signed in** / never ask.
3. Longest relaxation without contact: **120 minutes, then the full policy again** / until contact.
4. Repeat within a day: **keep the step that worked relaxed until the server answers** / run the full cycle again each time.
