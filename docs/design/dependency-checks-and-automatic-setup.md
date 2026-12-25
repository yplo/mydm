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

<!-- toc:begin -->
**Contents**

- [Build spec, step 1: declared requirements and the readiness report](#build-spec-step-1-declared-requirements-and-the-readiness-report)
  - [Declared requirements](#declared-requirements)
  - [States and rule 5](#states-and-rule-5)
  - [API](#api)
  - [Console](#console)
  - [Failure cases](#failure-cases)
  - [First requirements to declare](#first-requirements-to-declare)
- [Build spec, step 2: devices check and set up what a setting needs](#build-spec-step-2-devices-check-and-set-up-what-a-setting-needs)
  - [Recipes](#recipes)
  - [Setting `mdm.device_setup@1`](#setting-mdmdevice_setup1)
  - [What the agent does](#what-the-agent-does)
  - [States](#states)
  - [On the wire](#on-the-wire)
  - [Console and command line](#console-and-command-line)
  - [Failure cases](#failure-cases-1)
  - [Build steps and exit test](#build-steps-and-exit-test)
  - [Decisions for the owner (recommended in bold)](#decisions-for-the-owner-recommended-in-bold)
<!-- toc:end -->

## Build spec, step 1: declared requirements and the readiness report

Status: proposed 6 Dec 2026, approved by the owner and merged 6 Dec 2026, built with the defaults below. Step 1 is server and console only: it predicts readiness from what agents already report, so it needs no agent release and no contract change. The device-side states (checking, setting up, waiting for restart) and automatic setup on the device are step 2, with their own contract section and approval.

### Declared requirements

Each setting schema may carry `x-requires`, a list of requirements. Like the other `x-` annotations it doesn't change validation, so it may be added to published schemas in place. A requirement is:

| Field | Meaning |
| --- | --- |
| `id` | Stable slug, e.g. `tpm`, `windows-pro`, `vault-key` |
| `title` | Short plain words for the console, e.g. "TPM 2.0" |
| `where` | `server` or `device` |
| `check` | What to look at (below) |
| `platforms` | Optional: only on these platforms (e.g. a TPM on Windows and Linux, not Android) |
| `when` | Optional: only for values matching this (e.g. `{"require_tpm": true}`; an array means any of its values), so a requirement can depend on an option. Missing keys take the schema's default |
| `fix` | Plain words on how to meet it, e.g. "Turn on the TPM in the firmware settings" |
| `setup` | `none` (default), `auto` (the agent or server sets it up itself, step 2) or `manual` |
| `restart` | Whether setup needs a restart |

Device checks read the inventory the device last sent, the same rows the device page shows:

- `os_min`: a minimum OS version per platform (Windows build, Android API level `os.sdk`, a Linux family's release, FreeBSD version).
- `edition`: Windows editions allowed or refused (e.g. not Home).
- `fact`: a JSON pointer into an inventory section with `equals`, `in` or `present`, e.g. `/security/tpm/present` equals `true`, `/mdm/capabilities` contains `unenroll_keep_settings`.
- `edition` reads the product name the agent reports (`/os/version`, e.g. "Windows 11 Pro") word by word.

Every setting is also checked against the setting types the agent lists (`mdm.setting_types`, as `/setting-types/support` uses today): an agent that lists types without this one is blocked ("update the agent"); an agent that sends no list is not judged.

Server checks are named checks in `mdm-api` (`readiness.rs`, names in `mdm_core::readiness::SERVER_CHECKS`), each answering ready or blocked with a reason and a fix: `signing_keys` (active policy and command keys; checked for every policy, since every setting is signed), `vault_key`, `kek`, `content_store`, `staging` (a feed was polled in the last day), `identity_provider`, `backups` (one finished in the last two days). New checks are added in code with the feature that needs them; the broker and network boot get theirs when a setting depends on them.

### States and rule 5

Per device and setting: `ready`, `setup` (will be set up automatically, with `restart`), `blocked` (reason and fix) or `not_reported` (the device sends no list or no such fact). A device that doesn't report a fact is never blocked: older agents, and the last agent of an older OS, stay out of the blocked count (AGENTS.md rule 5). Blocked is shown apart from non-compliant.

### API

- `POST /api/v1/readiness` with either `{"policy_id", "version"}`, `{"policy_id", "draft": true}` or `{"settings": [...]}`, plus optional `group_id` (default: every group the policy is assigned to; with neither, every device in the caller's scope). Answer: server checks first (`server: [{id, title, state, reason, fix}]`), then per setting type the counts (`ready`, `setup`, `blocked`, `not_reported`) and the blocked devices with the requirement that blocks them (paged, at most 200 per type; `?device_id=` for one device). Read-only; permission `policy.view`, device-group scopes apply.
- `GET /api/v1/devices/{id}/readiness`: the same for the device's effective policy.
- `mydmctl policies readiness <policy> [<version>] [--draft] [--group …]`.

### Console

A **Readiness** panel in the policy editor (shown before **Publish**, and on drafts): server gaps first, then each setting with its counts and a list of blocked devices with the fix. Publishing is not blocked by it: an admin may publish knowing some devices will report the setting `unsupported` or `failed`. The device page's Effective policy tab gets a Readiness column.

### Failure cases

- A schema with a malformed `x-requires` fails the `every_embedded_schema_compiles` test, so it can't ship.
- A requirement naming an unknown server check is a test failure too.
- Inventory older than 30 days is `not_reported`, not used.
- A fleet too large to evaluate in one request (over 50,000 devices in scope) answers with counts only and asks for a group.

### First requirements to declare

`mdm.disk_encryption@1` (a TPM on Windows and Linux when `require_tpm`, not Windows Home, server `vault_key` when escrowing), `windows.bitlocker@1` (not Home, `vault_key`), `desktop.credential_rotation@1` (`vault_key`), `windows.kiosk@1` (Windows 10 build 17763 or later, not Home), `windows.updates@1` (server `content_store`) and `mdm.agent_ui@1` with unapproved apps in the store (server `staging`). More are added with their features (a new setting type with a prerequisite declares it in its schema).

## Build spec, step 2: devices check and set up what a setting needs

Status: proposed 9 Dec 2026, approved by the owner 12 Dec 2026 with the defaults in bold below; built on `feature/device-setup` as contract §48 (additive in v1), lab run in containers passed, merged with the owner's security review on 13 Dec 2026. Disk encryption recipes lab-run on `server/deploy/lab-luks-tpm-test.py`, KVM with a software TPM 2.0 and a LUKS2 root opened by dracut, 14 Dec 2026: Ubuntu 26.04 23/23 (both recipes installed by automatic setup) and Rocky 10 23/23 (neither needed: systemd has `systemd-cryptenroll`, dracut requires `tpm2-tools`); since then the disk encryption recipes stay installed while the drive opens with the TPM. Security path: the agent installs packages and may ask for a restart by itself.

Step 1 predicts from the inventory. Step 2 lets the agent check for itself right before it applies a setting and, where the group allows it, install what is missing. Without it a Linux device that lacks `nftables` reports `desktop.firewall@1` as failed until somebody installs the package by hand.

### Recipes

A recipe is a fixed entry in the agent's own code (`mdm_core::device_setup`, shared with the server for its wording): an ID, the setting types it serves, a check, the packages per Linux family, and whether a restart is needed. Neither the server nor a policy can name a package, a command or a file: a policy only switches recipes on. A new recipe needs an agent release.

| Recipe | Serves | Check | Packages | First version |
| --- | --- | --- | --- | --- |
| `nftables` | `desktop.firewall@1` on Linux | `nft` runs | `nftables` | yes |
| `tpm2-tools` | `mdm.disk_encryption@1` on Linux with a TPM 2.0 and dracut | `/usr/bin/tpm2` | `tpm2-tools` | yes |
| `systemd-cryptsetup` | the same | `/usr/bin/systemd-cryptenroll` | `systemd-cryptsetup` (Debian and Ubuntu releases that split it out) | yes |
| `dnf-versionlock` | blocks of rpm driver packages in `desktop.driver_package@1` (dnf 4 holds a package only through this plugin; dnf 5 and zypper need nothing) | `/etc/dnf/plugins/versionlock.conf`, `/usr/bin/dnf5` or `/usr/bin/zypper` | `python3-dnf-plugin-versionlock` | added 24 Dec 2026, after the Rocky 9 lab run found the block failing |
| NetworkManager, dracut, Plymouth | `desktop.network@1`, disk encryption, boot logo | | | no: installing them can change a server's network or how it starts, so they stay a step for the admin |

Packages come from the repositories the device already uses, through `apt-get`, `dnf` or `zypper`, with only the packages of the recipe named. An offline site needs its own mirror for that; without one the recipe fails with the package manager's reason. Windows, FreeBSD and Android have no recipe in the first version and only check and report.

### Setting `mdm.device_setup@1`

A new setting type, so older agents report it `unsupported`, which counts as compliant. Without it nothing changes: the agent installs nothing and settings report what they report today.

| Field | Values | Meaning |
| --- | --- | --- |
| `mode` | `report` (default), `approve`, `auto` | Report gaps only; set up after an admin's approval; set up by itself |
| `recipes` | list of recipe IDs, empty = all | Which recipes may run. IDs the agent doesn't know are ignored |
| `restart` | `never` (default), `when_allowed` | Whether a recipe that needs a restart may run. The restart itself goes through `mdm.update_schedule@1` like any other |

### What the agent does

1. Before each round applies its settings, it runs the checks of the recipes that serve them.
2. Missing and allowed: it asks `crate::schedule::check` (business hours and activity) and, in mode `auto`, installs. It writes what it is about to install to `device-setup.json` first, so an interrupted run is finished or undone, never forgotten.
3. It checks again. Only then does the setting apply, in the same round. While a recipe is waiting or running, the setting is reported `pending` with the reason. With a missing dependency that may not be set up it reports what it reports today.
4. A failure is retried after 1, 4 and 24 hours and then daily, with the shared backoff's jitter.
5. When no setting needs a recipe any more, the agent removes the packages it installed itself, unless another package needs them. A package that was there before is never removed. Unenrolling does the same, except when the hardening is kept (contract §21).

Install plans (contract §38) don't apply: they check package versions that a policy names, and a recipe names none. An enforced app allow list does apply; the packages are the distribution's own, which app control already trusts.

### States

One state per recipe and device. The reported states are the ones below (`mdm_core::device_setup::State`, moved by `decide`, `set_up` and `ready` in the agent's `device_setup.rs`), `not_needed` where a recipe would change nothing on the device, and `unknown` for later ones.

```mermaid
stateDiagram-v2
    [*] --> ready: check passes
    [*] --> missing: check fails
    missing --> waiting_approval: mode approve
    missing --> waiting_time: outside the allowed hours
    missing --> setting_up: mode auto and allowed now
    waiting_approval --> setting_up: signed command
    waiting_time --> setting_up: allowed hours
    setting_up --> ready: checked again
    setting_up --> waiting_restart: needs a restart
    setting_up --> failed: package manager failed
    waiting_restart --> ready: restarted and checked
    failed --> setting_up: retry
    ready --> [*]: no setting needs it, package removed
```

### On the wire

- **Inventory section `device_setup`** (optional): `{"recipes": [{"id", "state", "detail", "since", "packages", "installed_by_agent"}]}`. An older server ignores it; a device that doesn't send it counts as not reported, never as blocked. Its presence is also how the server knows that the agent can do this.
- **Command `device_setup`** with `{"recipes": ["nftables"]}`, signed with the command key, approves those recipes once. It runs only recipes the device's policy lists, so the command can't widen the policy. It is refused by the generic commands endpoint and sent through the endpoint below.
- **Readiness** (`POST /api/v1/readiness`, `GET /api/v1/devices/{id}/readiness`): requirements gain an optional `recipe`. A gap with a recipe that the device's policy allows shows as `setup`, and once the device reports the recipe, its own state replaces the prediction.
- **`POST /api/v1/devices/{id}/setup`** with `{"recipes": [...]}`: permission `device.setup` (Owner and Admin), device-group scope, audited as `device.setup_approved`. What devices then installed is audited from their report as `device.setup_done`.

### Console and command line

The device's **Readiness** shows each recipe with its state and, in mode `approve`, **Set up**. The policy editor's readiness report says how many devices will install something. `mydmctl devices setup <device> [--recipe …]` does the same.

### Failure cases

- No repository reachable, package unknown, or another package manager running: `failed` with its reason, retried.
- The package is installed but the check still fails: `failed` ("installed, but the check still fails"); the package is removed again.
- Two settings need the same recipe: it runs once and stays until neither needs it.
- A package whose service somebody switched on since stays installed.
- A read-only system (an image build or an rpm-ostree system): the recipe is never run; the state is `missing` with the reason.
- A policy that drops `mdm.device_setup@1`: nothing more is installed, and packages stay as long as a setting needs them.

### Build steps and exit test

1. Contract §48, `mdm_core::device_setup` (recipes, states, wire types) and the setting schema.
2. Agent: checks, install, undo, report, command; tests with a fake system for apt, dnf and zypper, an interrupted run, and a package that was there before.
3. Server: inventory, readiness, endpoint, permission, audit; a test with an agent that doesn't report the section.
4. Console, `mydmctl`, guide and translations.
5. Lab: an Ubuntu and a Rocky machine without `nftables`. In mode `report` nothing is installed; in `approve` only after the command; in `auto` the firewall setting becomes compliant in one round; dropping it removes the package.

### Decisions for the owner (recommended in bold)

Approved 12 Dec 2026 as recommended:

1. Default mode of the setting: **`report`** / `auto`.
2. Where packages come from: **the repositories the device already uses** / only packages uploaded to MyDM.
3. First recipes: **`nftables`, `tpm2-tools` and `systemd-cryptsetup`** / also NetworkManager, dracut and Plymouth.
4. Removing what the agent installed once nothing needs it: **yes** / leave it installed.
