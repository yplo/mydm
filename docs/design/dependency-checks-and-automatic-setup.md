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
