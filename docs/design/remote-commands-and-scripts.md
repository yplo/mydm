# Remote commands and scripts

Design of one part of MyDM (added 5 Dec 2026, asked for by the owner). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md). **Status: approved by the owner 5 Dec 2026, being built** (branch `feature/remote-scripts`; decisions at the end: as recommended, except that Android gets no scripts).

Admins run commands and scripts on managed Windows, Linux and FreeBSD devices: assigned through a policy (once, at each startup, at each sign-in, or on a schedule) or on demand from the console, `mydmctl` or the API, for one device or a group. Each run reports its exit code, standard output and error (cut to a size limit) and is kept in a history per device and per script. This is the most powerful thing the MDM can do to a device, so every part of it is signed, permission-checked, optionally approved by a second admin, and audited.

<!-- toc:begin -->
**Contents**

- [What existed before](#what-existed-before)
- [Concepts](#concepts)
- [Script library (server)](#script-library-server)
- [On demand: the `run_script` command](#on-demand-the-run_script-command)
- [Through policy: setting `mdm.script@1`](#through-policy-setting-mdmscript1)
- [Running a script on the device](#running-a-script-on-the-device)
- [Results and history](#results-and-history)
- [Security](#security)
- [Platforms](#platforms)
- [Quiet hours](#quiet-hours)
- [API, RBAC and audit](#api-rbac-and-audit)
- [Console and mydmctl](#console-and-mydmctl)
- [Older agents and older servers (rule 5)](#older-agents-and-older-servers-rule-5)
- [Upgrade and migration](#upgrade-and-migration)
- [Build steps and exit tests](#build-steps-and-exit-tests)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## What existed before

- **Command outbox** (`mdm_db::commands`, contract §6): signed `command@1` envelopes (command key) wait in `device_commands` until the device acknowledges them; the ack carries a status and a free-text `detail`. Scripts reuse it for on-demand runs, so a lost push never loses a run and the agent never runs one twice.
- **Queued admin commands** (contract §18, `admin_access.rs`, `elevate.rs`): the agent already runs one program as root without a shell (`timeout`, `env -i`, fixed PATH), writes `running` before it starts (found after a restart = failed), keeps an output tail and starts programs as a signed-in Windows user with an S4U token. The script runner takes these rules and code paths over.
- **Two-admin approval** (`admin_access.two_admin`, `settings.two_admin`, `vault.approval_required`): the pattern for a second admin's approval. Scripts get the same kind of server setting.
- **Content store** (by SHA-256) and the agent's content cache: script bodies travel this way, like installers and images.
- **`desktop.script_package@1`** (planned in [App lifecycle](app-lifecycle-and-internal-app-store.md)) is about install scripts inside app packages. It stays separate; it may later reuse the runner described here.
- **Quiet hours** (`mdm.update_schedule@1`, branch `feature/quiet-hours`): the device-side gate that holds updates in quiet hours. Scheduled scripts can ask the same gate.
- Nothing ran arbitrary admin-written scripts before.

## Concepts

- **Script:** a named item in the tenant's library: interpreter, platform, body, default run-as, timeout and output limit, description. Edits make a new **version**; versions are insert-only and identified by the body's SHA-256.
- **Command:** a one-line script typed in the console's **Run command** box. Stored as an unnamed script version (`kind = adhoc`), so it has the same approval, signing and history.
- **Run:** one execution of one script version on one device (and, for `run_as: user`, for one user). Each run has a `run_id` (UUIDv7) made by whoever starts it: the server for on-demand runs, the agent for policy runs.
- **Trigger:** what starts a policy run: `once`, `startup`, `login`, `schedule`. On-demand runs have the trigger `manual`.

## Script library (server)

Table `scripts` (`id`, `tenant_id`, `name`, `description`, `kind` (`library`, `adhoc`), `platform`, `archived_at`) and insert-only `script_versions` (`script_id`, `version`, `sha256`, `size`, `interpreter`, `run_as`, `timeout_secs`, `output_limit_bytes`, `args` (default argv), `created_by`, `created_at`, `status`, `approved_by`, `approved_at`, `note`). The body lives in the content store (`sha256`); the cleanup counts it as in use through the `…sha256` column rule.

- **Interpreters** (fixed list, enum with `unknown`): Windows `powershell` (Windows PowerShell 5.1), `pwsh` (PowerShell 7 if installed, else the run fails), `cmd`; Linux and FreeBSD `sh`, `bash`, `python3`. Android has none (see [Platforms](#platforms)). No other program can be named; a shebang line in the body is ignored.
- **Limits:** body at most 256 KiB, UTF-8 (Windows scripts written with a BOM for PowerShell 5.1); `timeout_secs` 10 to 86400 (default 600); `output_limit_bytes` per stream 1 KiB to 1 MiB (default 64 KiB); `args` at most 32 strings of 1 KiB.
- **Version status** (`script_versions.status`): `pending_approval` → `approved` | `rejected`; `approved` → `retired`. Without two-admin approval a new version is `approved` at once by its author. Only `approved` versions can be put in a policy or run.
- **Secret check on save:** the server warns (and the console shows it) when a body looks like it holds a secret (private key blocks, `password=` style assignments, long base64 or hex strings, known token prefixes such as `mdmapi_`). It is a warning the author confirms, not a block. Scripts must not carry secrets: bodies are stored in plain text, shown to every admin with `script.view`, and cached on devices.

Status of a script version (moved by `mdm-api/src/scripts.rs` `create_version`, `approve`, `reject`, `retire`; the `CHECK` on `script_versions.status`):

```mermaid
stateDiagram-v2
  [*] --> pending_approval: saved (scripts.two_admin on)
  [*] --> approved: saved (scripts.two_admin off)
  pending_approval --> approved: second admin approves
  pending_approval --> rejected: an admin rejects
  approved --> retired: newer version approved, or script archived
  rejected --> [*]
  retired --> [*]
```

A policy that names a `retired` version keeps running it (the signed policy is what the device holds); the console marks it "newer version available" and **Use latest** publishes a new policy version.

## On demand: the `run_script` command

New command type `run_script` in `command@1` (additive within v1, signed with the command key; Windows, Linux and FreeBSD):

```json
{
  "run_id": "0193…",
  "script": {"id": "…", "version": 3, "name": "Clear print queue",
             "sha256": "…", "size": 412, "interpreter": "powershell"},
  "args": ["-Force"],
  "run_as": "system",
  "timeout_secs": 600,
  "output_limit_bytes": 65536,
  "when": "now"
}
```

- `run_as`: `system` (SYSTEM / root) or `user` (each signed-in user; skipped with "no user signed in" when there is none). `when`: `now` (default) or `allowed` (wait for the quiet-hours gate, like `reboot` with `when: allowed`).
- The command's `expires_at` (default the server setting `scripts.command_expiry_hours`, 24 h, at most 7 days) bounds how long an offline device can still pick it up; an expired run becomes `expired` and never runs.
- The ack is sent when the run ends: `done` (exit code 0), `failed` (non-zero exit code, timeout, or could not start), `rejected` (signature, hash, target), `unsupported`. The `detail` carries a one-line summary ("exit 3 after 12 s"); output goes through the results endpoint.
- **Group runs:** `POST /api/v1/scripts/{id}/run` with `group_id` answers `202` with a job; one `run_script` command per active device of the group whose platform matches the script (others are listed as skipped). Capped by `scripts.max_group_run_devices` (default 5000); above it the API asks for a narrower group.
- The generic `POST /api/v1/devices/{id}/commands` refuses `run_script` (`400`): runs are started only through the scripts endpoints, which check the version's approval and the extra permission.

## Through policy: setting `mdm.script@1`

New setting type, one instance per script (the setting `id` is the script's id), for Windows, Linux and FreeBSD (`x-platforms`: windows, linux, freebsd; the server only lets a policy hold a script whose platform the policy's groups use, and the agent skips an instance whose interpreter it doesn't have). Schema `schema/settings/mdm.script@1.schema.json`:

| Field | Default | Meaning |
| --- | --- | --- |
| `script` | (required) | `{id, version, name, sha256, size, interpreter}`: server-filled from the chosen library version at publish (never trusted from the request); the version must be `approved`. |
| `args` | version's | argv passed to the script. |
| `run_as` | version's | `system` or `user`. |
| `triggers` | (required) | One or more of `once`, `startup`, `login`, `schedule`. `login` needs `run_as: user` or runs as system with the user named in `MYDM_USER`. |
| `schedule` | none | With `schedule`: `{every_minutes}` (15 to 10080) or `{days, at}` (weekdays and up to 4 times `"HH:MM"` device local time). |
| `rerun_on_change` | true | `once`: run again when the version changes. |
| `retry` | `{count: 0}` | `once`: retry a failed run up to `count` times (1 to 5), `every_minutes` apart (default 60). |
| `timeout_secs`, `output_limit_bytes` | version's | Per-assignment override within the limits above. |
| `when` | `anytime` | `anytime` or `allowed` (quiet-hours gate, see [Quiet hours](#quiet-hours)). |
| `report` | `failures` | Which policy runs send their output: `all`, `failures` (non-zero exit or timeout), `none` (exit code only). |
| `compliance` | `none` | `none`: the setting is `compliant` once the agent holds the script. `last_run`: the setting is `failed` while the last run exited non-zero. |

Triggers on the device:

- `once`: per device (or per user for `run_as: user`), per script version. The agent remembers `script id → version, run state` in its state; a new version with `rerun_on_change` runs again.
- `startup`: once per boot, at the agent's first round after the boot (boot ID: Linux `/proc/sys/kernel/random/boot_id`, Windows the boot time from `GetTickCount64`, FreeBSD `kern.boottime`). A restart of the agent service alone doesn't count.
- `login`: each new sign-in session of a person (Windows: the service's session-change notifications, `WTS_SESSION_LOGON`; Linux and FreeBSD: new logind / utmpx user sessions seen by the agent's session watch, checked every 15 s). Runs once per session, not on screen unlock.
- `schedule`: device local time; a missed time (device off or asleep) runs once at the next round, never more than once per missed slot.

Because the policy is signed and the agent caches the body by hash, policy scripts run offline, including at startup and sign-in.

## Running a script on the device

The **runner** (`agent/mdm-agent/src/scripts.rs`) for one run:

1. **Verify:** the command or policy signature (already done by the sync), the target, then the body: fetch `/device/v1/content/{sha256}` into the content cache if needed and check SHA-256 and size; check them again right before starting (the cache is root/SYSTEM only, but checking again costs nothing).
2. **Write down** the run as `running` in the agent's state before starting (a run found `running` after an agent restart is reported `failed` "the agent restarted during the run", never started again).
3. **Stage:** copy the body to a fresh folder only SYSTEM/root (or, for `run_as: user`, that user) can read: `%ProgramData%\MyDM\runs\<run_id>\` with an explicit DACL, `/var/lib/mydm/runs/<run_id>/` mode 0700; a Linux or FreeBSD user run is staged in `/var/tmp/mydm-runs/<run_id>/` instead (the root folder is root-owned, mode 0711, refused if someone else made it), because the user must be able to enter every parent folder (found in the Ubuntu lab, 5 Dec 2026). Arguments are passed as argv, never pasted into script text.
4. **Start**, without a shell around the interpreter, in a clean environment: Windows `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <file> <args>`, `cmd.exe /d /c <file> <args>`; Linux/FreeBSD `env -i PATH=<system path> HOME=<home> LANG=C.UTF-8 MYDM_RUN_ID=… <interpreter> <file> <args>`, in its own process group (`setsid`), standard input `/dev/null`. Environment variables given to every run: `MYDM_RUN_ID`, `MYDM_SCRIPT_ID`, `MYDM_SCRIPT_VERSION`, `MYDM_TRIGGER`, `MYDM_DEVICE_ID`, and `MYDM_USER` for login runs.
5. **Run as:** `system`: the agent's own account. `user`: Windows: the signed-in session's own token (`WTSQueryUserToken`, so not elevated), `CreateProcessAsUserW` in that session with an environment built for the child; Linux/FreeBSD: the child switches to the user's uid and primary gid before it starts (no `setpriv` dependency), with the user's `HOME`, `XDG_RUNTIME_DIR` and session bus address. The interpreter must be owned by root and not writable by group or others. (As built, 5 Dec 2026.)
6. **Limit:** the timeout kills the whole tree (Windows job object with `KILL_ON_JOB_CLOSE`; POSIX `kill(-pgid)`: `SIGTERM`, then `SIGKILL` after 10 s). Output is read as it comes and only the first `output_limit_bytes` of each stream are kept (plus the last 4 KiB when cut, with a marker), so a chatty script can't fill memory or disk.
7. **Finish:** record exit code, timings, cut output; delete the run folder; send the result (below) and, for commands, the ack.

At most 4 runs at a time per device (others wait in order); the same script never runs twice at the same time on one device for the same user (a second trigger while running is `skipped`).

Status of one run (`mdm_core::scripts::RunState`; agent `scripts.rs` `start`, `finish`, `recover`; server `script_runs.state`):

```mermaid
stateDiagram-v2
  [*] --> queued: command received or trigger fired
  queued --> held: when allowed and the schedule says not now
  held --> queued: allowed again or deadline
  queued --> running: verified and started
  queued --> rejected: hash, size or target check failed
  queued --> skipped: no user signed in, already running, platform mismatch
  queued --> expired: command expired before it could run
  held --> expired: command expired while waiting
  held --> skipped: script no longer assigned, user signed out
  running --> succeeded: exit code 0
  running --> failed: non-zero exit, could not start, agent restarted
  running --> timed_out: timeout reached, process tree killed
  succeeded --> [*]
  failed --> [*]
  timed_out --> [*]
  rejected --> [*]
  skipped --> [*]
  expired --> [*]
```

An on-demand run end to end:

```mermaid
sequenceDiagram
  participant A as Admin (console)
  participant B as Second admin
  participant S as mdm-api / mdm-device
  participant D as Agent
  A->>S: POST /scripts/{id}/run (device or group)
  alt scripts.two_admin on and the version is not approved
    S-->>A: 409 version waiting for approval
    B->>S: approve version
  end
  S->>S: sign run_script (command key), audit script.run_requested
  S-->>D: MQTT nudge
  D->>S: GET /device/v1/sync (commands)
  D->>S: GET /device/v1/content/{sha256}
  D->>D: verify, write running, run, cut output
  D->>S: POST /device/v1/script-runs (exit code, output)
  D->>S: POST /device/v1/acks (done or failed)
  S->>S: store run, audit script.run_finished
  A->>S: GET /scripts/runs/{run_id}
```

## Results and history

**`POST /device/v1/script-runs`** (new, additive) `{runs: [Run]}`, at most 50 per call, batched with the sync round; the agent keeps unsent results (and their output) in its state, at most 200 runs or 20 MiB, oldest dropped first with a count.

`Run`: `run_id`, `script_id`, `script_version`, `sha256`, `trigger` (`manual`, `once`, `startup`, `login`, `schedule`; unknown → `unknown`), `command_id` (manual), `user` (`{id, name}` for user runs: SID / `uid:<n>`), `state`, `queued_at`, `started_at`, `finished_at`, `exit_code`, `stdout`, `stderr` (UTF-8, invalid bytes replaced), `stdout_truncated`, `stderr_truncated`, `stdout_bytes`, `stderr_bytes` (total produced), `detail` (≤ 500). Answer `{accepted, ignored}`; an item that fails checks is ignored, not the whole call. Idempotent per `run_id`.

Server table `script_runs` (insert, then state moves forward only; tenant RLS): one row per run with the fields above, `device_id`, `policy_version_id` for policy runs. Output is kept in `script_run_output` (sealed under the KEK with `secret_aad`, since output can contain anything) and deleted after `scripts.output_retention_days` (default 90); the run row itself stays as long as the audit log. Viewing output needs `script.view_output` and is audited (`script.output_viewed`).

The console shows history per device (**Scripts** tab), per script (runs across devices, with counts by state and exit code) and per group run job.

## Security

- **Signed end to end:** on-demand runs are `command@1` envelopes from the command key; policy runs come from the signed policy (policy key). Both name the body by SHA-256 and size, so nothing on the transport or in the content store can change what runs. The agent refuses a `run_script` whose envelope doesn't verify, is for another device, has expired or was already run (contract §6).
- **Permissions** (new): `script.view` (library and run states), `script.view_output`, `script.edit` (create and edit scripts, put them in policies; policies still need `policy.edit`), `script.run` (run approved library scripts on demand), `script.run_adhoc` (type and run a free command), `script.approve` (second-admin approval). Device-group scopes apply to every run.
- **Two-admin approval** (server setting `scripts.two_admin`, `Edit::Owner`): when on, every new script version and every ad-hoc command needs `script.approve` from a different admin before it can run or be published in a policy. Ad-hoc commands then wait as `pending_approval` and run once approved (the approval signs the command). The bootstrap token counts as a second admin as for `settings.two_admin`.
- **Audit** (hash chain): `script.created`, `.version_created`, `.version_approved`, `.version_rejected`, `.archived`, `.run_requested` (device or group, version, args, run-as), `.run_finished` (state, exit code, duration; never output), `.output_viewed`. Policy publishes that add or change `mdm.script@1` are audited as policy changes, naming the script versions.
- **No secrets:** v1 gives scripts no secret input. Bodies and arguments are not secret (stored, shown, cached, logged in history). The save-time secret check warns. A script that needs a credential should read one already on the device (for example a vault-managed local account). See decision 4.
- **On the device:** body and run folders readable only by SYSTEM/root (or the run's user); no shell between the agent and the interpreter; clean environment; process tree killed on timeout; the agent never runs a script for a user who isn't signed in; output files never written outside the run folder, deleted afterwards.
- **App control:** scripts are started by the agent, so app control's own exemption for the agent's children applies; programs the script starts are still checked against the allow and block lists.
- **Rate limits:** at most `scripts.max_runs_per_device_hour` (default 60) on-demand runs per device per hour (`429`), so a stuck automation can't flood a device.
- Security path (AGENTS.md §7): command signing, RBAC, approvals, run-as. Needs the owner's review before merge.

## Platforms

| | Windows | Linux | FreeBSD |
| --- | --- | --- | --- |
| Interpreters | `powershell`, `pwsh`, `cmd` | `sh`, `bash`, `python3` | `sh`, `bash`, `python3` |
| `run_as: system` | SYSTEM | root | root |
| `run_as: user` | signed-in user, session token, not elevated | signed-in user (logind) | signed-in user (utmpx) |
| Triggers | all | all | all |
| Agent | Rust agent | Rust agent | Rust agent (branch `feature/freebsd`; the runner is shared Unix code, so FreeBSD works once that branch merges) |

**Android: not supported** (owner, 5 Dec 2026). A device owner app has no root and Android offers no way to run privileged commands from an app; running as the app's own user was offered and turned down. The server refuses scripts with platform `android`, the group run skips Android devices ("scripts are not available on Android"), and the Android agent answers `run_script` with `unsupported` and reports `mdm.script@1` `unsupported` (compliant), which is what it already does for unknown commands and setting types, so no Android change is needed.

## Quiet hours

`when: allowed` asks the same device-side gate as updates (`mdm_core::update_schedule`, from `feature/quiet-hours`): it holds the run during quiet hours and outside maintenance windows, and while the user is active, in a call, or on battery, until `max_deferral_hours` passes. The schedule's own `applies_to` list is not changed (a published schema is never edited); a script opts in with its own `when`. Without an `mdm.update_schedule@1` on the device, `allowed` means now. A held run waits in the agent as `held` with the reason (`mdm_core::update_schedule::decide_opted_in`, held-since kept on the run in the agent's book); a policy run whose script is taken out of the policy meanwhile is skipped; only final states are sent, so the result's detail says how long it was held, or that it ran at the deferral limit. Agents before the gate was wired in run `allowed` at once and say so.

## API, RBAC and audit

All additive in `/api/v1`; permissions in `rbac.rs` `required()`.

| Route | Permission |
| --- | --- |
| `GET /scripts`, `GET /scripts/{id}`, `GET /scripts/{id}/versions/{v}` (with body) | `script.view` |
| `POST /scripts`, `PATCH /scripts/{id}`, `POST /scripts/{id}/versions`, `DELETE /scripts/{id}` (archive) | `script.edit` |
| `POST /scripts/{id}/versions/{v}/approve`, `…/reject` | `script.approve` |
| `POST /scripts/{id}/run` `{device_id \| group_id, version?, args?, run_as?, when?, timeout_secs?}` | `script.run` |
| `POST /devices/{id}/run-command` `{interpreter, body, run_as, timeout_secs}` and `POST /device-groups/{id}/run-command` | `script.run_adhoc` |
| `GET /scripts/runs?device_id=&script_id=&job_id=&state=` | `script.view` |
| `GET /scripts/runs/{run_id}` (output included only with `script.view_output`) | `script.view` |
| `GET /scripts/pending-approvals` | `script.approve` |

Built-in roles: Owner and Admin get all; **Helpdesk** gets `script.view` and `script.run` (approved library scripts only, no free commands, no output); Policy author gets `script.view` and `script.edit`; Auditor and Read-only get `script.view`. (Decision 2.)

Server settings (`mdm_db::settings::REGISTRY`, category `scripts`): `scripts.two_admin` (bool, false, Owner), `scripts.command_expiry_hours` (24), `scripts.output_retention_days` (90), `scripts.max_group_run_devices` (5000), `scripts.max_runs_per_device_hour` (60), `scripts.adhoc_enabled` (bool, true, Owner: turn free commands off entirely).

## Console and mydmctl

- **Scripts** page (under Fleet): library list, editor (plain monospace text in v1), platform, run-as, timeout, output limit, version history, approval queue, the secret warning.
- **Run** dialog from a script, a device page (**Run script…**, **Run command…**) or a group page: version, args, run-as, when; shows the approval state.
- **Device → Scripts** tab: runs with state, trigger, exit code, time, user; expand for output (permission permitting); **Run again**.
- **Script → Runs**: across devices, filters, counts; group job progress (queued, running, succeeded, failed, offline).
- Policy editor: `mdm.script@1` form generated from the schema with an `x-editor: "script"` picker that lists approved versions.
- `mydmctl scripts list|show|body|create|version|pending|approve|reject|archive|run|command|runs|output|cancel`; a free command is `mydmctl scripts command --device <id> --interpreter sh -c 'uptime'` (as built: under `scripts` rather than `devices`, so every script action is in one place).

New console text goes through `t()` and every catalogue.

## Older agents and older servers (rule 5)

- `run_script` to an older agent is acknowledged `unsupported`; the run shows `unsupported` with "agent too old for scripts". The server also checks the agent's `mdm` inventory capability `scripts` and warns before sending.
- `mdm.script@1` on an older agent is reported `unsupported`, which counts as compliant; nothing runs.
- A newer agent against an older server: `POST /device/v1/script-runs` answers `404`; the agent then puts the summary into the command ack `detail` and the setting report `detail` and drops the output.
- Android agents never get the runner: they behave as older agents (see [Platforms](#platforms)).

## Upgrade and migration

- New migration (tables `scripts`, `script_versions`, `script_runs`, `script_run_output`, RLS policies, new permissions for the built-in roles), additive only; runs by itself on upgrade.
- New server settings with defaults that change nothing until scripts are used. Existing custom roles get no script permission; admins add them by hand (noted in `docs/UPGRADING.md`).
- No new secrets, ports or environment variables. Agents gain the feature with their next update; nothing to do on devices.

## Build steps and exit tests

1. `mdm_core::scripts` (wire types, run states, limits, trigger evaluation incl. schedules and missed slots) with unit tests.
2. Server: migration, `mdm_db::scripts`, `mdm-api/src/scripts.rs` (library, versions, approvals, runs, group jobs), `run_script` signing, `mdm-device` `/script-runs`, settings, RBAC, audit; flow test `mdm-device/tests/scripts_flow.rs` (incl. an agent that doesn't send results and two-admin approval).
3. Agent: `scripts.rs` runner (Windows job objects and S4U, POSIX process groups and `setpriv`), triggers (boot ID, session watch, schedule), plugin for `mdm.script@1`, results upload with fallback; unit tests and a container test for Linux.
4. (Android: nothing; it answers `unsupported` as it does today.)
5. Console pages, `mydmctl`, i18n, schema, docs (`docs/SCRIPTS.md` user guide with screenshots), contract §32, `README`/`FEATURES`, `UPGRADING`, `AGENTS.md`.
6. Lab (after asking for the VMs): Ubuntu VM and Rocky VM (on-demand as root and as user, startup, login over SSH, schedule, timeout kill, output cut), Windows 11 VM (PowerShell as SYSTEM and as the signed-in user, startup, sign-in, timeout kills the tree), FreeBSD once its branch merges; offline: a policy startup script runs with the server cut off.

## Decisions for the owner

Approved by the owner on 5 Dec 2026: 2 to 5 as recommended, 1 changed to no Android.


1. **Android:** no scripts on Android (owner's choice, 5 Dec 2026; recommended was the app's own user).
2. **Who may run what:** Helpdesk may run approved library scripts but not type free commands or see output; Owner and Admin may do everything. **Recommended** as written.
3. **Two-admin approval:** `scripts.two_admin` off by default, Owner switches it on, like the other two-admin settings. *Alternative:* on by default on new installs. **Recommended:** off by default (one-admin installs would otherwise be stuck), with the console recommending it once a second admin exists.
4. **Secrets:** none in v1 (warned at save). *Later option:* per-run secrets sealed to a device key, which needs a new device-side encryption key (rule 2: `kid`, rotation, drill). **Recommended:** none in v1.
5. **Output:** 64 KiB per stream by default (up to 1 MiB), sealed under the KEK, kept 90 days; policy runs send output only for failures by default. **Recommended** as written.
