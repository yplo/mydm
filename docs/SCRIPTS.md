# Scripts and commands

Run scripts and one-off commands on Windows, Linux and FreeBSD devices: on demand from the console
or `mydmctl`, or through a policy once, at every startup, at every sign-in or on a schedule. The
design is [`docs/design/remote-commands-and-scripts.md`](design/remote-commands-and-scripts.md);
the wire format is [contract §32](contracts/v1.md).

> **Built on 5 Dec 2026** (branch `feature/remote-scripts`): server, console, `mydmctl` and the
> Windows, Linux and FreeBSD agent. Lab: Windows 11 VM 28 of 28, Ubuntu 24.04 and Rocky Linux 9 (SELinux enforcing) VMs 25 of 25 each (on demand as root and as the
> signed-in user, time limit, output cut, once, sign-in, schedule, startup offline after a reboot).
> Screenshots still to do.

Android devices don't run scripts. A group run skips them, and a policy script is reported
**Not supported** on them (which counts as compliant).

<!-- toc:begin -->
**Contents**

- [The library](#the-library)
- [Approval by a second admin](#approval-by-a-second-admin)
- [Running a script now](#running-a-script-now)
- [Running scripts through a policy](#running-scripts-through-a-policy)
- [Run history and output](#run-history-and-output)
- [Permissions](#permissions)
- [From the command line](#from-the-command-line)
- [On the device](#on-the-device)
- [Upgrading](#upgrading)
<!-- toc:end -->

## The library

Open **Devices → Scripts**. Every script belongs to one platform and has numbered versions; editing
a script saves a new version, and old versions are never changed.

![The script library on the Scripts page](images/console-scripts.png)

1. Click **New script**, give it a name and a platform, pick the interpreter and paste the script.
   - Windows: **Windows PowerShell** (5.1), **PowerShell 7** (`pwsh`, if installed on the
     device) or **cmd.exe**.
   - Linux and FreeBSD: **sh**, **bash** or **Python 3**.
2. Choose **Runs as**: **SYSTEM** / **root**, or **Each signed-in user** (the script runs once for
   every person signed in, with that person's rights; nobody signed in means the run is skipped).
3. Set the **time limit** (10 seconds to 24 hours, default 10 minutes; the whole process tree is
   stopped when it runs out) and how much **output** to keep per stream (1 KiB to 1 MiB, default
   64 KiB; longer output keeps its start and last 4 KiB).
4. **Arguments** (optional, one per line) are passed to the script as they are, never pasted into
   the script text.

**No secrets.** Scripts and their arguments are stored as plain text, shown to every admin who
can see scripts and kept on the devices that run them. When a script looks like it contains a
password, key or token, the console asks you to remove it or **Save anyway**. A script that needs
a credential should use one already on the device.

To change a script, click **Edit as new version** on any version. **Archive** takes a script out
of the library; policies that still name it keep running their last approved version.

## Approval by a second admin

When the Owner turns on **Settings → Scripts → Two-admin approval of scripts** (`scripts.two_admin`,
off by default), every new version and every free command waits for a second admin with the
**Approve scripts** permission:

- The **Scripts** page shows **Waiting for a second admin** at the top. Open **Show the script**,
  read it, then **Approve** or **Reject**. The author can't approve their own script.
- Only approved versions run or can be put in a policy. A free command sent while approval is on
  runs as soon as it is approved.

## Running a script now

- From the Scripts page (**Run a script**), a script's own page (**Run now**) or a device page
  (**Scripts → Run a script**). Pick a device or a group.
- A group run reaches only the group's devices of the script's platform; the answer says how
  many were skipped. At most `scripts.max_group_run_devices` (5000) devices per run.
- **Wait for the device's allowed hours** (`when: allowed`) holds the run while the device's
  update schedule (`mdm.update_schedule@1`: business hours, maintenance windows, the person
  being active, in a call, full screen or on battery) says no, whatever the schedule's
  **Applies to** list holds; at its longest deferral (`max_deferral_hours`, 72 hours by default)
  it runs anyway. The result says how long it waited. A device without an update schedule runs
  it at once. Agents older than this release run it at once and say so.
- An offline device picks the run up when it comes back, for up to `scripts.command_expiry_hours`
  (24 hours); after that the run is **Expired**.
- A device takes at most `scripts.max_runs_per_device_hour` (60) on-demand runs an hour.

**Free commands.** **Run a command** (on the Scripts page or a device page) takes any script text
and runs it once. It is kept as a one-off script with its output in the run history. Free commands
need the **Run free commands** permission (Owner and Admin) and can be turned off with
**Allow free commands** (`scripts.adhoc_enabled`, Owner).

## Running scripts through a policy

Add the setting **Script** (`mdm.script@1`) to a policy, one per script:

| Field | What it does |
| --- | --- |
| Script | The approved library script. The policy runs the version that was approved when you published it; publish again to move devices to a newer version. |
| Triggers | **Once** (per device, or per user for user scripts, per version), **Startup** (once per boot), **Login** (each new sign-in session, not screen unlock), **Schedule**. |
| Schedule | Every N minutes (15 to 10080), or on given weekdays at up to four times (device local time). A missed time runs once when the device is back. |
| Rerun on change | **Once** scripts run again when the version changes (default on). |
| Retry | **Once** scripts: retry a failure up to 5 times, some minutes apart. |
| Report | Which runs send their output: **Failures** (default), **All** or **None** (exit code only). |
| Compliance | **Last run**: the setting counts as failed while the last run failed. |

Policy scripts run offline too: the device keeps the signed policy and the script.

## Run history and output

The **Run history** on the Scripts page, each script's **Runs** and each device's **Scripts**
section list every run: trigger, who asked, state, exit code, duration and user. **Show output**
shows what the script printed; it needs the **See script output** permission and every view is
written to the audit log. Output is stored encrypted and deleted after
`scripts.output_retention_days` (90 days) by the nightly cleanup; the run records stay.

| State | Meaning |
| --- | --- |
| Waiting for approval | A free command waiting for a second admin. |
| Queued, Sent, Running | On its way, or running now. |
| Succeeded | Exit code 0. |
| Failed | Non-zero exit code, could not start, or the agent restarted during the run. |
| Timed out | Stopped at the time limit. |
| Skipped | Nobody signed in for a user script, or the same script was still running. |
| Expired | The device didn't pick it up in time. |
| Rejected | The device refused it (signature or hash check). |
| Not supported | The device's agent is too old, or it is an Android device. |

## Permissions

| Permission | Owner, Admin | Policy author | Helpdesk | Auditor, Read-only |
| --- | --- | --- | --- | --- |
| See scripts and runs (`script.view`) | yes | yes | yes | yes |
| See output (`script.view_output`) | yes | | | |
| Create and edit scripts, put them in policies (`script.edit`) | yes | yes | | |
| Run approved scripts (`script.run`) | yes | | yes | |
| Run free commands (`script.run_adhoc`) | yes | | | |
| Approve scripts (`script.approve`) | yes | | | |

Device-group limits on an account or token apply to every run and to the run history.

## From the command line

```sh
mydmctl scripts create --name "Disk report" --platform linux --interpreter bash -f disk.sh
mydmctl scripts run <script-id> --group <group-id>
mydmctl scripts command --device <device-id> --interpreter sh -c 'uptime'
mydmctl scripts runs --device <device-id>
mydmctl scripts output <run-id>
mydmctl scripts pending
mydmctl scripts approve <script-id> 2
```

See [`ADMIN-CLI.md`](ADMIN-CLI.md) for signing in.

## On the device

- The agent checks the signature of the command or policy and the script's SHA-256 before every
  run, copies the script into a folder only SYSTEM or root (or the run's user) can read (on Linux
  and FreeBSD a user run's folder is under `/var/tmp/mydm-runs`), starts the
  interpreter directly (no shell around it) with a clean environment, and deletes the folder
  afterwards, also after a failure or a timeout. If the agent is stopped during a run, it deletes
  the folder when it starts again.
- Every run gets `MYDM_RUN_ID`, `MYDM_SCRIPT_ID`, `MYDM_SCRIPT_VERSION`, `MYDM_TRIGGER` and
  `MYDM_DEVICE_ID`; login runs also get `MYDM_USER`.
- At most 4 scripts run at once on a device. On Linux and FreeBSD the interpreter must be owned by
  root and not writable by others.
- On Linux and FreeBSD a script runs with umask 022, so others can read the files it makes elsewhere.
  Put `umask 077` first in a script that writes secrets outside its run folder.

## Upgrading

Nothing to do by hand. The upgrade adds the script tables (migration `20261206000300`), the
**Scripts** settings and the script permissions of the built-in roles; custom roles get no script
permission until you add it. Agents gain scripts with their next update; an older agent answers a
run with **Not supported** and reports a policy script as not supported. See
[Upgrading](UPGRADING.md#next-release-not-released-yet).
