# Leave copies installed by hand alone

Asked for by the owner on 25 Dec 2026. Built on branch `feature/leave-manual-copies`, which merges after `feature/app-mode-table` and `feature/scope-mismatch`. The owner approved the merge on 26 Dec 2026, with contract §73. One migration, which only adds a column. Guide: [WEB-ADMIN.md](../WEB-ADMIN.md).

<!-- toc:begin -->
**Contents**

- [Why](#why)
- [What the setting does](#what-the-setting-does)
- [How the agent tells them apart](#how-the-agent-tells-them-apart)
- [Limits](#limits)
- [Tests](#tests)
<!-- toc:end -->

## Why

**Upgrade where installed** and **Install everywhere** (since [the four questions](app-version-choices.md): **Do nothing** and **Install it automatically**) go by the version on the device. A copy that a person installed for a reason, such as an older version another program needs, was updated like any other. There was no choice to leave it.

## What the setting does

`leave_manual_copies` of `desktop.applications@1` and `desktop.app_upgrade@1`, off by default. Published policies therefore behave as before.

| On the device | Off | On |
| --- | --- | --- |
| Copy MyDM installed or updated before | Follows the policy | Follows the policy |
| Copy MyDM didn't install, older or newer | Follows the policy | Stays, and the report names its version |
| App is missing | As the mode says | As the mode says |
| A person's own copy beside the one for everyone | Removed where **Remove people's own copies** is on | Stays |

The app store never changes a copy by itself, so it has no such setting. Neither do virtual machine tools, Alpine and FreeBSD packages, zip files and single programs.

## How the agent tells them apart

A copy is MyDM's own when one of these says so:

1. The setting's record: this agent installed or updated the app through it. This stays true after the app updated itself.
2. The install origins (`app-origins.json`, `app-former.json`): this agent installed the app through any setting.

Without either, the copy is somebody else's. An unclear case is therefore left alone, never changed.

An MSI has a new product code in each version, so **Install everywhere** knows only the policy's version by its code. With the setting on, the agent also looks for other versions before it installs: by the upgrade code in the downloaded package, then by the app's name under Apps and features.

## Limits

- An app that was uninstalled and installed by hand between two syncs still counts as MyDM's own.
- After an agent is enrolled again its records are gone, so copies it installed before count as installed by hand.
- An app found by its name can be another one whose name starts the same. The report names what was found; give the exact **Installed name** in the setting then.
- On Linux, a package that came with the distribution counts as installed by hand.
- Agents older than the setting ignore it and update every copy.

## Tests

`agent/mdm-agent/src/plugins/applications/by_hand.rs`; `server/services/mdm-staging/tests/app_updates_flow.rs` for an app that waits for its first approved version; `console/src/policyApps.test.ts`.

On a Windows 11 VM (26 Dec 2026, `server/deploy/lab-win-manual-copies-test.py`, 7 of 7 passed), with **Install everywhere** and an MSI: an older copy installed by hand stayed over two syncs, was updated once the setting was off, and then followed the policy with the setting on; a missing app was installed. Not tried on a device: **Upgrade where installed**, EXE installers and Linux packages, which the unit tests cover.
