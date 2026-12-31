# Apps installed for everyone or for one person

Asked for by the owner on 25 Dec 2026: detect whether an app is installed for all users or for one user, and remove it where that doesn't match. Built on branch `feature/scope-mismatch`. The owner approved these rules, contract §70 and the merge on 25 Dec 2026, once the tests and the Windows 11 lab run pass. No migration. It extends [App lifecycle and internal app store](app-lifecycle-and-internal-app-store.md). Guide: [APP-STORE.md](../APP-STORE.md).

<!-- toc:begin -->
**Contents**

- [Why](#why)
- [How the agent tells them apart](#how-the-agent-tells-them-apart)
- [What the agent does](#what-the-agent-does)
- [For every app at once](#for-every-app-at-once)
- [Rules for the removal](#rules-for-the-removal)
- [What is reported](#what-is-reported)
- [Limits](#limits)
- [Tests](#tests)
<!-- toc:end -->

## Why

A Windows app can be on a PC in three ways:

| Installed for | Who can open it | How it comes about |
| --- | --- | --- |
| Everyone | Every account | An installer run for the whole PC |
| One person | That account | The person installed it for themselves |
| The system account only | Nobody | The agent, which runs as the system account, ran an MSI that is built for one person |

On the owner's PC on 25 Dec 2026, DeckCraft and PhotoCraft were reported as installed but sat in the system account's profile. PdfCraft and PhotoCraft were later there twice: the policy's version for everyone, and an older one of the person's own.

## How the agent tells them apart

Windows Installer keeps a list per account. The agent only reads it:

- A product under `HKLM\SOFTWARE\Classes\Installer\Products` is there for everyone.
- A product under `Installer\UserData\<account>\Products` belongs to that account, also while the person is signed out.
- A product only in the system account's own `Installer\Products` is the unusable copy.
- Versions of one app have different product codes. The upgrade code ties them together, so an older copy is found as well.

An app with an EXE installer is found by its installed name in the person's own list of programs. Windows loads that list only while they are signed in.

## What the agent does

This is for apps a policy installs for all users: every EXE app, and an MSI with **Install for: All users** or `ALLUSERS=1`. It holds for `desktop.applications@1` and for `desktop.app_upgrade@1`, which only updates an app where it is installed. The agent can't install an app for one person, so the other direction doesn't exist.

The owner also asked, the same day, that managed software is installed consistently. So the first rule below also covers settings that leave the choice to the package, which policies published before 25 Dec 2026 do: the same policy then gives every PC the same usable result, without publishing it again.

```mermaid
flowchart TD
  A[Policy installs the app for all users] --> B{There for everyone?}
  B -- only system account --> C[Remove that copy, install for everyone]
  B -- no --> D[Install for everyone]
  B -- yes --> E{A person's own copy too?}
  C --> E
  D --> E
  E -- no --> Z[Done]
  E -- yes, setting off --> F[Say so in the report]
  E -- yes, setting on --> G{Newer than the policy's?}
  G -- yes --> H[Keep it, say so]
  G -- no --> I{Signed in, and the update schedule allows it?}
  I -- no --> J[Wait, say so]
  I -- yes --> K[Uninstall it as that person]
```

- **The system account's copy** never counts as installed and is always replaced by one for everyone, also right after an install that ended up there. Only something running as the system account can have put it there, and nobody can use it. An `ALLUSERS` the admin wrote under **MSI properties** is a choice and stays as it is.
- **A person's copy** is removed only where the setting **Remove people's own copies** (`remove_user_copies` of both setting types) is on. It is off in published policies, so an agent update removes nothing by itself. Apps added to a policy from the console from now on have it on.
- **Order:** the app is there for everyone first. A failed install never costs the person their copy.
- **The app's state** stays compliant while a copy waits or can't be removed. The detail says so without naming the person.

## For every app at once

The server setting **Remove people's own copies of every app** (`updates.remove_user_copies`, Settings →
Updates; Admin; off by default; owner, 31 Dec 2026) sets `remove_user_copies` on every Windows MSI or EXE
app a policy installs or upgrades (`desktop.applications@1`, `desktop.app_upgrade@1`), except one that
leaves copies installed by hand alone (`leave_manual_copies`). It is applied at every publish
(`mdm-api/src/user_copies.rs` `stamp`), and turning it on publishes a new version of each policy it
changes (`republish`, through `policy::sign_policy_version`, so drafts are carried; stacked policies follow
their layers). Turning it off changes nothing that was published: each app keeps its own choice.

## Rules for the removal

**This is a security path**, since the agent starts uninstallers it finds on the PC.

1. The uninstaller runs as the person, in their session, without administrator rights. A person can write their own part of the registry, so nothing from there ever runs as the system account.
2. For an MSI only its product code is used, checked for its form. For an EXE only the quiet uninstall command its installer registered; without one the copy stays and the report says so.
3. Programs in use aren't closed. Windows finishes at the next restart.
4. The update schedule (`mdm.update_schedule@1`) decides when, as for updates.
5. A removal that failed is tried again after a day.
6. The person's settings and files are left to the app's own uninstaller.

## What is reported

An app in the inventory gets `scope`: `user` or `system`. It is left out for apps that are there for everyone, so older agents and usual apps look the same. The console shows it as **Installed for** in a device's software list. No account name is sent, and the change history ignores the field.

## Limits

- A program installed for one person with an EXE and a policy that installs it as an MSI, or the other way round, aren't recognised as the same app.
- A copy installed with administrator rights for one person can refuse to go without them; the report gives the installer's error.

## Tests

`agent/mdm-agent/src/plugins/applications/scope.rs`: each branch above against a registry as read from the owner's PC. `server/deploy/lab-win-scope-test.py` on the Windows 11 lab VM (13/13 on 26 Dec 2026): an MSI installed for the system account, for a signed-in and a signed-out person, and a newer copy.
