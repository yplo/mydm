# What a policy does with an app's versions

Asked for by the owner on 29 Dec 2026. Built on branch `feature/app-version-choices`. Contract §81, migration `20270108000100_app_version_choices`. Guide: [What happens with an app on devices](../WEB-ADMIN.md#what-happens-with-an-app-on-devices).

<!-- toc:begin -->
**Contents**

- [Why](#why)
- [Four questions](#four-questions)
- [Platforms](#platforms)
- [People update it](#people-update-it)
- [Going back](#going-back)
- [Blocking uninstalling](#blocking-uninstalling)
- [One list](#one-list)
- [No version without a change](#no-version-without-a-change)
- [Limits](#limits)
<!-- toc:end -->

## Why

An app in a policy had one of three modes, and a mode fixed what happened with an older version, a newer version and an uninstalled app. The owner asked for a choice about each: update by itself or by people, go back or keep, install again or block uninstalling; the same configuration for every platform; and Android's limits shown where they matter.

## Four questions

1. The app is missing: do nothing, offer it, install it (on virtual machines only, for `windows.vm_guest_app@1`).
2. An older version is there: `when_older` `update` or `offer`.
3. A newer version is there: `when_newer` `restore` or `keep`.
4. Someone uninstalls it: `when_uninstalled` `reinstall` or `block`, only for apps that are installed automatically.

The first is the old mode and still decides the setting type (`desktop.app_upgrade@1`, `desktop.store_app@1`, `desktop.applications@1` and the package types). So an older agent goes on doing what it did.

**A choice nobody made isn't in the setting.** A policy that nobody changes keeps its bytes and its signature. A choice somebody made is stored even where it is the default, so it holds when the first answer changes. The defaults are in one place on each side: `mdm_core::app_choices`, `console/src/appChoices.tsx` `defaultChoices`, Android `core/AppChoices`.

The choices belong to an app in a policy. There is no default for a whole policy; several apps can be changed at once.

## Platforms

| | Can't | Does instead |
| --- | --- | --- |
| FreeBSD | People update it: no store window | Updates by itself |
| MSIX | Go back | Keeps the newer version |
| App from a zip file | Block uninstalling | Puts its files back |
| Alpine, SUSE | Block uninstalling without blocking updates | Installs again |
| Google Play | Everything but the block | Google Play decides |
| Android, work profile | Go back: the person would have to confirm the install, and the app would be gone until then | Keeps the newer version |
| Android, app of the system | Go back | Keeps the newer version |

An answer stays selectable while one of the app's platforms can do it. A device that does something else meets the policy, and its report says so. Where the policy turns the App Store off (`mdm.agent_ui@1` `show_app_store`), nobody could press Update, so updates install by themselves (`appstore::without_store`).

## People update it

The agent lists such an app in the store as an optional one while its update waits (`appstore::list_required`), so every store shows its **Update** button without a change. A request may name it because `appstore::askable` does; the agent, not the store, decides. **Urgent push** (`mdm.critical`) wins over the choice.

```mermaid
flowchart TD
  A["App is there"] --> B{"Which version?"}
  B -->|"the approved one"| C["Compliant"]
  B -->|"older"| D{"when_older"}
  D -->|"update, or urgent push"| E["Update hours, prompts, plan, then install"]
  D -->|"offer"| F["Compliant, Update in the store"]
  F -->|"someone presses Update"| G["Installed in the next round"]
  B -->|"newer"| H{"when_newer"}
  H -->|"keep"| I["Compliant, version named in the report"]
  H -->|"restore"| E
```

## Going back

On PCs the package manager or installer puts the older version over the newer one: `--allow-downgrades` (apt), `downgrade` (yum), `--oldpackage` (rpm, zypper), `pkg add -f`. dnf does it by itself. An installer that refuses leaves the app `failed`.

**Android deletes the app's data**, since it only takes an older version after an uninstall. The owner allowed it with a confirmation:

- `mdm.downgrade_deletes_data: true` stands beside `when_newer: restore`. The console asks for it with a tick, `mydmctl` with `--accept-android-data-loss`.
- The server refuses to publish without it, whoever sends the policy, and audits `android_data_loss_confirmed` with the packages.
- The agent checks it again and otherwise keeps the newer version.
- Before it uninstalls, the agent downloads the package and checks its hash, name, signer, version and whether this Android takes it (`AppInstaller.verifyVersion`).
- Once for each pair of versions (`went_back:<package>`), so an app that something else updates again doesn't lose its data in every round. The device then reports `failed`.
- In a setting for several platforms without the tick, Android keeps the newer version and the others go back.

## Blocking uninstalling

`agent/mdm-agent/src/plugins/applications/protect.rs`: `NoRemove` and `NoModify` at the app's entry (Windows), a file in `apt.conf.d` or `protected.d` (apt, dnf, yum), `pkg lock` (FreeBSD). The setting's record names what was written; only that is taken away again, when the choice, the setting or the enrollment ends, and before MyDM removes the app itself. A value that was there before isn't touched. On Android it is the older field `mdm.uninstallBlocked`.

An administrator can get round each of these, and the next round installs the app again.

## One list

The policy page showed the same app in up to three places: **Apps in this policy**, **Settings in the next version** and **Pending apps**. It is one list now (`console/src/policyList.tsx`), and each entry says whether it is live, changed, new or removed against the published version. A waiting app has the same questions; its answers are kept in `app_policy_adds.choices` and used when a version is approved.

## No version without a change

A policy that says the same as its latest version can't be signed as a new one (owner, 29 Dec 2026). The console disables **Publish and sign** and **Save draft** and says why; the server answers `409`, also to `mydmctl` (`mdm-api/src/unpublished.rs`, console `publishState.ts`).

Compared is what would be signed, not whether somebody touched the form: the policy's name (devices get it) and the settings with everything MyDM fills in. Their order doesn't count. So these are changes although nobody edited a setting, and the page names them: a renamed policy, an app's details or an app list that changed, a newer version of a policy or template a stack builds on.

A new signing key needs no new version: MyDM signs the stored versions again by itself, and policies don't expire. The one exception is a version MyDM **refuses** to sign again after a key was revoked, because its audit entry is missing or says something else ([key inventory](key-inventory-and-rotation.md)). Devices refuse that version. The page then offers **Sign again with the current key** (`sign_again`), which asks the admin to look at the settings first and is audited as `policy.signed_again`. The server takes `sign_again` in no other case.

Versions MyDM makes by itself (an approved update, an app added) don't pass this check: it makes them because something changed.

## Limits

- `apt.conf.d` keeps `apt remove` from working, not `dpkg -r`.
- A block on Windows takes the button away; the app's own uninstall program still runs when started by hand.
- After going back, Android asks the person about data the app keeps in the cloud like on a new phone.
