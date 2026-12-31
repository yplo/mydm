# Upgrading MyDM

What to do when you move an existing installation to a newer release. Releases are named by date
(`yy.m.d`, see [`RELEASING.md`](RELEASING.md)). To move from the plain
image to the one that carries the agent packages, see
[Switch to the image with the agents inside](UPDATES.md#switch-to-the-image-with-the-agents-inside).

<!-- toc:begin -->
**Contents**

- [Next release (not released yet)](#next-release-not-released-yet)
- [27.1.1](#2711)
- [26.12.31](#261231)
- [26.12.29](#261229)
- [26.12.28](#261228)
- [26.12.27](#261227)
- [26.12.26](#261226)
- [26.12.24](#261224)
- [26.12.22](#261222)
- [26.12.21](#261221)
- [26.12.19](#261219)
- [26.12.18](#261218)
- [26.12.16](#261216)
- [26.12.15](#261215)
- [Baseline](#baseline)
<!-- toc:end -->

## Next release (not released yet)

Nothing yet.

## 27.1.1

- **Sysinternals Suite** and other zip files with more than 32 programs: nothing to do. The staging server reads
  the approved version again at its next check of the feed (it downloads the package once more, 378 MB for
  Sysinternals) and it stays approved. Then add it to a policy with **Install it automatically**. Its 64-bit
  programs start by their own names, for example `procexp64`; `procexp` is the 32-bit one.
- **New server setting `updates.remove_user_copies`** (Settings → Updates, *Remove people's own copies of
  every app*; off). Nothing changes until an Admin turns it on; then every policy with a Windows MSI or EXE
  app gets a new version that removes the copies people installed only for themselves (not for apps set to
  leave copies installed by hand alone). Runs by itself: nothing to do by hand. Roll back: turn it off and
  untick **Remove people's own copies** on the apps that should keep them; copies already removed don't
  come back.
- **New setting type `windows.app_elevation@1` and permission `policy.app_elevation`** (Owner and Admin;
  custom roles can't hold it). Nothing changes until an Admin switches an app to **Start without asking**.
  Older agents report the setting `unsupported` and people see Windows' prompt as before. Runs by itself:
  nothing to do by hand. Roll back: switch the apps back to **Ask as usual**; the agent removes its
  redirects in its next round.
- **Microsoft security baselines get setting ids of their own** (`ms-admin-templates-<baseline>`,
  `ms-baseline-<baseline>` and so on). Before, every imported baseline used the same ids, so two baselines
  assigned to one group replaced each other's settings. Baselines imported before keep the old ids: import
  them again, or give their settings new ids, before assigning more than one to a group.
- **Compliance profiles in audit mode no longer make a device non-compliant.** Their results still show on
  the Compliance page; a failing one shows `test only: …` in the device's report. Nothing to do by hand.
- **Results of profiles a device no longer has are dropped** at its next report, so the Compliance card and
  page no longer list a profile twice. The per-rule history stays.
- **Microsoft baselines turn services off** (the Xbox services in Windows 10 and 11), with one
  `windows.service@1` setting per service. Baselines imported before only test them: import them again, or
  add the settings.
- **Compliance profiles say where they apply** (`applies_to`). Microsoft security baselines imported from
  now on test only the Windows or app they are for. Baselines imported before keep testing every Windows
  device: import them again to get it. Nothing to do otherwise.
- **A full server says so at once** (fix). Devices turned away in a rush waited up to 28 seconds for that answer, because the server looked them up first.
  - **Runs by itself:** with the server's update; every agent benefits.
  - **By hand:** nothing.
  - **Rolling back:** the older server answers late again.

## 26.12.31

- **MyDM's time service and time server names** ([guide](WINDOWS-LINUX.md#time-from-mydm), contract §84). New variable `MDM_NTP_LISTEN` (off when unset) and setting type `desktop.hosts_entries@1`. No migration.
  - **Runs by itself:** nothing; the time service stays off.
  - **By hand, to use it:** set `MDM_NTP_LISTEN` (for example `0.0.0.0:1123`) and publish UDP `123:1123` in your compose file; then point devices at MyDM with **Time and time zone** or **Names that lead to MyDM**. Keep the host's own clock in sync.
  - **Older agents:** report the new setting `unsupported` and keep their time settings.
  - **Rolling back:** remove **Names that lead to MyDM** first (it takes its hosts entries out); an older agent leaves the entries in place.
- **Automatic agent releases without the offline manifest step** ([guide](UPDATES.md#release-new-versions-automatically), contract §14.1). Agents carry MyDM's publisher key. No migration, no new variable.
  - **Runs by itself:** nothing; **Release new versions automatically** stays as you set it.
  - **By hand, to use it:** sign this agent version once and release it; then turn the setting on. A publisher key you already signed into your manifest keeps working.
  - **Older agents:** take automatic versions only through the manifest's publisher key, as before; the Updates page counts them.
  - **Rolling back:** turn the setting off. To make devices refuse the built-in key whatever the server says, revoke the publisher's key in a key manifest signed offline.
- **Four questions for every app in a policy** ([guide](WEB-ADMIN.md#what-happens-with-an-app-on-devices), contract §81). **Upgrade where installed**, **Install everywhere** and **Offer in the app store** are now the answers **Do nothing**, **Install it automatically** and **Offer it in the app store** to "When a device doesn't have the app". New beside them: what happens with an older version, with a newer version, and when someone uninstalls the app. The same questions hold for Windows, Linux, FreeBSD and Android. Migration `20270108000100_app_version_choices` adds one column.
  - **Runs by itself:** the migration. **Policies you have keep doing exactly what they do now**: nothing is signed again, and an app without a choice follows its first answer as before. For example an app that was installed everywhere is still updated automatically, put back to the approved version on Windows and Linux, and installed again when someone removes it.
  - **By hand:** nothing. Choose on the policy's page, for one app or several at once, if you want something else.
  - **Android:** **Do nothing** is new there: only devices that have the app are looked after, and the app store doesn't show it on the others. Going back to an approved version is new too. It deletes the app's data on the device, so it needs a tick, which the audit log records. Android still keeps newer versions until you choose that.
  - **Older agents** ignore the choices and stay compliant. They do what the first answer does by itself: they update an app you left to people, put a newer version back on Windows and Linux or keep it on Android, and don't block uninstalling on Windows, Linux and FreeBSD. An older Android agent offers an app set to **Do nothing** in its app store. Update the agents before you rely on a choice.
  - **The policy page** has one list, **Apps and settings**, instead of three. Pending apps can be changed there like any other.
  - **Versions like `2026-12-15`** (Sysinternals Suite) were taken for a pre-release and waited for ever. They go through the quarantine like other versions now (fix).
  - **API clients:** `add-to-policy` takes `when_older`, `when_newer`, `when_uninstalled` and `android_data_loss`, all optional. A policy with an Android app that goes back without the confirmation is refused with `400`. `mydmctl` has the same as options.
  - **A policy without a change can't be signed as a new version** any more, and says so. A renamed policy, app details that changed or a newer base policy count as changes. **Scripts** that publish the same file on every run now get `409`: ask `GET /api/v1/policies/{id}/unpublished` first, or treat it as nothing to do.
  - **Rolling back:** the older server keeps the choices in its policies and sends them on, but doesn't show them, and updated agents go on following them. Set such apps back to the usual answers first.

- **Windows refuses what a revoked certificate authority signed** ([guide](WEB-ADMIN.md#blocking-a-revoked-ca), contract §82). Migration `20270106000100` (three optional columns), new setting type `windows.untrusted_certificates@1`, published by the server in each group's `Settings: <group>` policy.
  - **Runs by itself:** if you ever revoked an intermediate CA as compromised and no policy uses a file it signed, Windows devices block it at their next sync. Without such a CA nothing changes.
  - **By hand, only if the upgrade check names a revoked CA:** policies still use files it signed. Under **Settings → Certificate authorities**, open **Blocking** in its row, sign the files again, then block it.
  - **Older agents:** report the setting as *unsupported*, which counts as compliant, and go on accepting those signatures until they are updated.
  - **Rolling back:** the older server publishes the policies without the setting, and the agents take the certificates out again.

- **RSA 4096 code signing beside ECDSA** ([guide](WEB-ADMIN.md#rsa-and-ecdsa-signatures), [design](design/rsa-code-signing.md)). MyDM can sign uploaded programs with RSA as well, and Windows devices can stop trusting either kind of signature. Migration `20270105000100` adds a column to `signing_certs` and the tables `codesign_stopped` and `replaced_signed_copies`. New setting `codesign.key_family`, no variable, secret or port.
  - **Runs by itself:** the migration. Nothing is signed differently until an RSA code-signing CA is in use.
  - **By hand, if you want RSA signatures:** create an intermediate for **Code signing** with key **RSA 4096**, sign it with the RSA root and upload it. From then on new files get RSA signatures; files signed before keep theirs. A server set up before 26.12.17 needs an RSA root first.
  - **Older agents:** trust both kinds and drop a root like current ones. In App Control they keep rules for a signer that is no longer trusted until their policy changes.
  - **Rolling back:** first press **Trust again** if you stopped trusting a kind, because the older server doesn't know about it and puts both roots back. Files signed with RSA stay valid. The older server goes back to signing with ECDSA.

- **Listening ports are listed, and can be closed** ([guide](LISTENING-PORTS.md), contract §79). New page **Security → Listening ports**, setting type `desktop.port_exceptions@1`, settings `ports.hardening` and `ports.training_days`, device route `POST /device/v1/ports/observations`. Migration `20270102000100_listening_ports` adds the tables `device_ports` and `port_observations`.
  - **Runs by itself:** with the agent's update, Windows 10 and 11, Windows Server and Linux devices list their open ports and record which are used. **Nothing is closed.** For the recording, Linux devices get an nftables table `inet mydm_ports` that lets everything pass, and Windows devices write the Windows firewall's log. To record nothing, set **Settings → Listening ports → Incoming ports** to **Off** before you update the agents.
  - **By hand, when you want ports closed:** let a group train for about two weeks, check the proposed exceptions, publish them, and turn closing on for that group. Closed devices don't answer ping without an exception.
  - **Policies with a Firewall setting** stay as they are. Their inbound allow rules count as exceptions once closing is on.
  - **Older agents:** report no ports and close none. They report port exceptions as *unsupported*, which counts as compliant.
  - **Rolling back:** first open closed groups again (**Open the ports again**) and wait for their check-in, because an older agent doesn't know MyDM's rules and leaves them in place. If you forgot: on Linux run `nft delete table inet mydm_ports`; on Windows run `Remove-NetFirewallRule -PolicyStore localhost -Group 'MyDM listening ports'` and `Set-NetFirewallProfile -All -PolicyStore localhost -DefaultInboundAction NotConfigured -AllowLocalFirewallRules NotConfigured`, then `gpupdate /target:computer`. An older server ignores the new tables.

- **Revoking a code-signing CA as compromised** (security fix, [design](design/code-signing.md)). Until now the CA was revoked, but the certificates it had issued stayed trusted publishers on Windows devices, and a file it had signed was handed out with the old signature when it was uploaded again. Now both end with the CA. Migration `20270103000100` does this for CAs revoked before the update.
  - **Runs by itself:** the migration; groups get their new Settings policy within a minute or so, and devices drop the certificates with their next round.
  - **By hand:** only if you revoked a code-signing CA as compromised before: upload the files it signed again and put the new copies in their policies. Existing policies keep the file they name.
  - **Rolling back:** the certificates stay revoked, which the older server understands.

- **Containers updated to approved images** ([guide](CONTAINER-HOSTS.md#updating-containers)). New setting type `linux.container_update@1`. A tracked image (feed kind `oci`) that an admin manages for a container now has its approved versions downloaded by staging as an image file. No migration, variable, secret or port.
  - **Runs by itself:** nothing changes on devices until an admin uses **Manage**. Tracked images keep being watched only, as before.
  - **By hand:** nothing. Staging needs room for one image file per approved version and platform; old versions are cleaned up like other apps' files.
  - **Older agents:** report the setting `unsupported` (compliant); **Manage** is offered only for devices whose agent can do it.
  - **Rolling back:** the older release ignores the files' new kind and shows the versions as tracked only. Containers stay as they were last updated.

- **The emergency account is just a password** ([guide](WEB-ADMIN.md#the-emergency-account-owner)). You can choose its password (at least 16 characters) or let the console make one, and the sign-in page has **Use the emergency password**, without a username. The password can be saved as a file when it is made, and the sign-in page reads that file. Where the console asks you to confirm it's you, it shows only what your account has, and sets up an authenticator app there if it has nothing. No migration, variable, secret or port.
  - **Runs by itself:** an emergency account you made before keeps its name and password.
  - **By hand:** nothing.
  - **API clients:** `POST /api/v1/break-glass` and `/break-glass/password` take an optional `password`; the answer's `password` is then `null`. `username` became optional. `POST /api/v1/auth/login` takes `emergency: true` instead of a username.
  - **Rolling back:** the account and a chosen password keep working; sign in with the username on the sheet then.

- **Devices come back sooner after a server outage** (fix). A device that was turned away by a busy server waited up to 15 minutes by its own count, although the server asked for 2, and many devices came back in the same second.
  - **Runs by itself:** with the agent's update. Older agents keep the longer waits.
  - **By hand:** nothing.
  - **Rolling back:** the older agent waits as before.

- **Versions waiting for approval are listed by app** ([guide](WEB-ADMIN.md#app-updates)). Nothing to do. An app from several feeds is one row that opens to each feed's version; page numbers count apps. **Approve** takes only what is ready unless you also tick the versions in quarantine or in need of review. A version the malware scan rejected can be approved only on the app's own page (**Approve anyway**), no longer from this list. The API is unchanged without the new parameters `by=app` and `release_in_use=true` of `GET /api/v1/app-updates/versions`.

- **Portable versions are hidden when the app has an installer version** ([guide](APP-STORE.md#portable-versions)). The package lists and suggestions under **Apps → Add apps** leave them out until you tick **Show portable versions**. No migration, variable, secret or port.
  - **Runs by itself:** apps you already track as portable stay in sight, keep updating and stay portable. A newly tracked winget package that has both an installer (MSIX included) and a portable version gets the installer.
  - **By hand:** nothing. To move a tracked app to its installer, choose **MSI** or **EXE** under **Rules** on its page.
  - **API clients:** the lists are unchanged unless asked with `hide_portable=true`.
  - **Rolling back:** the older server takes the MSI, then the EXE, for an app that was kept portable, for versions not approved yet.

- **The console's and the download port can stay on the server itself** ([guide](PORTS.md#keep-the-plain-http-ports-to-the-server-itself)): new optional variables `MDM_PUBLISH_CONSOLE` and `MDM_PUBLISH_HTTP` in `deploy/compose.yml`.
  - **By hand, if you use a reverse proxy on the same host:** replace your `compose.yml` with this release's and set them. Without them both ports are published as before.

- **The console stays where you were when you refresh** ([guide](WEB-ADMIN.md#pages)): the page of a list, the tab, filters, searches and the part of a policy. No migration, variable, secret or port.
  - **Runs by itself:** everything. Old links and bookmarks keep working.
  - **By hand:** nothing.
  - **Rolling back:** nothing to do.

- **A slow server is no longer reported as down.** The console shows that it is loading and waits, instead of covering the page and reloading it; what you typed stays. No migration, variable, secret or port.
  - **Runs by itself:** everything. A console tab that is open during the upgrade needs one reload to get this.
  - **By hand:** nothing.
  - **Rolling back:** nothing to do.

- **A busy server keeps answering instead of saying it is down.** While the admin API answers late, requests wait for it. Until now one check that took more than two seconds made the server refuse everything with `503` until the next good one. No migration, variable, secret or port.
  - **Runs by itself:** requests are refused only when the API's process has gone or it has been silent for 30 seconds. `/system/v1/status` then says `degraded` as before, only later for an API that hangs.
  - **By hand:** nothing. If a monitor or a proxy in front of MyDM gives up after a few seconds, it now sees a slow answer where it used to see a `503`.
  - **Rolling back:** nothing to do.

- **The download service (`mdm-staging`) needs less memory.** It kept the whole package list of every Linux, FreeBSD and F-Droid feed in memory, together about 1.2 GB with all default feeds. Now it keeps only the lists of feeds with a tracked app. No migration, variable, secret or port.
  - **Runs by itself:** from the first start. While it reads all feeds for the first time it still needs a few hundred MB for a short time.
  - **By hand:** nothing. A search that asks a Linux feed directly, or the first look at what an app from an untracked feed needs, can take some seconds longer, because the list is downloaded again.
  - **Rolling back:** nothing to do.

- **Whole descriptions in the App Store** ([guide](APP-STORE.md#what-users-see), contract §25). Runs by itself: migration `20270107000100` makes staging fetch the descriptions of apps followed in a feed once more at its next check, because they were cut before. Descriptions you wrote yourself stay. Policies needn't be published again, but devices show the new details only with the new agent. Older agents go on as before. Rolling back needs nothing.

- **A recovery kit from key files made on the command line** ([guide](WEB-ADMIN.md#certificate-authorities)). `mydmctl keytool kit-make` makes a recovery kit from the files of `root-new`, `ca-root-new`, `ca-root-next` and `release-key-new`, so the console can sign certificate authorities in the browser on these servers too. No migration, variable, secret or port.
  - **Runs by itself:** the console now says which server a kit was made for when it doesn't fit. `mydmctl keytool` gives new private files to your own account alone; files made before keep the rights they have.
  - **By hand:** nothing. Make a kit if this server's root CA was made with `mydmctl` and you want to sign in the browser.
  - **Rolling back:** older servers and `mydmctl` open these kits as well.

## 26.12.29

- **Erase Windows and Linux computers** ([guide](REPLACE-AND-RESET.md), contract §53). **Wipe** works on Windows 10 and 11 (except Home) through Windows' own reset, and on Linux computers that start with GRUB by reinstalling them with a boot profile. Windows resets with **Clean the drive**; Microsoft warns that on some PCs an interrupted reset can leave the PC unable to start, so keep it on power. Both also overwrite the internal drives once (on Windows through the file system, after the reset). It isn't a certified erasure (see the guide). Migration `20261231000600` adds the table `device_erases` and a column to `device_replacements`.
  - **Runs by itself:** updated agents report whether their computer can be erased with their next inventory. Nothing is erased until an admin asks for it.
  - **By hand:** for Linux, network boot must be set up (`MDM_NETBOOT_URL`) with a boot profile. If you run `mdm-api` apart from `mdm-device`, give it `MDM_NETBOOT_URL` too.
  - **API clients:** a `wipe` for a computer that can't be erased is answered `409` with the reason instead of being queued. A replacement of a computer without `retire_old` now retires the old record instead of sending a wipe.
  - **Older agents:** are never sent the command; the console says to update the agent.
  - **Rolling back:** cancel waiting erases of computers first. Updated agents answer a wipe from the older server with `failed` and erase nothing.

- **Windows app packages (MSIX)** ([guide](APP-STORE.md#windows-app-packages-msix)). Signed MSIX and APPX packages and bundles from winget or your own upload install on Windows 10 version 1809 and later with the new setting type `windows.msix_app@1`. No migration, variable, secret or port.
  - **Runs by itself:** staging reads the tracked versions once more that waited in review because of their installer type. They stay in review and say that MyDM can install them now. Nothing is installed until a policy has the app. Older agents report the setting as not supported and stay compliant.
  - **By hand:** nothing. Approve such versions if you want them, and add the app to a policy. For packages signed with your own certificate, send its root to the PCs with a **CA certificates** setting.
  - **Rolling back:** the older server refuses to publish policies with the new setting type. Take the apps out of them first.

- **Network drives and shortcuts on Windows** ([guide](WINDOWS-LINUX.md#network-drives-and-shortcuts), contract §74). New setting types `windows.mapped_drives@1` and `windows.shortcuts@1`. No migration, variable, secret or port.
  - **Runs by itself:** nothing changes until a policy has one of them.
  - **By hand:** nothing. PCs need the new agent; older ones report the settings as unsupported, which counts as compliant.
  - **Rolling back:** an older server refuses to publish policies with these settings, so take them out first; the PCs then remove the drives and shortcuts.

- **New agent versions can be released automatically** ([guide](UPDATES.md#release-new-versions-automatically)). Off by default: every version keeps waiting for your signature until you allow the publisher's key with your offline trust root and turn on **Release new versions automatically**.
  - **Runs by itself:** the migration `20261231000100`, which only adds columns and a key role.
  - **By hand, only to use it:** sign one more agent version as before, so that the devices have an agent that knows the option, then follow the guide. Older agents skip automatic releases and keep waiting for one you sign. Where an ML-DSA publisher key is pinned, automatic versions need that signature on the index too.
  - **API:** `GET /api/v1/agent-updates` gains `auto_release`, two settings and `source` on each release; new `POST /api/v1/key-manifests/publisher-keys`; `GET /device/v1/agent-release` takes `publisher=1`. `mydmctl keytool manifest-sign` gains `--allow-publisher`.
  - **Rolling back:** turn the setting off first. The older server lists versions that were released automatically as if they were signed; devices refuse those and take the newest one you did sign, and the older server can't add your signature for such a version. The publisher's key in the manifest does no harm: the older server and agents read its role as unknown.

- **A policy on every device group** ([guide](WEB-ADMIN.md#a-policy-on-every-device-group)). An admin can put a policy on every device group at once, also groups made later and devices without a group, with exceptions. Migration `20270101000100_policy_all_groups` adds the tables `policy_all_groups` and `policy_all_groups_exceptions`. No variable, secret or port.
  - **Runs by itself:** nothing changes until an admin uses it.
  - **By hand:** nothing. A policy you assigned to each group yourself can be put on every group on its page; groups that should keep another version become exceptions.
  - **Rolling back:** the groups keep these policies as ordinary assignments; groups made on the older server don't get them.

- **A server restored from a backup is followed by its devices** ([what to do after a restore](design/backup-upgrade-and-rollback.md#after-a-restore-what-an-admin-does)). Devices refuse numbers lower than those they hold, so they ignored a restored server's changes for a while. MyDM now notices a restore, signs every group's policies again and starts its numbers above the lost ones. No migration, variable, secret or port.
  - **Changed:** the revision of a group's policies is now a large number that follows the clock (seconds since 1970) instead of 1, 2, 3. After a restore, new versions of existing policies are numbered by its date, such as 2612251430. Scripts must not expect small numbers.
  - **Runs by itself:** group revisions jump at each group's next change. Nothing is signed again on a server that was not restored.
  - **By hand:** nothing now. After a restore, sign a new key manifest: the upgrade wizard asks for it. After going back to a copied disk or virtual machine, run `mdm-supervisor mark-restored` in the container, since MyDM can't notice that itself. Restored before this release and devices still ignore changes? Any new assignment to the group reaches them now.
  - **Older agents:** take the larger numbers as they are.
  - **Rolling back:** the older release counts on from the large numbers, so devices keep following.

- **Replacing a signing key needs no publishing by hand** ([design](design/key-inventory-and-rotation.md#signing-stored-envelopes-again)). When a policy or command key is activated, retired or revoked, the server signs stored policies, group assignments and open commands again with the active key. **Settings, Signing keys** lists what it hasn't signed. No migration, variable, secret or port.
  - **Runs by itself:** after the start, the server signs what an earlier key change left behind, also when that key is retired or revoked already. Devices fetch their policy once more then and change nothing.
  - **By hand:** look at **Settings, Signing keys** after the update. A refused item isn't what the audit log says MyDM signed: find out why. Commands sent before this update are refused if their key is revoked while they are open: send them again.
  - **Rolling back:** the older release sends policies with their first signature again. If the key of that signature is retired or revoked by then, publish and assign those policies again, as before.

- **A certificate instead of the client secret for single sign-on** ([guide](WEB-ADMIN.md#a-certificate-instead-of-the-client-secret)). MyDM can sign in at your OpenID Connect provider, and read groups from Microsoft Graph, with a key it makes itself. Migration `20261228000300_oidc_client_certificate` adds the column `client_auth` to `identity_providers` and allows a new kind of key in `secret_keys`. No variable, secret or port.
  - **Runs by itself:** the migration. Your provider keeps using its client secret.
  - **By hand:** nothing, unless you want the certificate.
  - **Rolling back:** the older release uses the stored client secret again. If you deleted the secret at the identity provider, make a new one before rolling back.

- **Installers from an address** ([guide](WEB-ADMIN.md#from-an-address)). Under **Apps → Feeds**, an admin can give the public https address of an installer; staging downloads it and the admin adds it like an upload. Migration `20261229000200` adds the table `app_downloads`; no variable, secret or port.
  - **Runs by itself:** the migration, and the staging login's right on the new table.
  - **By hand:** nothing, unless a staging service logs in with a role you made yourself: run the statements of `mdm-staging --db-grants <role>` again.
  - **Rolling back:** the older release leaves the table alone. Files waiting to be added then count as unused and may be cleaned up.

- **Reminders to replace keys in the server's environment** ([guide](WEB-ADMIN.md#keys-in-the-servers-environment)). The home page and **Settings → Signing keys** now say when the key-encryption key, the backup key, the reverse proxy key, diagnostics keys, the feed-credential key or an admin token should be replaced. Migration `20261230000400` adds the table `environment_keys`. New settings `pki.kek_max_age_days`, `pki.backup_key_max_age_days`, `pki.proxy_key_max_age_days`, `pki.diagnostics_key_max_age_days`, `pki.feed_key_max_age_days` and `pki.admin_token_max_age_days`. No variable, secret or port.
  - **Runs by itself:** the migration. The server counts from its first start with this release and never stores a key. Nothing stops working when a key is overdue.
  - **By hand:** the server can't know how old your keys are today, so the first reminder comes after a whole lifetime. Replace now what you know to be older. Take an old key out of `MDM_KEK` only once **Settings → Signing keys** says it can be removed.
  - **Rolling back:** the older release ignores the table.

- **The server starts without an admin token** ([guide](WEB-ADMIN.md#the-emergency-account-owner)). `MDM_ADMIN_TOKENS` is optional once an Owner account or the emergency account can sign in with its password. No migration, secret or port.
  - **Runs by itself:** nothing changes while the variable is set. A new installation needs no token: the first-run wizard makes the first Owner.
  - **By hand:** only if you want the token gone. Make the emergency account, print its sheet, remove the token from the `.env` file and restart. In your own compose file, change `${MDM_ADMIN_TOKENS:?set MDM_ADMIN_TOKENS}` to `${MDM_ADMIN_TOKENS:-}` first. If nobody could sign in, the server doesn't start and its log says what to set. Owners who come through single sign-on don't count.
  - **Rolling back:** the older release doesn't start without a token, so set one again first.

- **The key-encryption key can be replaced** ([guide](WEB-ADMIN.md#the-key-encryption-key)). After a new key is put in front in `MDM_KEK`, everything stored under an older key moves to it in the background, and the console says when the old one can be removed. Until now only secret settings and the keys of single sign-on and SAML moved. No migration, setting, port or new variable.
  - **Runs by itself:** if your `MDM_KEK` lists several keys, everything still under an older one moves to the first after the update.
  - **By hand:** nothing. If you removed an old key earlier, **Settings, Signing keys** and the server log now say what still needs it: put it back after the newest one and restart.
  - **Rolling back:** the older release reads everything as long as `MDM_KEK` keeps the same keys. Don't go back to a list with only the old key.

- **Alpine apps bring the packages they need** ([guide](APP-STORE.md#what-an-app-needs)). As apt and dnf apps already do, a tracked app from an Alpine feed comes with its libraries, kept on the server and installed in one step without a repository. No migration, variable, secret or port.
  - **Runs by itself:** versions staging reads after the upgrade get their packages, which need space in the content store (at most 2 GB per version and release). Devices use them once they have the new agent; older agents go on using their own repositories.
  - **By hand:** for versions you already have, choose **Add its packages** on the app's page. Feeds with a `latest-stable` address get none: add the numbered release (`v3.23`), `main` and `community`.
  - **Rolling back:** the older server keeps the packages in settings it has already published; the older agent ignores them.

- **Policies can follow the newest Windows update catalog** ([guide](WEB-ADMIN.md#the-windows-update-catalog)). The Windows update catalog page lists the policies that still use an older catalog and moves them at the press of a button. The new Owner setting `os_catalog.update_policies` (off) does it after each import. New routes `GET` and `POST /api/v1/os-updates/catalog-policies`. No migration, variable, secret or port.
  - **Runs by itself:** nothing while the setting is off.
  - **By hand:** nothing. If you turn the setting on, MyDM signs new versions of those policies by itself, and PCs download the new catalog (about 700 MB each) after an import.
  - **Rolling back:** published versions stay valid. To return a group to the older catalog, assign the policy's earlier version; its catalog file is kept only while a policy names it.

- **App updates wait when the signer changes** ([guide](WEB-ADMIN.md#app-updates)). A new version of a tracked Windows app whose installer is signed by another company than the last approved version, or no longer signed, goes to **Needs review** instead of being approved automatically. No migration, variable, secret or port.
  - **Runs by itself:** staging records the signer of each version it converts from now on. Versions converted before the upgrade have no signer on record and hold nothing, so the comparison starts with the second version after it.
  - **By hand:** nothing. A held version is approved with a reason, like any version that needs review.
  - **Rolling back:** the older release ignores the recorded signers. Versions already held stay held until an admin approves them.

- **The publisher's agent index can be signed with ML-DSA too** ([guide](UPDATES.md#two-signatures)). New setting `agent_source.pq_keys` (**Publisher keys (ML-DSA)**, Owner only) and variable `MDM_AGENT_INDEX_PQ_KEYS`, which a published image may carry. No migration, secret or port.
  - **Runs by itself:** nothing changes while neither names a key. Once an image carries the publisher's key, the server also requires the signature `agent-index.json.pq.sig` on every index: downloaded, in the `-agents` image or in an uploaded bundle.
  - **By hand:** only if you mirror the release files: copy `agent-index.json.pq.sig` beside the other two. Offline bundles of releases without that file are refused by a server that requires it; use the bundle of a newer release. If you sign an index of your own and pin only your own key, the image's key doesn't apply.
  - **Rolling back:** the older release ignores the setting, the variable and the file.

- **Encrypted SAML assertions** ([guide](WEB-ADMIN.md#saml-20)). A SAML identity provider may encrypt its assertions to MyDM's certificate; until now such answers were refused. Migration `20261228000200_saml_assertion_encryption` adds a column to `identity_providers`. No variable, secret or port: the existing SAML key opens them.
  - **Runs by itself:** the migration. Sign-ins and MyDM's metadata stay as they are.
  - **By hand:** nothing. To use encryption, turn it on at the identity provider as the guide says; MyDM can then require it.
  - **Rolling back:** turn encryption off at the identity provider first, or nobody can sign in through it: the older release refuses encrypted assertions. The column stays and does no harm.

- **Signing in `mydmctl` through the console** ([guide](ADMIN-CLI.md#through-the-console-single-sign-on-security-keys), [design](design/role-based-access-control-for-admins.md#build-spec-signing-in-the-command-line)). `mydmctl login --sso` prints an address and a code; people approve it in the console, however they sign in there (single sign-on, security key). Migration `20261228000400_cli_sign_ins` adds the table `cli_sign_ins`. New setting `auth.command_line_sign_in` (Owner, on), new public routes `/api/v1/auth/command-line` and `/api/v1/auth/command-line/token`, new routes under `/api/v1/me/command-line`. No new variable, secret or port.
  - **Runs by itself:** the migration. Needs the new `mydmctl` and the new server; the other ways to sign in stay as they are.
  - **By hand:** nothing. To leave this way off, an Owner turns the setting off.
  - **Rolling back:** the older server ignores the table. Command lines signed in this way stay signed in until their session ends; the older console doesn't list them, so end them with `mydmctl logout` first if that matters.

- **Two admins for key operations** ([guide](WEB-ADMIN.md#a-second-admin-for-key-operations)). New server settings `keys.two_admin` (off, Owner) and `keys.request_hours` (24). Migration `20261228000100_key_requests` adds the table `key_requests` with row-level security. No variable, secret or port.
  - **Runs by itself:** the migration. While the setting is off, nothing changes.
  - **By hand:** nothing. If you turn it on, scripts that manage keys or certificate authorities with an API token are refused: a signed-in Owner asks and another one approves.
  - **Rolling back:** the older release does key operations at once again and ignores open requests.

- **MyDM can tell machines which boot loader to fetch** ([guide](NETBOOT.md#letting-mydm-answer-proxydhcp)). The new optional variable `MDM_NETBOOT_PROXYDHCP_LISTEN` turns on proxyDHCP, for routers that can name only one boot file or none. It uses UDP 67 and 4011 and never hands out addresses. No migration or secret. Tested with packets only, not on a network.
  - **Runs by itself:** nothing; it is off while the variable is unset.
  - **By hand:** only to use it: take the network boot settings off the router, and give the container the host's network or a DHCP relay.
  - **Rolling back:** the older release ignores the variable. Put the router's network boot settings back first.

- **MyDM can download the files of approved Windows updates** ([guide](WEB-ADMIN.md#the-windows-update-catalog)). Until now you added them yourself. New settings `os_catalog.download_files` (off), `os_catalog.files_max_gb` (100), `os_catalog.file_max_mb` (8192) and `os_catalog.files_at_once` (2). New routes `GET` and `POST /api/v1/os-updates/file-downloads`. Migration `20261229000100_os_update_downloads` adds a table. No variable, secret or port.
  - **Runs by itself:** the migration. Nothing is downloaded while the setting is off.
  - **By hand:** to use it, look at the free disk space and the approvals you already have, since their files are downloaded too, then turn it on under **Settings → Windows and driver updates → Windows update catalog**. Where a firewall lists allowed hosts, allow staging HTTPS to `*.download.windowsupdate.com` and `*.dl.delivery.mp.microsoft.com`. Set `MDM_CONTENT_MAX_MB` above 4096 if you need larger files. With a separate staging login you manage yourself, run `mdm-staging --db-grants <role>` again.
  - **Rolling back:** downloaded files stay and are served by the older release; it downloads no more. The table can stay.

- **Effective policy says which user groups change what devices should hold** ([guide](WEB-ADMIN.md#effective-policy)). A device group's view lists the different merged policies its devices should hold and the groups each comes from, and a user group's view shows whether the devices it reaches hold theirs. `GET /api/v1/device-groups/{id}/effective-policy` adds `devices.expected`, `with_user_groups` and the parameter `user_groups`; `GET /api/v1/user-groups/{id}/effective-policy` adds `devices`. No migration, variable, secret or port, and nothing changes for devices.
  - **Changed:** `devices.held` marks every entry whose devices hold what they should as `current`, so there can be more than one, and the same hash can appear twice. Scripts that took the first `current` entry as the only one should add them up.
  - **Runs by itself:** with the server's update.
  - **By hand:** nothing.
  - **Rolling back:** the counts stay right; only the explanation is gone.

- **People's groups checked every day at Microsoft Entra ID** ([guide](WEB-ADMIN.md#checking-groups-every-day)). With it on, leaving a group counts within a day instead of at the next sign-in. Off by default (**Settings → Device users**, Owner). Migration `20270101000200_directory_group_check` adds three columns to `end_users` and the table `directory_group_checks`. No variable, secret or port.
  - **Runs by itself:** nothing until an Owner turns it on.
  - **By hand, if you want it:** give the app registration the Microsoft Graph application permissions `GroupMember.Read.All` and `User.Read.All` with admin consent, then turn the setting on. A firewall must let `mdm-api` reach the Graph address, as for people with too many groups for the sign-in token.
  - **Rolling back:** the older server doesn't check. Groups the check changed stay as they are until the person signs in; with a limit on their age, only sign-ins count again.

- **Certificate health shows the server's own certificates** ([guide](WEB-ADMIN.md#certificate-authorities)). **Settings → Signing keys and certificates → Certificate authorities** lists the certificate the device API, MQTT push, the silent sign-in address and the reverse proxy's files show right now, with the next renewal and the reason when a renewal fails; the home page and the banner warn when one needs you. `GET /api/v1/pki/health` adds `server_certs`. Migration `20270101000300_served_certs` adds the table `served_certs`; it holds no keys. No variable, secret or port.
  - **Runs by itself:** the services report within a minute of their start. How certificates are issued and renewed doesn't change.
  - **By hand:** nothing. If you use `MDM_TLS_CERT` or `MDM_SSO_DEVICE_CERT` with a certificate near its end, you now get a warning.
  - **Rolling back:** the older server ignores the table.

- **Application templates of your own** ([guide](APP-STORE.md#your-own-templates)). Make a template from scratch, as a copy, from tracked apps or from what a group's App Store offers, and export or import it as a file. Migration `20270101000500_own_app_templates` adds two tables. No variable, secret or port.
  - **Runs by itself:** nothing changes until you make a template. Templates applied before stay as they are.
  - **Fixed:** a ready-made template's app with several packages (Windows and Linux, or a Linux app of several packages) used one setting ID for all of them. Each further package now gets its own ID when it is added to the policy.
  - **By hand:** nothing. If `mydmctl app-templates status <group>` lists an app as `failed` because a setting appears twice, add that app to the policy from the catalog.
  - **Rolling back:** export your templates first; the older server doesn't show them. Apps already offered stay. Apps still waiting for their first version are offered without a category, and runtimes among them go into the App Store instead of being installed.

- **A second admin for roles and accounts** ([guide](WEB-ADMIN.md#a-second-admin-for-roles-and-accounts)). New server settings `roles.two_admin` (off, Owner) and `roles.request_hours` (24). Migration `20270101000600_role_requests` adds the table `role_requests`. Nothing changes while the setting is off.
  - **Changed only once it is on:** calls that make or change a role, account, API token or the single sign-on configuration can answer `202` with `request` instead of the usual answer, and refuse API tokens. Check scripts that make accounts or tokens before you turn it on.
  - **Runs by itself:** the migration.
  - **By hand:** nothing. To use it, add a second Owner account, make the emergency account, then turn it on.
  - **Rolling back:** the older release makes these changes at once again and ignores requests that wait. Turn the setting off first if you go back for good.

- **A script taken out of a policy no longer runs later** (fix, [guide](SCRIPTS.md)). A policy script set to run only when updates are allowed, and waiting for that, still ran once after an admin had taken it out of the policy. It is now skipped, with "the script is no longer assigned" as its result.
  - **Runs by itself:** with the agent's update.
  - **By hand:** nothing.
  - **Rolling back:** the older agent runs such a waiting script again.

- **Driver cleanup on Windows 10 and later** ([guide](DRIVER-UPDATES.md#remove-drivers-a-pc-no-longer-needs)). A Windows device's page shows under **Unneeded drivers** which driver packages from other makers the PC no longer needs. An admin can remove them there, or with the new setting **Driver cleanup** (`windows.driver_cleanup@1`). Its option to also remove Windows' record of devices unplugged long ago is off: a device plugged in again is then set up as new and may lose its own settings. No migration, variable, secret or port.
  - **Runs by itself:** devices report the list once their agent is updated. Nothing is removed until you ask for it.
  - **By hand:** nothing. To clean up automatically, add the setting to a policy and set **What to do** to remove.
  - **Rolling back:** older agents report the setting as unsupported and remove nothing. Packages already removed don't come back; Windows Update, MyDM or the maker provides them again.

- **Leave copies installed by hand alone** ([design](design/leave-manual-copies.md)). A new choice for apps that a policy installs or upgrades, off by default. One database migration runs by itself (`20261228000500_leave_manual_copies.sql`, a new column). No variable, secret or port.
  - **Runs by itself:** nothing changes for apps already in your policies: every copy is updated as before.
  - **By hand:** turn the choice on when you add an app to a policy, or on the app's row in the policy and publish. Update the agents first: older ones ignore it and still update every copy.
  - **Rolling back:** an older server keeps the setting in published policies. Apps that wait for their first approved version lose the choice.

- **Sharp app icons on enlarged displays** (fix). On Windows displays scaled above 100 %, the App Store and the MyDM window showed app icons blurred, because they were made for 100 % and then stretched. They are now made for the display, also when its scaling changes while the window is open. Comes with the agent update; nothing to do by hand.

- **Sharp icons for well-known apps** ([guide](WEB-ADMIN.md#icons-of-apps)). Apps tracked from a public feed whose own icon is small, missing or on a solid background show one that comes with MyDM, or, where the maker's rules allow no other, the platform's icon for their kind in place of a small or missing one. Any app whose feed has its icon on a solid background shows a sharp one with a shape of its own from its package, if there is one. Migration `20261230001300_substitute_icons` adds the column `substitute_icon` to `apps`, and `20261230001400_icon_backgrounds` the column `solid` to `icon_sizes`. The new setting **Sharp icons from MyDM** (`app_icons.substitutes`) is on. New optional variable `MDM_APP_LOGOS_DIR`, set in the image. No secret or port.
  - **Changed:** these apps look different in the console and the App Stores. With **Send new icons to devices** on, MyDM publishes new versions of the policies that offer them, with nothing but the icon changed.
  - **Changed:** well-known apps without an icon of their own show what they do instead of their category, for example an envelope for Gmail and a calculator for Google Calculator. If you replaced the icon of a category with your own picture, its apps keep showing yours.
  - **Changed:** unapproved apps in the App Stores show these icons too, or the picture for their kind of app. Windows and Linux PCs need the new agent for it, phones the new app; older ones keep the general picture. An installation without the image sets `MDM_APP_LOGOS_DIR` for `mdm-device` as well.
  - **Runs by itself:** within minutes after the upgrade.
  - **By hand:** nothing. To keep the small icons, turn the setting off. Icons from an app's own package stay in use then.
  - **Rolling back:** older servers keep showing these pictures until the app gets another icon. Turn the setting off and wait a few minutes before you roll back if you don't want that.

- **Descriptions and release notes of apps** ([guide](WEB-ADMIN.md#app-feeds-and-refresh)). An app without a description shows one of the same app from its group, another feed or another group, and a tracked app's page shows release notes when you ask for them. Migration `20261230001500_app_descriptions_and_history` adds `borrowed_description` and `borrowed_from` to `apps`, `source_id` to `feed_lookups`, and a function that finds packages by name. No variable, secret or port.
  - **Runs by itself:** within minutes after the upgrade. Descriptions reach devices when a policy that offers the app is next published; nothing is published for them alone.
  - **By hand:** nothing. Write your own description on an app's page where the text doesn't fit.
  - **Network:** for release notes the staging service also reads `changelogs.ubuntu.com`, `metadata.ftp-master.debian.org` and `api.github.com`. If your firewall blocks them, the notes show versions and addresses only, or an error for Ubuntu and Debian packages.
  - **Rolling back:** an older server ignores the new columns.

- **App icons in the Android App Store** ([guide](ANDROID-MANAGEMENT.md#apps)). Apps that aren't installed yet show their own icon once the phone has the new agent. No migration, setting, variable, secret or port.
  - **Runs by itself:** at the next sync after the agent's update each phone downloads the icons of the apps it is offered, at most 512 KB each and 64 MB together. Older agents keep showing the category's drawing.
  - **By hand:** nothing.
  - **Rolling back:** an older agent ignores the icons it finds in its folder.

- **Apps with an EXE installer are recognised by what they register** (28 Dec 2026). Feeds know only a package's title and version, and installers often write others under Apps and features. The agent now compares that list before and after an install, keeps the name and version the app's entry has, and counts them as the package's. No migration, variable, secret, port or setting.
  - **Runs by itself:** the agent learns an entry at the next install of the app. An app that fails today is tried once more after the update.
  - **winget's registry key:** a new version of a winget app carries the key its installer registers under, and agents of this release look for it where the name isn't found. Older agents ignore it.
  - **The console shows whether an app has worked:** the app's page and **Add to policy** say on how many devices a policy installed it, where it failed and why (`GET /api/v1/apps/{id}/outcomes`, `mydmctl apps outcomes`).
  - **An EXE installer that ends well but installs nothing** runs again after a day, not in every round, and the report names what it did add. Changed install options, another package or **Try again** in the App Store run it at once.
  - **Removing** an app that MyDM installed takes the entry its install added, also where its name differs from the setting's.
  - **By hand:** nothing. **Rolling back:** an older agent ignores what was learned and reports such apps as failed again.

- **Firefox, Thunderbird and similar apps from winget are found after they install** (fix, 27 Dec 2026). winget calls the package "Mozilla Firefox (en-US)", Windows lists it as "Mozilla Firefox (x64 en-US)", so devices reported "the installer finished but Mozilla Firefox (en-US) is not detected" although it was installed. Titles that end in the start of a version ("Python 3.14" for "Python 3.14.11 (64-bit)") are found now too. No migration, variable, secret, port or setting.
  - **Runs by itself:** updated agents find the installed app by its title, without installing it again.
  - **Removing apps takes nothing more than before:** a setting that removes an app, or removes people's own copies, still takes only names that go on after the title with a space, a bracket or a dash. What changes is the report: where a setting set to remove an app finds only a similar name ("Python 3.14.11 (64-bit)" for "Python 3.14"), it now fails with "found under a similar name, not removed" and that name, where it said compliant before. To remove that app, set **Installed name** to the name shown.
  - **By hand:** nothing. An **Installed name** set by hand keeps working.
  - **Older agents:** still don't find these apps. For them set **Installed name** to the name Windows shows, such as `Mozilla Firefox (x64 en-US)`.
  - **Rolling back:** an older agent reports these apps as failed again.

- **The MyDM tray icon comes back by itself** ([guide](WINDOWS-LINUX.md#what-users-see-the-mydm-tray-icon)). After Explorer or the Linux panel crashed, the icon could stay away until the next sign-in, and so did a tray that stopped. Now the tray puts its icon back, and the agent starts a stopped tray again for each person who is signed in. No migration, variable, secret, port or setting.
  - **Runs by itself:** with the agent's update.
  - **By hand:** nothing. Tell people who end the tray in Task Manager that it comes back; **Hide until next sign-in** in its menu keeps it closed.
  - **Rolling back:** the older agent starts the tray only at sign-in and after an update.

- **A reinstall can start the computer from the network by itself** ([guide](NETBOOT.md#starting-from-the-network-by-itself)). On UEFI computers with Windows or Linux, the page **Reinstall from the network** offers **MyDM restarts it now** and **By itself, the next time somebody restarts it**. No migration, variable, secret or port.
  - **Changed:** where the computer can do it, the page starts with **MyDM restarts it now** chosen. The question before it starts says that the computer restarts in a minute. Scripts that call `POST /api/v1/devices/{id}/reinstall` or `mydmctl devices reinstall` work as before: they only arm it. The two new choices need the permission to wipe devices, so the Helpdesk role still only arms.
  - **Runs by itself:** once a device has the new agent, it reports whether its firmware can do it. Until then the page says so and offers starting it by hand.
  - **By hand:** nothing. Computers with network boot turned off, or Secure Boot on, need that changed in their firmware setup first, as for any network install.
  - **Rolling back:** cancel armed reinstalls first. An older server doesn't take a one-time start back, but the agent does when its time is over, and a computer that starts from the network without an armed reinstall starts its own disk.

- **Flat MyDM pictures at the Windows 10 and 11 sign-in** ([guide](WINDOWS-LINUX.md#signing-in-with-a-mydm-account)). The tile **Sign in with your work account** and the pictures of the accounts it makes have no gloss any more, like the MyDM icon. Windows 7 to 8.1 and Linux keep the glossy ones. No migration, variable, secret, port or setting.

## 26.12.28

- **History in the App Store** ([guide](APP-STORE.md#history), contract §72). The stores on Windows, Linux and Android list what was installed, updated and removed on the device in the last year. No migration, variable, secret or port.
  - **Runs by itself:** each device starts its history with the agent's update. What was installed before is not listed.
  - **By hand:** nothing. The history stays on the device and is not sent to the server.
  - **Failed installs:** the stores give the common reasons in the user's language, and an app your policy installs keeps saying why it failed while the next try waits (Android's store said only that it waits). In the console, the text of an installer that printed nothing no longer ends in a colon ("installer exited 1603" instead of "installer exited 1603: "): adjust a script or search of yours that looks for the old text.
  - **Rolling back:** an older agent ignores the history and doesn't add to it. After the next update it goes on, for as long as the entries are younger than a year.

- **App Store installs go on after a restart** ([guide](APP-STORE.md#apps-that-need-a-restart), contract §71). An app whose installer needs a restart waits for it, shows that in the App Store with **Restart now**, and is finished afterwards. The new setting type `desktop.startup_install@1` can do the restart by itself, finish before the sign-in on Windows, and install missing required apps and Windows updates at every start before the sign-in. No migration, variable, secret or port.
  - **Runs by itself:** with the agent's update, for apps asked for afterwards. The computer never restarts by itself unless a policy has the setting.
  - **By hand:** nothing. Add the setting to a policy if you want automatic restarts.
  - **Older agents:** report the setting as not supported and stay compliant.
  - **Rolling back:** an older agent drops requests that wait for a restart; ask for the app again in the App Store. An older server refuses to publish policies with the new setting type: take it out first.

- **Icons for drivers and firmware in the App Store** ([guide](APP-STORE.md#app-store-icons)). They show the category of the driver, such as graphics card, sound or network, in the App Store and its history. There are also icons for apps for file transfer, cloud storage and remote control. All 18 new icons are in every icon set. No migration, variable, secret or port.
  - **Runs by itself:** with the agent's update.
  - **By hand:** nothing. Your own icon package or pictures can replace the new icons too (**Own icons** in the policy's **Agent app on the device** setting); until they do, the set's own are shown.
  - **Rolling back:** an older server refuses to publish a policy that replaces one of the new icons: take that picture out first.

- **Windows updates in the App Store** ([guide](APP-STORE.md#windows-updates), contract §72). On Windows the App Store lists the computer's Windows updates below the apps: those that wait, are being installed or failed, and the ones installed last. Its history has those of the last year. No migration, variable, secret or port.
  - **Runs by itself:** with the agent's update. Nobody can start or stop an update there.
  - **By hand:** nothing.
  - **Rolling back:** an older agent doesn't list them; entries already in the history stay until they are a year old.

- **Choose how apps are shown** ([guide](WINDOWS-LINUX.md#app-store)). On Windows the App Store has a **View** button with large icons, tiles, a list and details, and on Windows 10 and 11 so do the apps in the MyDM window. Each person's choice is kept in their own profile (`tray.json`). No migration, variable, secret or port.
  - **Runs by itself:** until somebody picks a view, both windows look as before. **Available** in every store, Android's too, no longer counts apps that only the organization installs.
  - **By hand:** nothing.
  - **Rolling back:** the older programs ignore the choice.

- **Windows programs whose uninstaller asks questions** can be removed with switches you give ([guide](WEB-ADMIN.md#remove-an-installed-app-through-a-policy)): new optional field `silent_uninstall` of **Remove apps**.
  - **Runs by itself:** devices report what kind of uninstaller each program has. Before running a program's quiet uninstall command as SYSTEM, they now check that ordinary users can't change it. **Remove apps** can therefore report a program as failed that it removed before, with the reason.
  - **By hand:** nothing.
  - **Older agents:** ignore the switches and report *no silent uninstaller*, as before.
  - **Rolling back:** an older server keeps the switches in published policies, and devices keep using them.

- **Antivirus trials and other programs that refuse a silent removal** ([guide](ANTIVIRUS.md#remove-a-trial-that-came-with-the-pc)): new optional field `ask_person` of **Remove apps**, and the policy template **Remove antivirus trials (Windows)**.
  - **Runs by itself:** nothing until a policy uses it. The person at the PC then gets a message and opens the program's own uninstaller from the MyDM menu.
  - **By hand:** nothing.
  - **Older agents:** ignore the field and report the program as not removed.
  - **Rolling back:** published policies keep the field, and devices keep using it.

- **McAfee's removal tool for the person at the PC** ([guide](WEB-ADMIN.md#remove-an-installed-app-through-a-policy)): new optional field `removal_tools` of **Remove apps**, for antivirus programs that can't be removed silently.
  - **Runs by itself:** migration `20261230000100` adds the table `removal_tools`. Staging downloads the tool from `download.mcafee.com` when a policy first names it, and again after 30 days when such a policy is published; nothing is downloaded before.
  - **By hand:** where the server has no internet, or staging runs on a machine of its own, download the tool from McAfee and run `mydmctl apps removal-tools mcafee --file MCPR.exe`.
  - **Older agents:** ignore the field and report *no silent uninstaller*.
  - **Rolling back:** an older server ignores the new table; published policies keep offering the tool.

- **Installed apps are a view of the catalog** ([guide](WEB-ADMIN.md#installed-apps-on-devices)). The page **Apps → Installed** is now **Apps → Catalog → On devices**, and the catalog's filter **Seen on devices, not in the catalog** is there too, as **Show: Not in the catalog**. Each app has the button that fits it best, and the rest in its **…** menu.
  - **Runs by itself:** with the server's update. Bookmarks of the old page open the new view.
  - **By hand:** nothing.
  - **Rolling back:** the page **Installed** is back. Nothing stored changes.

- **A version opens the devices that have it** ([guide](WEB-ADMIN.md#installed-apps-on-devices)). Versions with a number of devices, in the installed apps, on an app's page, under **Security tools** and of the MyDM agent, open the device list with only those devices.
  - **API:** `GET /api/v1/devices` takes `app_key`, `app_source`, `app_id` or `security_product`, each also with `app_version`, and `agent_version`; with `counts=true` it answers the app's name as `app_name`. `mydmctl devices list` gains `--app-key`, `--app-version` and `--agent-version`.
  - **Runs by itself:** with the server's update.
  - **By hand:** nothing.
  - **Rolling back:** the versions are plain text again. Nothing stored changes.

- **Android apps from the catalog into a policy** ([guide](ANDROID-MANAGEMENT.md)). Adding an app tracked from F-Droid to a policy failed (`"format" is a required property`), alone or with others, and Google Play apps were refused too. Both can now be added to be installed or to be offered in the App Store.
  - **Runs by itself:** with the server's update. No agent change.
  - **By hand, if you used the workaround:** an F-Droid app you added with **Managed app (Android)** doesn't move to new versions by itself. Publish the policy without that setting, add the app from the catalog, and only then move the device groups to the newest version.
  - **Rolling back:** policies keep the apps; the older console can't add more of them.

- **MyDM in the Windows Start menu opens the new window** (fix, [guide](WINDOWS-LINUX.md#desktops)). The entry opened the older window while the tray icon opened the new one. On Windows before 10 1809 it stays the older window. No migration, variable, secret, port or setting.
  - **Runs by itself:** with the agent's update.
  - **Rolling back:** the older agent opens the older window again.

- **Linux apps for GNOME, KDE and Xfce** ([guide](WINDOWS-LINUX.md#apps-for-gnome-kde-and-xfce)). The App Store and the MyDM window are now apps of the desktop, each in a package of its own: `mydm-agent-gnome`, `mydm-agent-kde` and `mydm-agent-xfce` (.deb and .rpm, x86_64 and aarch64). The release page and the offline bundles hold these 12 files more. No migration, variable, secret, port or setting.
  - **Runs by itself:** devices with the tray update as always. The new agent then installs the package for each desktop it finds, within an hour or two, with the distribution's package manager. That downloads the libraries the app needs from the distribution's repositories. Update times you set for devices count for this too.
  - **By hand:** if you sign agent releases yourself, sign the new packages with them ([server/README.md](../server/README.md)); without them devices keep the pages. Sites without internet access need the distribution's packages in their mirror.
  - **Not everywhere:** KDE needs Plasma 6 (Ubuntu 26.04, Debian 13 or Fedora 40 and newer). Where a library is missing, the page opens as before, and the reason is in `/var/lib/mydm/update/update.log`.
  - **Rolling back:** the older agent leaves the packages installed and opens the pages. Remove them with `apt remove` or `dnf remove` and the package's name.

- **Apps installed for one person instead of everyone** ([design](design/install-scope-mismatch.md)). The new agent tells whom a Windows app is installed for, and shows it in a device's software list.
  - **Runs by itself:** an app that a policy installs for all users, but that is there only for one person or the system account, is installed for everyone; the system account's copy is removed first. That also holds for policies published earlier. Apps you add to a policy from now on also remove people's own copies of the same or an older version.
  - **By hand:** for apps already in your policies, turn on **Remove people's own copies** in the app's setting and publish, if you want that.
  - **Rolling back:** older agents ignore the setting. Copies that were removed don't come back.

## 26.12.27

- **The host updater no longer upgrades after a failed database backup** (fix). When `pg_dump` failed, [`mdm-host-update.sh`](../deploy/mdm-host-update.sh) didn't notice: it kept an empty or broken backup file and went on with the update. It now stops before it changes anything, removes the broken file and reports the update as failed. No migration, variable, secret or port.
  - **By hand, before you approve the update** (or before its set hour, if updates are approved automatically)**:** only if you use the host updater. Replace `mdm-host-update.sh` on the container host with this release's `deploy/mdm-host-update.sh`; the server can't do that for you, and the old script would make the backup for this very upgrade.
  - **Check the backups you have:** a complete one ends with a line that says so. This must print `PostgreSQL database dump complete`: `gzip -dc /var/backups/mydm/<file>.sql.gz | tail -n 10 | grep "dump complete"`. If it prints anything else or nothing, that file can't be restored: make a new backup.
  - **Rolling back:** the new script works with older servers too.

- **The web admin stopped answering for up to 30 seconds** (fix). In 26.12.26, opening a policy or changing its apps on a server with about nine or more device groups could use up the database connections of the admin API, and changes made in that moment were not saved. No migration, variable, secret, port or setting.
  - **Runs by itself:** with the server's update; agents need nothing.
  - **By hand:** if you saw "The server isn't working properly" in the web admin, check that your last change is there.
  - **Rolling back:** 26.12.26 has the fault again; 26.12.24 doesn't have it.

- **Deleting a device user who has signed in to web apps or has second factors works** (fix). It failed with an internal error, and nothing was changed. Now their single sign-on sessions and tokens end and are deleted with them, and a hardware token assigned to them is free again. No migration, variable, secret or port.
  - **Changed:** a person with sign-in factors in use can't be deleted before the factors are reset (**Reset** on their page), so that their devices drop the factors too.
  - **Runs by itself:** everything.
  - **Rolling back:** the error is back; nothing else changes.

- **The App Store on devices also lists the apps a policy installs by itself** ([guide](APP-STORE.md#what-users-see)). Until now it showed only apps offered for people to pick, so a device whose apps are all **Install everywhere** had an empty store. Those apps are now listed as **Installed by your organization**, or **Waiting to be installed**, without a button.
  - **Runs by itself:** on Windows, Linux and Android, once the device has the new agent. Offered apps look and work as before.
  - **Icons:** those apps carry their catalog icon in the policy, as offered apps do, so the store shows it before the app is installed. Within minutes after the upgrade the server publishes each assigned policy that installs apps once more with nothing but the icons added, and moves the groups that were on the latest version to it; nothing is installed again. A group on an older version stays on it. A policy with a draft, or whose latest version no group uses, gets the icons with its next version. The setting **Send new icons to devices** (`app_icons.publish`) turns this off.
  - **By hand:** nothing. Where people shouldn't see the store at all, turn off **Show the app store** (`mdm.agent_ui@1`).
  - **Rolling back:** the older agent's store lists offered apps only.

- **Apps follow the server's approval setting** ([guide](WEB-ADMIN.md#app-updates)). **Settings → App updates → Approval** was only copied to an app when it was added, so changing it left every existing app as it was. An app now follows the setting unless it has a rule of its own, and a policy's list of apps says which. Migration `20261230001100_approval_follows_setting` adds the column `approval_follows` to `app_sources`. No variable, secret or port.
  - **Changed:** changing the setting now changes the rule of every app that follows it. With **Approved automatically after the quarantine**, their versions that already waited out the quarantine are approved within minutes.
  - **Runs by itself:** apps added after the upgrade follow the setting unless you pick a rule. Apps you already have keep the rule they have, as their own: the server can't tell a rule you chose from the old default.
  - **By hand, if you want it:** let your existing apps follow the setting under **Settings → App updates → Apps with their own approval rule** (all at once, or untick some), or with `mydmctl apps follow-approval --all`.
  - **Rolling back:** each app keeps the rule it has at that moment, and the older server copies the setting to new apps only.

- **A policy shows its pending apps at once** ([guide](WEB-ADMIN.md#apps)). An app added to a policy before any of its versions was approved was listed only in **Apps in this policy** (now **Apps and settings**), after the others, while the rest of the page said the policy had no settings. It is now first in that list, among the settings of the next version and under **Pending apps** in the page's side list, with what it waits for and, as was missing before, when its quarantine ends. **All policies** counts them. An app's rule for new versions is plain text now ("New versions: you approve them") instead of a ticked label, and **Add by package ID** follows the server's **Approval** setting unless another is picked.
  - **Runs by itself:** with the server's update, also for apps added before. Devices still get only approved versions.
  - **By hand:** nothing.
  - **Rolling back:** the older console lists them only in **Apps in this policy**.

- **A removal that isn't published yet is shown, and MyDM's own versions no longer block a draft** ([guide](WEB-ADMIN.md#apps)). Taking an app out of a policy saves a draft; devices keep the app until the draft is published. The catalog and the policy's page now say so. When MyDM publishes a version by itself in the meantime, for instance because an app was approved, the draft takes that change along instead of becoming outdated. No migration, variable, secret or port.
  - **Runs by itself:** for versions MyDM publishes after the upgrade.
  - **By hand:** a draft that is outdated already stays so: open the policy, compare, and save the draft on the latest version once.
  - **Rolling back:** drafts stay as they are; later versions outdate them again.

- **Several apps at once, and one page for Catalog and Updates** ([guide](WEB-ADMIN.md#several-apps-at-once)). Tick apps in the catalog to add them to a policy, remove them, set how new versions are approved, or deploy the newest versions urgently. **Apps → Updates** is part of **Apps → Catalog** now, and an app's page starts with its settings, in sections that open and close. New API requests: `POST /api/v1/apps/add-to-policy`, `/apps/remove-from-policies`, `/apps/approval-rule` and `/apps/urgent`. No migration, variable, secret or port.
  - **Runs by itself:** old addresses and bookmarks open the matching view. No app's approval rule changes by the upgrade.
  - **By hand:** nothing. The app blocklist is now under **Settings → App updates**, and the approval rules for Windows updates are under **Settings → Windows update catalog**.
  - **Rolling back:** the older console has both pages again. Rules and policies set for several apps stay as they are.

- **An app's page names the devices of each version** ([guide](WEB-ADMIN.md#app-updates)). **On devices** showed only how many devices have a version. It now lists them, each opening its page. `GET /api/v1/app-updates/sources/{id}` adds `on` to each entry of `installed`, for callers who may see devices. No migration, variable, secret or port.
  - **Runs by itself:** with the server's update.
  - **By hand:** nothing.
  - **Rolling back:** the page shows only the numbers again.

- **Helm apps updated with their settings kept** ([guide](CONTAINER-HOSTS.md#updating-helm-apps-you-installed-yourself), [design](design/helm-and-container-updates.md)). Helm chart repositories are a new kind of app feed, and the new setting `linux.helm_release@1` updates Helm apps that are already on a Linux device's cluster. No migration.
  - **Runs by itself:** nothing changes until an admin tracks a chart. Staging then downloads the charts of versions it finds and once Helm itself from `https://get.helm.sh` (checked against a built-in SHA-256, about 125 MB for both processors).
  - **By hand:** let staging reach `get.helm.sh` and the chart repositories if a proxy limits where it may go. Without Helm from there, devices use a Helm of their own, 3.14 or newer.
  - **Older agents:** list Helm apps, or report that they don't, and can't update them: **Manage** is off until the agent is updated.
  - **Rolling back:** remove the `linux.helm_release@1` settings and the Helm feeds first, since an older server doesn't know either. The apps keep running.

- **Windows Update follows a changed update server without a restart of the PC** ([guide](WINDOWS-LINUX.md#managing)). When the address or another field of `windows.update_source@1` changes, the agent restarts the Windows Update service, but only while Windows isn't installing updates. Until then the setting says that Windows Update uses the new settings once its service restarts. No migration, variable, secret or port.
  - **Runs by itself:** everything, once the PC has the new agent.
  - **Rolling back:** an older agent changes the address as before, and a running Windows Update takes it at its next start.

- **MSI apps from feeds install for all users** ([guide](APP-STORE.md)). An MSI built for one person was installed into the system account's own profile: MyDM reported it as installed, but nobody could open it, or the installer refused with error 1603. Such apps now carry the MSI property `ALLUSERS=1`. No migration, variable, secret or port.
  - **Runs by itself:** apps you add to a policy, and app versions rolled out, after the upgrade. Published policies stay as they are until then.
  - **By hand:** for an app a device reports as installed but nobody finds there, publish the policy with the app's **Action** on **Uninstall**, let the devices report, then set it back to **Install** with **Install for** on **All users**.
  - **Rolling back:** policies keep the property, and older agents understand it.

- **The App Store and the MyDM window open on Linux without a web browser** (fix, [guide](WINDOWS-LINUX.md#desktops)). Both are pages the browser shows. On a desktop with no browser installed nothing opened, and nothing said why. They now open in a window of their own there. No migration, variable, secret, port or setting.
  - **Runs by itself:** with the agent's update. The .deb recommends `gir1.2-webkit2-4.1` and `python3-gi` where no browser is installed.
  - **By hand:** nothing on Ubuntu's own desktop. Where those two packages are missing, install them or a browser.
  - **Rolling back:** the older agent needs a browser again.

- **Pick from a list instead of typing** ([guide](WEB-ADMIN.md#picking-from-a-list)). Console fields that take the name of something the server knows (a device group, a device, an account, an app, a time zone) now offer a list with a search box. `GET /api/v1/settings` adds `kind.pick` to text settings that have one.
  - **Runs by itself:** saved values stay as they are and mean the same. A saved name that no longer exists is marked in the field, and stays until you change it.
  - **By hand:** nothing.
  - **Rolling back:** the fields are typed again; what you picked stays.

- **Fix it opens the place that fixes the problem** ([guide](UPDATES.md#after-the-upgrade)). Under **Settings → MyDM updates → After the upgrade**, each check that needs attention links to a section with a description and a **Fix it** button, or with the steps where only you can do it. `GET /api/v1/upgrade` gives each check a more exact `link` and an optional `fix`. No migration, variable, secret or port.
  - **Runs by itself:** with the new release.
  - **By hand:** nothing.
  - **Rolling back:** the links lead to the whole Settings page again.

- **Diagrams of how things work in the console** ([guide](WEB-ADMIN.md#how-a-page-works-and-who-may-do-what)). An info icon beside a page's title shows the page's process, which steps you can do, and which roles can do the others. No migration, variable, secret or port.
  - **Changed:** every console account and API token can now read which roles exist and what each allows (`GET /api/v1/me/roles`), including custom roles and their names. It doesn't show who has a role. So don't put anything confidential into a custom role's name.
  - **Runs by itself:** with the server's update.
  - **By hand:** nothing.
  - **Rolling back:** the icons disappear.

- **CA certificates are checked before a policy makes devices trust them.** Publishing refuses a certificate that isn't a CA's, and one in the trusted root store that isn't self-signed.
  - **By itself:** policies you already have keep working, and can be published again: a certificate the policy already has only shows a warning.
  - **By hand:** nothing. If a script adds an intermediate as a root on purpose, let it send `"trust_anyway": true` with that certificate.
  - **Rolling back** needs nothing: older servers and agents ignore the new field.

- **App icons in full size, read in the background** ([guide](WEB-ADMIN.md#icons-of-apps)). The server keeps icons up to 512 pixels in every size, in the database, reads packages of any size from a queue, and refreshes icons. Migration `20261230000200_package_jobs` adds the tables `icon_pictures` and `package_jobs` and columns to `package_icons` and `apps`. New settings under **Settings → App icons**; no variable, secret or port. The database grows by about 0.2 MB for each app.
  - **Changed:** MyDM publishes a new version of assigned policies by itself when the icon of an app they offer changes, with nothing but the icon changed. To keep publishing by hand only, turn off **Send new icons to devices**. The settings page has it once the server is upgraded, and the first icons go out after five minutes at the earliest.
  - **Changed:** the answer to an upload (`POST /api/v1/apps/desktop`, `/apps/android`) names the icon only when the package was read before. Scripts that need it ask `GET /api/v1/package-jobs/{package}` until `done` is true.
  - **Runs by itself:** after the upgrade the server reads the packages of all apps once more for the larger icons, small ones first and large ones when it is quiet. Policies that offer apps get new versions during that time, and devices download the new icons.
  - **By hand:** nothing.
  - **Rolling back:** icons and policies stay as they are, and older servers use them. The two tables are left unused.

- **Hyper-V guest services on Linux** ([design](design/virtual-machine-guests.md)). `linux.vm_guest_tools@1` now starts the Hyper-V daemons in the round that installs them, and on Ubuntu installs `linux-cloud-tools-common` with the tools of the running kernel instead of `linux-cloud-tools-virtual`, which brought a whole new kernel with it. No migration, variable, secret or port.
  - **Runs by itself:** after a kernel update the agent installs that kernel's tools. Packages that came with the recipe's own are removed with them when the setting is dropped; kernels and imported signing keys never are.
  - **By hand:** nothing. On Ubuntu machines that got `linux-cloud-tools-virtual` from an older agent, it and the kernel it brought stay when the setting is dropped; remove them with apt if they aren't wanted.
  - **Rolling back:** the older agent starts the daemons only after a restart, and keeps the packages when the setting is dropped.

## 26.12.26

- **The App Store on Windows survives agent updates.** Updating the Windows agent could delete the App Store app (`C:\Program Files\MyDM\store\MyDM.Store.exe` and its files). **MyDM App Store** and the MyDM window then opened in their older look, made for Windows 7 to 8.1. The MyDM window also has an **Open App Store** button now. No migration, variable, secret or port.
  - **Runs by itself:** the update to this release puts the missing files back, and later updates keep them.
  - **By hand:** nothing.
  - **Rolling back:** the older package can delete the store app again. The older window then opens instead.
- **A clearer MyDM window** ([guide](WINDOWS-LINUX.md)). The **Settings** tab shows app and certificate names instead of internal ids, problems first with their reason, and apps as pending upgrade, required and available. For this the agent tells the signed-in person's window each app's name, the version the policy wants, the installed version and the app's catalogue ID. No migration, variable, secret or port.
  - **Changed:** on Windows 10 (1809 and later) and 11 the MyDM window and the App Store have a new look, after Microsoft's WinUI 3 Gallery: navigation on the left, light, dark and high contrast. On Windows 7 and 8 the MyDM window has the App Store's header.
  - **Changed:** the App Store no longer offers **Update** for an app that updated itself past the policy's version; it shows as installed. Where MyDM installed the newer version and the policy goes back, it still does.
  - **Changed:** on Windows the window, the tray and the App Store follow the language Windows is shown in, no longer the regional format. A language picked in the tray's **Language** menu stays.
  - **Runs by itself:** with the agent's update.
  - **By hand:** nothing.
  - **Rolling back:** the older window opens again.

- **Smaller Windows agent.** The App Store app no longer brings along Microsoft's language files for about 75 languages MyDM isn't translated into, nor parts of the Windows App SDK it never uses. Its folder shrinks from about 58 to 46 MB. People with another display language see MyDM in English, as before. No migration, variable, secret or port.
  - **Runs by itself:** the update removes the files earlier versions left.
  - **By hand:** nothing.
  - **Rolling back:** the older package puts them back.

- **Kernel parameters go back when a policy stops naming them.** Until now a parameter of the Linux or FreeBSD kernel parameters setting kept its value while the setting still named others.
  - **Runs by itself:** for parameters that a policy stops naming after the agent's update, they go back to what they were before MyDM. One dropped earlier goes back at the first round after the update; a file in `/etc/sysctl.d` always wins.
  - **By hand:** nothing.
  - **Rolling back:** nothing changes.

- **User groups** ([guide](WEB-ADMIN.md#user-groups)). Policies can follow a person to all their devices. Migration `20261227000300` adds the columns `device_groups.kind` and `.description` and the tables `user_group_members` and `identity_group_mappings`. New settings `identity.helpdesk_assigns_group_users` (off) and `identity.groups_max_age_days` (0). No variable, secret or port.
  - **Runs by itself:** the migration. Nothing changes until you make a user group and attach a policy.
  - **By hand:** nothing. Once user groups carry policies, Helpdesk can't assign devices to the people in them, since that changes the device's policies; an Owner can allow it under **Settings, Device users**.
  - **Older agents:** devices with an agent before 26.12.17 get only their device group's policies, because they couldn't let go of a person's policies again. Their page says so, and they stay compliant.
  - **Rolling back:** the older release shows user groups as device groups without devices, and devices drop the policies they got through them at their next sync. It also adds MyDM's own policies to them; after the next upgrade the server takes those off again. Don't enroll devices into those groups while the older release runs.

- **Apps without an installer** ([guide](APP-STORE.md#apps-without-an-installer)). Zip files and single programs from Chocolatey, winget or your own upload install on Windows with the new setting type `windows.archive_app@1`. No migration, variable, secret or port.
  - *By itself:* staging reads the tracked versions once more that waited in review because they had no installer. They stay in review and say that MyDM can install them now. Agents get the feature with their update; older ones report the setting as not supported and stay compliant.
  - *By hand:* nothing. Approve such versions if you want them, and add the app to a policy.
  - *Rolling back:* an older server refuses to publish policies with the new setting type; take the apps out of them first (tick **Uninstall when this setting is removed** to remove them from PCs).

- **Firmware updates on Linux** ([guide](DRIVER-UPDATES.md#firmware-of-linux-devices)). Firmware for docks, disks, mainboards and other parts of Linux PCs, approved per group on the **Driver updates** page. Migration `20261227000400` adds the tables `firmware_lookups`, `firmware_releases` and `firmware_catalog_status` and lets update approvals name firmware.
  - **Runs by itself:** the migration. Once an updated agent reports firmware, staging reads the Linux Vendor Firmware Service's list once a day. Nothing is installed until you approve it. Tested on fwupd's emulated device only, not on real hardware: try each update on one PC you can spare first.
  - **By hand:** let the staging service reach `cdn.fwupd.org`, `fwupd.org` and `r2.fwupd.org` over HTTPS if a firewall limits it. Turn off **Look up driver updates** to stop the lookups.
  - **Older agents:** they report no firmware and aren't counted.
  - **Rolling back:** take firmware approvals back first. The older release leaves them alone, but shows them without a name.

- **Asking before updates and restarts on Windows and Linux** ([guide](WINDOWS-LINUX.md#ask-before-updates-and-restarts), contract §56.6). `mdm.install_prompts@1` now also works on computers with a desktop. No migration, variable, secret or port.
  - **Runs by itself:** nothing changes until a policy sends the setting to Windows or Linux. A published policy that has it for Android keeps going to Android only.
  - **By hand:** to use it on computers, add their platforms to the setting and publish. Update the agents first.
  - **Older agents:** report it as not supported, which counts as compliant, and install and restart as before.
  - **Rolling back:** take Windows and Linux out of the setting's platforms before you go back to an older server.

- **Demo servers have a release key** ([guide](UPDATES.md)). Demo mode makes the key that signs agent updates with its other demo keys. Real installations are not affected.
  - **Runs by itself:** on new demo servers. Existing ones keep the keys they have.
  - **By hand:** nothing. An existing demo server needs a release key made as before.
  - **Rolling back:** nothing changes.

- **Command results over MQTT.** A device that reports an unenroll or a wipe over MQTT is now retired as it is over HTTPS. MyDM's own agents report over HTTPS and were never affected.
  - **Runs by itself:** migration `20261227000500` allows one more kind of entry in `ingest_queue`; the MQTT service's database login loses the rights to change commands and write the audit log, and may add entries to that queue instead.
  - **By hand:** nothing.
  - **Rolling back:** results that came over MQTT and were not worked off yet are tried again and then listed as failed; the older release records new ones itself.

- **CA certificates from a file** ([guide](WINDOWS-LINUX.md#managing)). CA certificates can be imported from PEM, CRT, CER, DER, P12 and PFX files, also with a whole chain. The file is opened in the browser; its password and private key are never sent. No migration, setting, variable, secret or port.
  - **Runs by itself:** nothing.
  - **By hand:** nothing.
  - **Rolling back:** certificates imported this way stay; the older console only can't import from a file.

- **Remove an installed app through a policy** ([guide](WEB-ADMIN.md#remove-an-installed-app-through-a-policy)). New button in the lists of installed apps, `POST /api/v1/installed-apps/remove` and `mydmctl apps remove-installed`.
  - **Runs by itself:** nothing is removed until an admin does it. A policy can no longer uninstall MyDM's own agent (**Remove apps** with a name such as `MyDM*`, or its Linux package); unenroll the device instead.
  - **By hand:** nothing.
  - **Older agents:** carry out the removals too, since the settings behind them are not new. Windows 7, 8 and 8.1 report **Remove apps** as `unsupported`.
  - **Rolling back:** published removals stay in their policies and keep working.

- **App Store in every app launcher** ([guide](APP-STORE.md#what-users-see)). **MyDM App Store** is in the applications menu on Linux desktops and, as **MyDM Store**, in the launcher on Android (work apps on a phone with a work profile), as it already was in the Windows Start menu. No migration, variable, secret or port.
  - **Runs by itself:** the entry appears once the device has the new agent. Where a policy turns **Show the app store** off, the entry is removed, on Windows too.
  - **By hand:** nothing. On a shared Android home screen, the new icon is in the app list, not on the home screen.
  - **Rolling back:** the older Linux and Android agents have no such entry. On Windows, an entry removed by policy comes back with the older MSI and stays.

- **Shorter automatic device names** ([guide](WEB-ADMIN.md#name-devices-by-themselves)). Naming templates have the new placeholders `{maker}` and `{shortmodel}` (*asus-z13*), a text for what is unknown (`{initials|pc}`) and `{hostname:once}`, which leaves out what the name says already. No migration, variable, secret or port.
  - **Runs by itself:** nothing is renamed. Existing rules and templates give the same names as before.
  - **By hand:** nothing. To use them, change the template under **Devices → Device naming** or in the policy.
  - **Rolling back:** the older release can't read a template with the new parts. Devices keep their names, and new ones under that rule aren't named. Put the old template back first.

- **Install commands and messages name only an address that resolves** ([guide](REVERSE-PROXY.md#with-one-dns-name)). For servers whose devices use `mydm-device.<console name>`: the install commands and the enrollment link for personal phones show the console's address, and so do error messages on devices. No migration, variable, secret or port.
  - **Runs by itself:** new commands fetch a script of their own (`/mdm/v2/install.sh`, `/mdm/v2/install.ps1`), which gives the agent the devices' name, so older agent packages enroll too. Enrollment links and printed QR codes made before the upgrade keep working, and so do install commands, as long as the server offers the same agent packages. Without `MDM_BOOTSTRAP_URL`, devices now fetch the install script and the Android app from the console's address.
  - **By hand:** make new install commands once the server offers new agent packages, as after every agent update: a command carries the hash of its script, the script the hashes of the packages it may install, and a command never runs a script it doesn't know. If your proxy's console host doesn't pass `/mdm/` on to the device port, add that (it is in the guide) or set `MDM_BOOTSTRAP_URL`.
  - **Rolling back:** make new install commands and enrollment links again: the older release doesn't know the new ones.

- **Apps of a policy in one list** ([guide](WEB-ADMIN.md#apps)). A policy's page lists apps that wait for their first approved version with the others, and shows a tracked app's setting as one short row. No migration, variable, secret or port.
  - **Runs by itself:** published policies don't change; only the page looks different. Apps that couldn't be added to a policy earlier show up as **Not added**, with the reason.
  - **By hand:** nothing. Take a **Not added** app off the list with its bin, or add it again.
  - **Rolling back:** nothing to do.

- **MSI or EXE for winget apps** ([guide](APP-STORE.md#msi-or-exe)). Tracked apps keep taking the MSI until you choose the EXE on the app's page.
  - **Rolling back:** the older release ignores the choice and takes the MSI for new versions; approved versions stay.

- **winget goes before Chocolatey** ([guide](APP-STORE.md#order-of-feeds)). **Changed default:** where both surely have the same app, installed apps now suggest the winget package, and **Track app** on the Chocolatey package ticks the winget one instead. **Add to policy** offers the winget one first.
  - **Runs by itself:** the migration `20261227000200_feed_order`. Apps you track already stay with their feed, versions, approvals and policies.
  - **By hand:** nothing. To prefer another feed, change **Settings → App feeds → Order of feeds**.
  - **Rolling back:** the older release ignores the order.

- **Blocked rpm driver packages on dnf 4** ([guide](DRIVER-UPDATES.md)). A block of a driver package holds it with `dnf versionlock`, which on Rocky, RHEL and other dnf 4 systems needs the plugin `python3-dnf-plugin-versionlock`. Automatic setup of what settings need has a new recipe, `dnf-versionlock`, for it.
  - **Runs by itself:** devices whose block failed for lack of the plugin say so with the recipe's name, and stop trying every round to undo a hold that never was.
  - **By hand:** where `mdm.device_setup@1` reports only, install the plugin on those devices or allow the recipe. Debian, Ubuntu, SUSE, FreeBSD and dnf 5 need nothing.
  - **Rolling back:** the older agent fails the block again where the plugin is missing; an installed plugin stays.

- **USB device control on Windows and Linux** ([guide](USB-CONTROL.md), contract §59). New setting type `desktop.usb_control@1`, device route `POST /device/v1/usb/events`, admin routes under `/api/v1/usb` and `/api/v1/devices/{id}/usb`, permissions `usb.view` (every built-in role) and `usb.manage` (Owner, Admin, Helpdesk), settings `usb_control.request_expiry_hours` and `history.usb_event_days`. Migration `20261227000100` adds the tables `usb_events` and `usb_requests`. No variable, secret or port.
  - **Runs by itself:** the migration; nothing changes on devices until a policy carries the setting. The Linux agent's package rewrites its systemd unit with an `ExecStopPost` line (`mydm-agent usb-release`), so ports take new devices again when the agent stops; Yocto images get it with the next build of `meta-mydm`.
  - **By hand:** custom roles get `usb.view` and `usb.manage` only if you add them. A Windows Administrative Templates setting that already writes `DeviceInstall\Restrictions` conflicts with the new setting (it reports `failed` and names the values): use one of the two.
  - **Older agents:** report the setting as not supported, which counts as compliant, and never call the new route.
  - **Rolling back:** take the setting out of your policies first and let devices sync (Windows' device installation restrictions and the Linux port settings are put back); the older release leaves the two tables unused.

- **eBPF enforcement on Linux** ([design](design/linux-enforcement-with-ebpf.md)). The Linux agent (x86_64 and aarch64 packages) carries BPF LSM programs: `desktop.app_control@1` `enforcement.linux` gains `ebpf_only`, and `auto` (the default) and `ebpf` now use eBPF where the kernel runs it, with fanotify for programs not decided yet and fanotify alone elsewhere; new option `linux.ebpf_boot`; new inventory section `kernel_security`. No migration, variable, secret or port.
  - **Runs by itself:** the agent loads its programs at start and keeps them only when a self-test shows they run; then read-only USB disks also refuse writes in the kernel. App control lists in enforce mode with `auto` start using eBPF on such kernels (the Red Hat family by default) with no change to what is allowed or blocked; set `fanotify` to keep the old mechanism.
  - **By hand:** on Ubuntu, BPF LSM is off until `bpf` is in the kernel's `lsm=` list: turn on `linux.ebpf_boot` (the agent adds it and restarts at an allowed time) or add it yourself. The Red Hat family has it on.
  - **Older agents:** read `ebpf_only` as unknown and use fanotify; they ignore `ebpf_boot`; the server stores no `kernel_security` for them ("not reported").
  - **Rolling back:** set `enforcement.linux` back to `auto` or `fanotify` and turn `ebpf_boot` off before installing the older agent (the agent takes `bpf` out of the boot configuration again, effective at the next restart); an older agent unloads nothing because it never loaded anything, and its programs go with the process.

## 26.12.24

- **Devices are named by themselves** ([guide](WEB-ADMIN.md#name-devices-by-themselves)). **Changed default:** a device that enrolls after the upgrade shows the initials of its user and its model, such as *ML-Pixel-9*, once both are known. The new setting `mdm.device_naming@1` and its policy templates name a group's devices differently. Migration `20261225000300_naming_rules` adds the tables `naming_rules` and `device_naming`. The new server setting `branding.short_names` holds short forms of your organization, departments and groups (empty: MyDM makes them). No variable, secret or port.
  - **Runs by itself:** the migration and the default rule. Devices enrolled before the upgrade keep their names, and no computer's host name changes. The built-in default policies you already have stay as they are; the default rule covers their devices. On a new installation those policies carry the setting.
  - **By hand:** nothing. To keep the reported names, turn the default rule off under **Devices → Device naming**.
  - **Older agents:** are named in MyDM and report the setting `unsupported`, which counts as compliant. Their host names change only once they are updated.
  - **Rolling back:** devices keep their names. The older release treats them as names an admin gave.
- **Debian over the network** ([guide](NETBOOT.md#debian)). Boot profiles for Debian images install now; before, the machine showed that Debian isn't supported.
  - **Runs by itself:** a machine that is registered with a Debian profile, and got that message until now, erases its disk and installs at its next network boot.
  - **By hand:** before the upgrade, look under **Network boot → Hardware** for machines with a Debian profile and remove those that shouldn't be installed.

- **The old edge on the central database is gone** ([guide](BRANCH-SITES.md#moving-off-the-old-edge)). An edge started with `MDM_ROLE=edge` and `MDM_DATABASE_URL` but no `MDM_SERVER_URL` no longer starts; releases since 26.12.18 warned about it. Edges added under **Settings → Sites** are not affected. No migration, variable, secret or port.
  - **Runs by itself:** nothing.
  - **By hand:** only if you have such an edge, and before you update its host: add an edge under **Settings → Sites**, then start the host with `MDM_SERVER_URL` and the join token instead of the database URL. The new edge serves files only: if devices were enrolled with the old edge's address as their server, point that name at the central server first. **Settings → MyDM updates → After the upgrade** names hosts that ran one in the last week.
  - **Rolling back:** the older release starts the old edge again.

- **Old approvals of server updates are closed.** An approval for a version that isn't newer than the running server stayed open after an update by hand, and the host updater (`deploy/mdm-host-update.sh`) would have installed it, taking the server back.
  - **Runs by itself:** at the first start, such approvals are closed as **superseded**.
  - **By hand:** nothing after this upgrade. Before it: if **Updates** shows "Waiting for the updater" for an older version, choose **Cancel** before you install or start the host updater.
  - **Rolling back:** the closed approvals stay closed.

- **A database login per service** ([design](design/database-roles-per-service.md)). In the single container `mdm-device`, `mdm-broker` and `mdm-staging` no longer log in as the owner of the database but with roles of their own (`mdm_device`, `mdm_broker` and `mdm_staging` for a database named `mdm`; another database's name comes first instead), each with rights only on the tables it needs. No migration, no variable to set, no secret or port.
  - **Runs by itself:** at each start `mdm-api` makes the roles after the migrations and gives them passwords derived from the one in `MDM_DATABASE_URL`; the other services start once it has. `MDM_STAGING_DB_PASSWORD` is no longer needed but still wins when set.
  - **By hand:** nothing with the shipped compose file. If your own PostgreSQL's `pg_hba.conf` lists users by name, allow the new ones.
  - **Managed PostgreSQL** whose login may not create roles: every service keeps using the one login, and the log says `this database login may not create roles` at each start.
  - **Check:** a feature that answers `500` while the log says `permission denied for table` is a missing right: please report it.
  - **Rolling back:** the older release uses the owner's login again. The roles can stay, or be removed with `DROP OWNED BY mdm_device; DROP ROLE mdm_device;` (the same for the other two).

- **MyDM connection on every device group** ([design](design/server-access-policy.md)). A new built-in policy, **MyDM connection**, with the new setting type `mdm.server_access@1`, is assigned to every group at the highest priority and lets the agent reach MyDM through any firewall other policies set (outbound, only to MyDM's own addresses). New settings `server_access.*` on the Settings page. Migration `20261223000200` adds `root_policies.connection_policy_id`. No variable, secret or port.
  - **Runs by itself:** the server makes and publishes the policy within a minute of starting, once the roots policy exists, and re-signs every group with it. A policy of yours that already carries `mdm.server_access@1` can't be published again until the setting is taken out (none can, since the type is new).
  - **By hand:** nothing. Where devices reach the server by an address that no name resolves to, or by different addresses inside and outside the network, enter them under **Settings, Devices: reaching MyDM**.
  - **Older agents:** report the setting as not supported, which counts as compliant, and connect as before.
  - **Rolling back:** the older release keeps the policy on the groups until an admin unassigns it; its older agents ignore it.

- **No more zombie processes in the server container.** Health checks that ran into their timeout on a slow host left a `curl` zombie each. The container now collects them; its first process shows as `mdm-supervisor` twice.
  - **Runs by itself:** everything; restarting the container clears the old ones.
  - **By hand:** nothing.
  - **Rolling back:** nothing to undo.

- **CA certificates are named after their common name** ([guide](WINDOWS-LINUX.md#windows-and-linux-settings)). The policy editor no longer asks for a name (Windows, Linux and FreeBSD) or a certificate id (Android). No migration, variable, secret or port.
  - **Runs by itself:** published versions stay as they are. The next version you publish of a policy with `desktop.ca_certificates@1` carries the names read from the certificates; the certificates on devices don't change. Android ids already in use stay.
  - **By hand:** nothing. Scripts may still send `name` and `GUID`, or leave them out; a `name` is replaced by the certificate's own.
  - **Android can share the setting.** Tick **Android** on **Trusted CA certificates**, and the server makes the phones' settings from its trusted roots when you publish. It is never ticked by itself, so existing settings reach no phone they didn't reach before, and existing Android settings keep working and can be edited; for new ones, use the shared setting, also for phones alone. If you replace one with the shared setting, a phone may lack that certificate until its next sync.
  - **Older agents:** not affected; the names use only the characters they accept, and phones get the setting type they already know.
  - **Rolling back:** policies stay valid; the older release asks for the name again and shows the phones' settings as ordinary ones.

- **Windows Update reaches MyDM behind a reverse proxy** ([guide](REVERSE-PROXY.md#with-one-dns-name)). With **MyDM's built-in WSUS function**, PCs were given the devices' own name, such as `mydm-device.mdm.example.org`, which only MyDM's agent can use, so Windows Update failed with `0x80240438`. They now get the console's address, and the console port answers Windows Update. The agent sets the new address at its next check-in after the server upgrade, but a Windows Update that is already running can keep the old one: restart the PC to make sure it is used.
  - **Runs by itself:** within a minute of starting, the server publishes the new address to every device group, and PCs take it at their next sync. No proxy or DNS change.
  - **By hand:** nothing, unless you worked around this: then empty **MyDM's address for Windows Update** under **Settings → Windows and driver updates → Advanced**. If a policy of yours carries **Windows Update from the MDM (WSUS channel)** with a `mydm-device.` address, put the console's address there.
  - **Devices whose server name has no DNS record of its own:** the network troubleshooter, the firewall rules that keep MyDM reachable and the ransomware cut-off now find the server by the console's name, as the agent does.
  - **Now reachable on the console's address without signing in:** the update service at `/ClientWebService/`, `/SimpleAuthWebService/`, `/ReportingWebService/` and `/Content/`, as on port 8081 before. It offers updates only to enrolled Windows devices. Block these paths in the proxy if you don't use the function.
  - **Rolling back:** the older release publishes the old address again.

- **Rename devices** ([guide](WEB-ADMIN.md#rename-a-device)). Give a device a name of your own in MyDM, and on Windows, Linux and FreeBSD change the computer's host name with it. Migration `20261225000100_device_names` adds two columns to `devices`.
  - **Runs by itself:** the migration. Names stay as they are until you rename a device.
  - **By hand:** nothing. Scripts that read `hostname` from `/api/v1/devices` get the name you chose for a renamed device; the one the device reports is in the new field `reported_hostname`.
  - **Older agents:** can be renamed in MyDM, but not have their host name changed until they are updated.
  - **Rolling back:** the older release shows the reported names again as devices report in. Host names already changed on computers stay.

- **Faster app feed search, and matching the same app across feeds** ([guide](APP-STORE.md#progress-of-a-search)). Migration `20261225000200_feed_search` adds four indexes and four functions for searching the stored lists, the columns `feed_lookups.started_at` and `live_only`, and the table `feed_package_ids` (product codes and makers from the winget index). New setting `updates.search_timeout_secs` (20 seconds). New route `DELETE /api/v1/installed-apps/lookups/{id}`. No variable, secret or port.
  - **Runs by itself:** the migration builds the indexes, which takes some seconds with a few hundred thousand packages. Staging reads the winget index again at its next catalog refresh (about 4 MB, within a day; **Refresh** on the feed does it at once), and installed apps are matched by product code from then on.
  - **Changes in the catalog:** Windows apps that only shared a name, such as one from winget and one from Chocolatey by different makers, were one entry and are now separate ones. Versions, approvals, policies and blocks stay as they were. Groups an admin made stay.
  - **By hand:** nothing. To group such apps again, open one and choose **It is the same app** under **On other platforms**.
  - **Remote staging machines:** update them with the server; an older one keeps working but sends no product codes, and asks feeds one after another.
  - **Rolling back:** the older release searches as before. An app grouped with **It is the same app** stands alone there until you upgrade again.

- **Waiting devices and pairing codes** ([guide](WEB-ADMIN.md#waiting-devices)). Prepare a device before it is handed out and enroll it with a short one-time code. Migration `20261223000800` adds the table `waiting_devices`; new setting `enrollment.pairing_code_hours` (24 hours). No variable, secret or port.
  - **Runs by itself:** the migration.
  - **By hand:** nothing.
  - **Older agents:** a code goes where an enrollment token goes, so every agent can use one.
  - **Rolling back:** the older release doesn't show waiting devices. It refuses codes typed with hyphens or in lower case as well as the ones in commands and QR codes, so enroll with an ordinary token there.

- **Log forwarding** ([guide](WEB-ADMIN.md#log-forwarding)). The audit log can go to a syslog server or SIEM on your network. New settings `syslog.*` (Owner), off by default.
  - **Runs by itself:** migration `20261222001000` adds the table `syslog_forwarding`.
  - **By hand:** nothing. No new variable, secret or listening port; when you turn it on, MyDM's container must reach the log server.
  - **Devices and agents:** not affected.
  - **Rolling back:** the older release doesn't forward; entries written meanwhile are sent when you upgrade again.

- **Stacked policies and the untrusted device template** ([design](design/policy-stacking.md)). A policy can be built from templates and other policies with exceptions on top; the server resolves it and signs an ordinary policy, so devices need nothing new. Migration `20261223000100` adds the column `policy_versions.stack` and the table `policy_stack_bases`. No variable, secret or port.
  - **Runs by itself:** nothing changes for existing policies; they stay plain.
  - **By hand:** nothing.
  - **Rolling back:** stacked policies keep their signed versions, which the older release publishes and assigns as before; it can't edit their layers and exceptions.

- **Network troubleshooter** ([design](design/network-troubleshooter.md)). New setting type `mdm.network_recovery@1`; agents that can't reach MyDM for an hour find out why and relax MyDM's own settings step by step for at most two hours, then everything comes back. New device route `POST /device/v1/network-reports` and admin route `GET /api/v1/devices/{id}/network-reports`. Migration `20261223000300` adds the table `device_network_reports` (pruned with `history.report_days`). No variable, secret or port.
  - **Runs by itself:** new agents use the defaults (every step on) even before a policy carries the setting; add it to a policy with steps turned off where that is not wanted. New installations get it in the built-in default policies; existing ones don't need it there.
  - **By hand:** nothing.
  - **Older agents:** never relax anything and never send reports.
  - **Rolling back:** the older server answers 404 to the reports; agents keep them for `mydm-agent netcheck`.

- **Serial numbers of company-owned Android phones.** Since Android 10 a device owner may read the serial number and IMEIs only while it holds the phone-state permission, which the agent never had, so fully managed phones enrolled and reported without them. The updated agent grants itself that permission on company-owned phones (never on personal ones) and sends the serial at its next inventory, so replacing a phone and finding a reset one by its serial work for these phones too. It comes with the agent update; nothing to do by hand, no migration, setting or port.

- **Replaced agent packages are removed by themselves** ([guide](UPDATES.md#replaced-packages-are-removed)). The nightly cleanup now deletes agent packages from the publisher that newer versions replaced, and takes old versions off the list. New settings `agent_source.remove_old` (on), `agent_source.keep_previous` (1) and `agent_source.keep_days` (7). No migration, variable, secret or port.
  - **Runs by itself:** the first nightly cleanup after the upgrade removes every package that has been replaced for more than 7 days. The current version, one earlier version, versions devices still run, pinned versions, releases still rolling out and the last package for an older system stay, and so do packages you uploaded.
  - **By hand:** nothing. To keep more, change the settings under **Settings → Agent packages** before the first night; **Preview** in the cleanup report shows what would go. Sites without internet access that may need an older version again should keep its offline bundle.
  - **Devices and agents:** not affected.
  - **Rolling back:** the older release ignores the settings and lists removed packages as not downloaded; **Fetch** isn't offered for them there, but they are downloaded when a device asks.

- **Required apps install in Android work profiles** (fix, [guide](ANDROID-MANAGEMENT.md)). On phones with a work profile, Android answered **Blocked by work policy** when the person confirmed the install of an app, so apps from the content store never reached the work profile.
  - **Runs by itself:** on phones with the updated agent. The agent app now declares that it may ask to install apps (`REQUEST_INSTALL_PACKAGES`). A notification already on a phone from before the update stays blocked; the next one, within 6 hours, works.
  - **By hand:** nothing.
  - **Rolling back:** the older agent can't install these apps again; installed ones stay.

- **When the storage budget will be reached** ([design](design/storage-limits-and-logging-controls.md)). The Storage panel under Settings says around which day the content store reaches its budget at the present growth. Migration `20261222000900_storage_daily` (one new table).
  - **Runs by itself:** everything. The server measures once an hour and needs about a week before it can say.
  - **By hand:** nothing.
  - **Rolling back:** the older release ignores the table.

- **Hardware for network installs from a CSV file** ([guide](NETBOOT.md#registering-machines-from-a-list)). New route `POST /api/v1/boot/hosts/import` and `mydmctl boot import-hosts`. No migration, variable, secret or port.
  - **Runs by itself:** nothing changes until you import a list.
  - **By hand:** nothing.

- **Usual origin of an app** ([guide](APP-CONTROL.md)). A catalog app's page says where the app comes from on most devices and lists the installs that differ. Nothing is blocked and no one is notified.
  - **Runs by itself:** everything, from what devices already report. New setting `provenance.agreement_percent` (**Settings → App control**, default 80 %).
  - **By hand:** nothing.
  - **Rolling back:** the older release ignores the setting.

- **Policy templates for FreeBSD** ([guide](FREEBSD.md#ready-made-policies)). Eight new templates: CIS FreeBSD 14 Level 1 and Level 2, NIST SP 800-53, PCI DSS, a compliance baseline, basic hardening, a pf firewall and automatic updates. No migration, variable, secret, port or setting type.
  - **Runs by itself:** the templates appear under **Start from a template**. Existing policies and devices don't change.
  - **By hand:** nothing. Before you assign a hardening template, read [what to change first](CIS-HARDENING.md#freebsd-templates): it turns services and IP forwarding off.
  - **Older agents:** the templates use only setting types that released FreeBSD agents know.
  - **Rolling back:** policies already made from the templates keep working; the older release doesn't offer the templates.

- **Agents report and sync in full right after an update** ([guide](UPDATES.md#what-a-device-does)). The first sync of another agent version now sends the inventory (agent version, capabilities, supported setting types), asks for the whole policy again, reads the server's discovery document and tests compliance profiles. Until now the console could show the old agent version for up to 6 hours. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything, from the first sync after the update to this agent on, also after a rollback to it or a package installed by hand.
  - **By hand:** nothing.
  - **Rolling back:** the older agent reports its version with its next inventory, as before.

- **Icons of installed apps** ([guide](WEB-ADMIN.md#apps)). A device's app list and **Installed apps on devices** show the icons the apps really have. Migration `20261223000600_reported_icons` (one new table, one new column).
  - **Runs by itself:** updated agents name their apps' icons with the next inventory and send the ones the server asks for, at most 64 KB each. To turn it off, set **Settings → Icons of installed apps** to off.
  - **By hand:** nothing.
  - **Older agents:** they send no icons; their apps show MyDM's drawings.
  - **Rolling back:** the older release ignores the table and the column.

- **Kiosk home screen on Android** ([guide](ANDROID-MANAGEMENT.md#kiosk)): the new setting `android.kiosk_home@1` gives a multi-app kiosk its own wallpaper, grid, icon size and a bar about installs.
  - **Runs by itself:** nothing changes until you add the setting to a policy.
  - **Older agents:** they report it as not supported, which counts as compliant, and keep their home screen.
  - **Rolling back:** take the setting out of the policies first; the older release can't publish a policy that has it.

- **FreeBSD password length and services** ([guide](FREEBSD.md)). Two settings now do what they say on FreeBSD 14 and later.
  - **Runs by itself:** with the updated agent, a policy's minimum password length and character mix (`desktop.password@1`) are checked by `passwd` through `pam_passwdqc`; FreeBSD 14 had ignored them. Passwords people have already are not checked again. A service under `freebsd.rc_conf@1` is switched with the variable its script reads (`nfsd`: `nfs_server_enable`); the variable an older agent set in vain is taken out.
  - **By hand:** if you maintain a `pam_passwdqc` line of your own in `/etc/pam.d/passwd`, check that the policy asks for at least as much: the policy's rules replace it while the setting is there.
  - **Rolling back:** the older agent leaves the `pam_passwdqc` line in place. Remove the two lines that start at `# MyDM password rules` if you don't want them.

- **Approval before a device is replaced** ([guide](REPLACE-AND-RESET.md#approval-by-a-second-admin)). Migration `20261223000700_replace_approval` adds three columns and three states to `device_replacements`.
  - **Runs by itself:** the migration. The new setting `devices.replace_approval` is off, so replacing works as before.
  - **By hand:** turn it on under **Settings → Approvals** if you want it (Owner). Scripts that call `POST /api/v1/devices/{id}/replace` then get `202` without a token, and call `POST /api/v1/replacements/{id}/start` after the approval.
  - **Rolling back:** the previous release leaves requests that wait for approval alone. Start those replacements again there.

- **Games in the inventory** ([guide](WEB-ADMIN.md)). Devices can report the games that Steam, Epic Games, GOG, the Xbox app and Android have installed (**Apps → Games**). New setting `inventory.games`, off. No migration, variable, secret or port.
  - **Runs by itself:** each group's **Settings** policy gets the new field `report_games` the next time it is published; it stays off.
  - **By hand:** nothing. Before you turn it on, check whether your organisation's rules ask you to tell people first; devices show it on their status screen.
  - **Older agents:** ignore the field and report no games; the console counts them as not reporting.
  - **Rolling back:** the older release leaves the field out of the next policy version, and agents then take their list back.

- **A local administrator named after your organization, and sign-in with a MyDM username, in the default policies** ([guide](WINDOWS-LINUX.md), [design](design/company-admin-and-default-sign-in.md)). New optional fields `existing` and `disable_builtin` in `desktop.credential_rotation@1` and `managed_admin` in boot profiles; new routes `GET`/`POST /api/v1/upgrade/company-admin`, `POST /api/v1/upgrade/company-admin/not-now` and `GET /api/v1/boot/managed-admin`; new command `mydmctl company-admin`. No migration, variable, secret or port.
  - **Runs by itself:** nothing changes on devices. Policies and boot profiles you have keep working as before.
  - **By hand, if you want it:** the upgrade wizard shows **Company administrator and sign-in**. **Review and publish** lists what each default policy would get, which devices and device users it concerns and which boot profiles have a typed-in administrator. Every part has its own tick. **Not now** stops the question; the page stays under **Settings → Company administrator and sign-in**.
  - **Update the agents first.** An agent from before this release would take over an account that already has the administrator's name, and leaves the built-in Windows Administrator enabled. The review names such devices and publishes for their platform only after you accept it.
  - **New servers:** the first-run wizard has a new step, **Device administrator and sign-in**, with everything ticked. A setup script that posts to `/api/v1/setup/wizard` without the new field `device_admin` gets those defaults too; send `{"admin": false, "disable_builtin": false, "signin": false}` to leave them out.
  - **Device users:** a username whose account on devices would equal the administrator's name is refused.
  - **Rolling back:** publish the earlier version of the default policies before you go back, so that devices enable the built-in Administrator again. Accounts already made stay on the devices with their passwords in the vault. An older server ignores `managed_admin`: profiles that rely on it install without an administrator.

- **Location map** ([guide](ANDROID-MANAGEMENT.md#location-and-lost-mode)). The Locations page and a phone's Location section draw reported positions to scale, without internet maps. Runs by itself; the same permission and the same audit entries as before.

- **Removal requests** (contract §51; [guide](WEB-ADMIN.md#removal-requests), [design](design/removal-requests.md)). Migration `20261223000400_removal_requests` adds the table `unenroll_requests` (row-level security). New setting type `mdm.removal_request@1`, device route `/device/v1/removal-request` and admin routes `/api/v1/removal-requests`. No variable, secret or port.
  - **Runs by itself:** the migration. Nobody can send a request until a policy carries the setting.
  - **By hand:** nothing. To use it, add **Removal requests** to a policy.
  - **Older agents:** report the setting unsupported (counted as compliant), show no menu entry, and unenroll at once when an admin sends **Unenroll**, as before.
  - **Rolling back:** take the setting out of the policies first, since the older release refuses to publish policies with it. Open requests are ignored; an approval already sent still unenrolls the device.

- **All container runtimes and Kubernetes in the inventory** ([guide](WEB-ADMIN.md#devices), [design](design/device-inventory-and-change-history.md)). Updated agents also list containerd, CRI-O, LXC, LXD, Incus, systemd-nspawn and Apptainer, and Kubernetes clusters with their nodes, Helm apps, workloads and pods, whoever installed them. No migration, no new setting, port or secret.
  - **Runs by itself:** everything, with the first inventory after the agent update. Update the server first: it shows the new lists and records their changes from then on.
  - **By hand:** nothing. Good to know: on a control plane node the agent runs `kubectl get` as root with the cluster's own administrator file. It reads names, states, images and ports, never environment variables, Helm values or the content of secrets.
  - **Older agents:** report Docker and Podman as before, and count as not reporting Kubernetes.
  - **Rolling back:** nothing to undo. An older server keeps the new lists without showing them; an older agent leaves them out of its next report.

- **Driver updates for Linux and FreeBSD** ([guide](DRIVER-UPDATES.md#linux-and-freebsd)). Migration `20261223000500_driver_platforms` adds the tables `driver_package_hardware`, `driver_package_links` and `driver_package_options`, and the columns `platform` (default `windows`) and `package` on `driver_blocks`. New setting type `desktop.driver_package@1`. No variable, secret or port.
  - **Runs by itself:** the migration; existing blocks become Windows blocks, as they were. Staging records which hardware the packages of your apt and rpm feeds serve at their next refresh. Nothing reaches a Linux or FreeBSD device until you approve a driver package.
  - **By hand:** nothing. Before you block a driver on a system with dnf, install dnf's versionlock plugin there (`python3-dnf-plugin-versionlock`); without it the block fails.
  - **Older agents:** don't report Linux or FreeBSD hardware and report the setting as unsupported, so they are not counted and stay compliant.
  - **Rolling back:** the older release ignores the new tables and columns; a Linux or FreeBSD block then has no effect, and packages already installed stay.

- **Messages from IT as notifications** (Windows, Linux, Android; [guide](WINDOWS-LINUX.md#messages-from-it), contract §60). No migration, variable, secret or port.
  - **Runs by itself:** once agent and tray are updated, a **Message** shows as a toast (Windows 10 and 11), a balloon (Windows 7 to 8.1) or a desktop notification (Linux) instead of `msg.exe` or `wall`. The agent keeps messages in `messages.json` in its state folder for 24 hours. Android phones show messages on a new notification channel, **Messages from IT**, which pops up on screen.
  - **By hand:** nothing. Phones keep any choice a person made for the old **Device management** channel; the new channel starts with its own default.
  - **Older agents and trays:** an older tray never confirms a message, so the new agent falls back to `msg.exe` or `wall` after a minute, as before. A new tray with an older agent shows messages as before.
  - **Rolling back:** install the previous agent; `messages.json` is ignored and can be deleted.

## 26.12.22

- **Long time without contact** ([guide](WEB-ADMIN.md#tell-the-person-or-lock-after-a-long-time-without-contact)). New setting `mdm.contact_loss@1`: a notice after a number of days without contact, and on fully managed phones a lock if you set one. No migration, variable or port.
  - **Runs by itself:** nothing. Devices do as before until a policy has the setting.
  - **By hand:** nothing.
  - **Older agents:** report the setting as unsupported and stay compliant.

- **Driver dates and origin** ([guide](DRIVER-UPDATES.md#graphics-drivers-with-different-version-numbers)). No migration, variable, secret or port.
  - **The date decides which driver is newer, not the version number.** With the new agent, an approved driver dated after the one in use is installed even if its version number is lower, and one with the same or an earlier date isn't. The number of devices needing a driver on the **Driver updates** page can go up or down. Look through your approved drivers before you roll out the new agent, and revoke those you don't want on that basis. Older agents ignore the date and still go by the version number, so until they are updated the page can count PCs that don't install the driver yet.
  - **Drivers that didn't come from Windows are left alone** ([guide](DRIVER-UPDATES.md#drivers-that-did-not-come-from-windows)). The new agent never replaces a working driver that came from the maker's installer, another program or the PC maker's image, or whose origin the PC can't tell, also when an approved driver is newer. PCs that still run their factory drivers therefore no longer get approved drivers for that hardware until the factory driver is removed; the **Driver updates** page shows how many there are. Older agents don't report where a driver came from and still replace it.
  - **Runs by itself:** each `Drivers: <group>` policy with approved drivers gets one new signed version with the drivers' dates.
  - **By hand:** nothing.
  - **Rolling back:** the older release and older agents go by the version number again and replace drivers whatever their origin.

- **A limit on database connections** ([design](design/scalability-device-side-decisions-queues-and-server-pools.md#build-spec-connections-and-cpu)). The new variable `MDM_DB_CONNECTIONS` limits how many PostgreSQL connections the container opens, for managed databases that allow few and for several nodes on one database. No migration, setting, secret or port.
  - **Runs by itself:** nothing changes while the variable is empty (at most 40 connections, 49 with staging). Staging now gives way to the other services when the CPU is busy, so downloads and scans can take longer on a busy server.
  - **By hand:** nothing. To use it, add `MDM_DB_CONNECTIONS` to the container's environment as in `deploy/compose.yml`; at least 11, or 17 with staging.
  - **Rolling back:** the older release ignores the variable.

- **Upgrade where installed: apps listed twice in Windows** (fix, 15 Dec 2026). When the vendor moved from an EXE to an MSI installer (LLVM, Notepad++), Windows keeps listing the old copy beside the new one. **Upgrade where installed** (`desktop.app_upgrade@1`) could read the old entry, report the upgrade as failed and install it again every round. It now counts the newest version listed. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything, once the agent is updated.
  - **By hand:** nothing. The old entry stays in Apps and features; its uninstaller may remove files the new copy uses, so leave it alone.
  - **Rolling back:** an older agent may report such an app as failed again.

- **Chocolatey apps found after they install.** Packages whose install script names the app with a wildcard (`softwareName = 'Notepad\+\+*'`) or only by a package title ending in "(Install)" were looked for under that title ("Notepad++ (Install)"), so the agent reported them `failed` ("the installer finished but … is not detected") and ran the installer again at every check. New versions now look for the start of the name ("Notepad++"). No migration, setting, variable, secret or port.
  - **Runs by itself:** the next version staging converts from such a package gets the right name, and it reaches your policies with that version's rollout.
  - **By hand:** an app already in a policy with a version converted before the upgrade keeps the old name until its next version. To fix it now, open the app's setting in the policy, set **Installed name** to the start of the name Windows shows (such as `Notepad++`), set **Match the installed name** to "The installed name starts with this" and publish. A name you set by hand stays when later versions roll out.
  - **Rolling back:** the older release reads the stored versions as before and converts new ones with the package title again.

- **The Windows App Store reaches the agent again** (fix, 22 Dec 2026). The App Store of 26.12.21 and earlier showed "The store can't reach the MyDM agent." and an empty list for everyone who didn't run it as administrator, although the agent was running. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything, once the updated agent package is installed (the store is part of it).
  - **By hand:** nothing. Until then, policies, updates and the tray work as usual; only this window is affected.
  - **Rolling back:** the older package shows the message again.

- **USB on Android** ([guide](ANDROID-MANAGEMENT.md#usb), contract §58). New setting type `android.usb@1` and inventory section `usb`. No migration, variable, secret or port.
  - **Runs by itself:** nothing changes until a policy carries the setting.
  - **By hand:** nothing. A phone you test over adb loses USB debugging with **Charging only**.
  - **Older agents:** report it as not supported, which counts as compliant.
  - **Rolling back:** take the setting out of your policies first (phones turn USB data back on); an older server can't publish a policy that has it.

## 26.12.21

- **Ask before updates and restarts** (Android; [guide](ANDROID-MANAGEMENT.md#ask-before-updates-and-restarts), contract §56). New setting type `mdm.install_prompts@1`. No migration, variable, secret or port.
  - **Runs by itself:** nothing changes until a policy carries the setting.
  - **By hand:** nothing.
  - **Older agents:** report it as not supported, which counts as compliant, and install updates as before.
  - **Rolling back:** take the setting out of your policies first; an older server can't publish a policy that has it.

- **PCs whose reports stopped after a failed installer** (fix). When Windows Installer refused a package, its message made the server answer every later report of that PC with an error, so the console showed an old state. The server now accepts these reports, also from older agents, so it works again as soon as the server is updated. Nothing to do by hand; no migration, setting or port.

- **Other antivirus products than Microsoft Defender** ([design](design/third-party-antivirus.md), contract §20). No migration, variable, secret or port. It comes with the agent update; older agents report as before.
  - **Home products have their own names** under **Security tools**: Norton, McAfee, Kaspersky, Avast, AVG and Avira no longer show as their maker's business product or as an unknown one. A trial that ended shows **Protection expired**, a paused product **Protection paused**; neither counts as protected.
  - **The firewall setting may turn red on PCs with a suite that has its own firewall.** Windows keeps MyDM's rules there but doesn't filter by them, which MyDM used to report as compliant. `desktop.firewall@1` now fails and names the product. Turn that product's firewall off, or leave those PCs out of the firewall policy. The ransomware cut-off is refused on them for the same reason.
  - **By hand, if you want it:** policies made from the templates `windows-compliance-baseline`, `nist-800-53r5-windows*` and `pci-dss-4-windows*` keep their rules. To have them check that any antivirus protects the PC, add the rule `antimalware-on` from the template (**Compare and merge** shows it). Agents without this check report the rule as unsupported, never as failed.
  - **Rolling back:** nothing to undo. An older server keeps and publishes profiles with the new check.

- **Update all and update selected** ([guide](WEB-ADMIN.md#app-updates)). **Apps → Updates** lists the apps that device groups still have in an older version than the newest approved one, and updates all of them or the ticked ones. No migration, setting, secret or port.
  - **Runs by itself:** nothing moves until an admin clicks.
  - **By hand:** nothing.
  - **Rolling back:** nothing to undo; groups keep the versions they were moved to.

- **Sharper app icons.** An app whose icon is smaller than 64 pixels shows a larger one the server already has for the same app. Migration `20261220000200` adds the table `icon_sizes` and three columns to `apps`. No setting, variable, secret or port.
  - **Runs by itself:** the icons in the console change within a few minutes after the upgrade; on devices with the next version of a policy that offers the app.
  - **By hand:** nothing.
  - **Rolling back:** nothing to undo; the older release shows the apps' own icons again.

- **Timeline without disk space and network noise** ([contract](contracts/v1.md) §44.4). A device's timeline no longer gets a row each time free disk space moves or the device lists the same network addresses in another order. A disk added, removed or resized and another adapter or address still show. Migration `20261220000900`; no variable, secret, port or setting.
  - **Runs by itself:** the migration deletes the old rows of this kind from the change log (`inventory_changes`): those saying `changed` for disks, network interfaces or the agent's storage check where nothing but such figures differs. Every other row stays, and each reported inventory is still there whole under **As it was on**, for as long as `inventory.retention_days` keeps it. It reads the change log once, so the first start can take longer on a large history. It works with every agent version; new agents also stop sending the network list when only its order changed.
  - **By hand:** nothing. A script that read free disk space from `GET /api/v1/inventory/changes` or a device's `inventory/changes` finds it in the device's inventory instead (`?as_of=` for a past date).
  - **Rolling back:** the older release works with the cleaned log and writes such rows again. The deleted rows come back only from a backup.

- **PCs without a real serial number** ([guide](WEB-ADMIN.md#serial-number-and-hardware-name)). Some makers leave a placeholder such as `Default string` as the serial number. Migration `20261220000800` adds the column `serial_source` to `devices` and empties serial numbers that are placeholders. No variable, secret, port or setting.
  - **Runs by itself:** such PCs show no serial number after the server's upgrade. Once their agent is updated they show the mainboard's serial number, or the system UUID, with a note where it comes from. Devices with a real serial number keep it. The device page also shows the hardware's name, such as "ThinkPad X1 Carbon Gen 9".
  - **By hand:** nothing. A PC that was reinstalled while it only had a placeholder is listed twice, as before: retire the old record. Lists outside MyDM that name such PCs by `Default string` need the new number.
  - **Rolling back:** the older release ignores the column and shows the new numbers as ordinary serial numbers.

- **Installed apps on devices lists Windows and Linux apps again** ([guide](WEB-ADMIN.md)). The list under **Apps → Installed** left them out as system packages. Each app now also shows the tracked app or feed package it matches, with a **Track** button. No migration, variable, secret, port or setting.
  - **Runs by itself:** Windows apps, and Linux packages MyDM knows as apps, show right after the server upgrade, also from older agents. Updated Linux agents also report programs in the desktop's menu as apps, which adds one change per such package to the device's inventory history.
  - **By hand:** nothing. Nothing is tracked until you press **Track**.
  - **Rolling back:** nothing to undo.

- **The Windows tray icon in sight and after a failed update** (fix, [guide](WINDOWS-LINUX.md#what-users-see-the-mydm-tray-icon)). On Windows 11 the MyDM icon stayed behind the arrow although **Keep the MyDM icon visible in the notification area** was on. An agent update that failed and rolled back left the tray closed until the next sign-in. When the agent starts the tray for people already signed in, it now leaves out those who switched **MyDM Tray** off under Startup apps. No migration, variable, secret, port or setting.
  - **Runs by itself:** with the agent update; the tray shows its icon once for each person on Windows 11.
  - **By hand:** nothing.
  - **Rolling back:** the older tray leaves the icon where Windows put it.

- **App changes on Android reported when they happen.** Phones sync within about two minutes after an app was installed, updated or removed, instead of at the next 15-minute sync. A required app that somebody removed comes back as fast. It comes with the agent update; nothing to do by hand, no migration, setting or port. Older agents report as before.

- **Company Wi-Fi and time settings on Android** ([guide](ANDROID-MANAGEMENT.md#company-wi-fi)). Phones join WPA2/WPA3 enterprise networks with a certificate MyDM issues or with a user name and password. New setting `android.time@1`. Migration `20261220000100` adds two columns to the table of issued certificates.
  - **Runs by itself:** the migration.
  - **By hand, only to use certificates:** make a **Network** CA under **Settings → Key setup**, let your RADIUS server trust it, and publish the network. Nothing changes until you do.
  - **Check:** a policy that already has an enterprise network was accepted before but did nothing (`unsupported`, counted as compliant). Phones with the new agent now join it, or report it **failed** with the reason when the RADIUS server's CA or name is missing. Such a policy can be published again only once both are filled in.
  - **Work-profile phones:** a Wi-Fi network dropped from the policy is now removed there too; it used to stay on the phone.
  - **Rolling back:** the older release ignores the new columns, but doesn't revoke network certificates when a device is retired. Revoke the network CA if you stay on it.

- **Row-level security on every connection and after a restore** (security fix, [design](design/multi-tenancy.md)). Row-level security is the second check, behind each query's own filter, that keeps one tenant's rows from another. It was skipped for a request that made the server open a new database connection, and after a restore the role `mdm_app` it uses was missing or had no rights. Migration `20261219000300_row_level_security_empty_tenant`; no variable, secret or port.
  - **Database logins that are not superusers** (a managed PostgreSQL; the shipped compose file uses a superuser): background work and sign-in could fail with `invalid input syntax for type uuid: ""`. The migration rewrites the policies so they no longer do; who sees which row stays the same.
  - **Runs by itself:** the migration, which changes one rule per table and no data. The services check `mdm_app` at every start and put the role and its rights back. This also repairs a server that was restored into a PostgreSQL server where another MyDM database had already made the role; there, requests failed with `permission denied`.
  - **By hand:** nothing. Where the database login may not create roles, the log says `cannot set up the role mdm_app` at each start; see **Row-level security** under 26.12.15.
  - **Rolling back:** nothing to undo; the older release works with the rewritten policies.

- **History tables split by month** (faster cleanup on large fleets). Migration `20261219000100` splits `device_reports`, `inventory_changes` and `compliance_results` by month. No setting, variable, secret or port.
  - **Runs by itself:** the migration copies no rows but reads each of the three tables once and builds an index, so the first start takes longer on a large history. New months are made at each start and every night, and the nightly cleanup drops months that ended before the limits under **Settings, Storage and cleanup**. What the cleanup keeps is unchanged.
  - **By hand:** nothing. Own SQL that deletes from these tables by `ctid` has to use the primary key (`id` and the date).
  - **Rolling back:** the older release reads and writes the split tables as before. Its nightly cleanup stops when it reaches history, with an error in the log, so no history is pruned until you upgrade again.
- **Let a device with an ended certificate back in** ([guide](WEB-ADMIN.md#let-a-device-back-in)). A device whose certificate ended more than 180 days ago can return to its own record once an admin allows it, instead of being enrolled as a new device. Migration `20261220000500` adds the table `device_reconnects`. New permission `device.reconnect` (Owner, Admin, Helpdesk). No variable, secret, port or setting.
  - **Runs by itself:** such a device shows under **Needs attention** on the home page from its next try. It is still refused until someone lets it in.
  - **By hand:** nothing. Custom roles get the permission only when you add it.
  - **Older agents:** work the same; they already ask at every round.
  - **Rolling back:** the older release ignores the table and refuses these devices as before. Devices that came back keep their new certificate.

- **Limit how many devices download at once** (contract §37.1; [guide](UPDATES.md#limit-how-many-devices-download-at-once)). New settings `content.downloads_at_once` and `content.group_downloads_at_once`, and a number per device group (`GET` and `PUT /api/v1/device-groups/{id}/pacing`, `mydmctl groups pacing`). Migration `20261220000300` adds the table `group_pacing`. No variable, secret or port.
  - **Runs by itself:** nothing changes, all limits are off.
  - **By hand:** nothing, unless you want a limit.
  - **Older agents:** are always served and never told to wait, so a limit works fully once the agents are updated.
  - **Rolling back:** the older release ignores the settings and the table and has no limit.
- **App icons from packages** ([guide](WEB-ADMIN.md#icons-of-apps)). Apps without an icon from their feed show the one inside their package, and those without any a general icon for their kind of app. Migration `20261219000400` adds the table `package_icons`. No variable, secret, port, setting or permission.
  - **Runs by itself:** after the upgrade the server reads the newest package of each app that has no icon, one after the other, starting within a minute. A package of 130 MB takes about 15 seconds. Each package is read by a short process of its own, also named `mdm-api`, which may use up to 768 MB of memory. The icons appear in the console as they are found. Each is a PNG of at most 256 pixels in the content store.
  - **By hand:** nothing. App Stores on devices get the icon with the next version of the policy that offers the app.
  - **Rolling back:** the older release ignores the table and shows the feeds' icons only.

- **Blocked driver updates** ([guide](DRIVER-UPDATES.md#block-driver-updates)). Migration `20261218000100` adds the table `driver_blocks` and a column to `driver_managed_policies`.
  - **Runs by itself:** nothing is blocked after the upgrade. Each `Drivers: <group>` policy with approved drivers gets one new signed version, because the drivers in it now carry their date. New agents don't install an approved driver dated before the one in use; older agents ignore the date and go on as before, and blocks work with every agent version. The number of devices needing a driver can go down on the **Driver updates** page, since PCs whose driver has a later date no longer count.
  - **By hand:** nothing.
  - **Rolling back** to 26.12.19: that release doesn't know blocks and puts approved drivers that were blocked back into the policies. Revoke those approvals first.

- **Linux services: on, off or blocked** (contract §52; [guide](SERVICE-HARDENING.md#linux-services)). The new setting `linux.systemd_unit@1` manages one systemd service, socket, timer or path, and Linux devices report theirs. No migration, variable, secret, port or permission.
  - **Runs by itself:** updated Linux agents send the new inventory section `systemd_units` with their next inventory. No service changes until a policy carries the setting.
  - **By hand:** nothing.
  - **Older agents:** report the setting as not supported, which counts as compliant, and stay out of the counts on **Compliance, Services**.
  - **Rolling back:** take the setting out of your policies and let the devices sync first, so the agent puts the services back. An older agent leaves them as they are.
- **Linux hardening templates turn services off** ([guide](CIS-HARDENING.md#services-in-the-linux-templates)). Policies newly made from the CIS, NIST SP 800-53 and PCI DSS templates for Linux now carry one `linux.systemd_unit@1` setting per service: services such as web, DNS, FTP, file and mail servers, and CUPS in some of them, are stopped and turned off where they are installed, and the cron daemon (CIS) and auditd (CIS Level 2, NIST, PCI DSS, DISA STIG) are kept on. Firewalls are still only tested. No migration, variable, secret or port.
  - **Runs by itself:** nothing. Policies made from the earlier templates stay as they are and keep testing these services without changing them.
  - **By hand:** to get the new settings, make a new policy from the template, or merge it into yours with **Compare and merge**. Before you assign it, remove the settings of services a server needs. Linux agents before this release report the settings as unsupported and change nothing.

- **Compliance checks on Android** (contract §55; [guide](ANDROID-MANAGEMENT.md#compliance-checks)). The new setting `android.compliance_profile@1` tests phones against rules such as the age of the security patch and a locked bootloader, and the CIS, NIST SP 800-53 and PCI DSS templates for Android carry such a profile. No migration, variable, secret, port or permission.
  - **Runs by itself:** nothing. No phone is tested until a policy carries the setting, and policies made from the earlier templates stay as they are.
  - **By hand:** to get the checks, make a new policy from the template, or merge it into yours with **Compare and merge**. [Compliance actions](WEB-ADMIN.md#compliance-actions-and-network-quarantine) (notify, quarantine, pause work apps, lock) also count these results, so look at them before you assign the policy to a group that has such a plan.
  - **Older agents:** report the setting as not supported, which counts as compliant, and stay out of the results.
  - **Rolling back:** take the setting out of your policies first; the older release can't publish a policy with it. Phones undo what enforce mode fixed at their next sync.

- **Android says when it needs enrolling again** ([guide](ANDROID-ENROLLMENT.md)). A phone whose certificate expired more than 180 days ago now shows **Re-enrollment needed** on the status screen and in one notification. Before, it only said that it can't reach the server. No migration, variable, secret, port or setting.
  - **Runs by itself:** on phones with the updated agent.
  - **By hand:** nothing.
  - **Rolling back:** the older agent shows the old message again.

- **Windows, Linux and FreeBSD say when they need enrolling again** ([guide](WINDOWS-LINUX.md#what-users-see-the-mydm-tray-icon)). The tray of a device whose certificate expired more than 180 days ago now says **Re-enrollment needed**, and the agent keeps putting its settings back. Before, the tray said that it can't reach the server, and settings changed by hand stayed changed. No migration, variable, secret, port or setting.
  - **Runs by itself:** on devices with the updated agent.
  - **By hand:** nothing.
  - **Rolling back:** the older agent shows the old message again.

- **Safe apply works when the change itself cuts the device off** (fix, Windows and Linux). An agent that lost the server in the middle of a round forgot what it had just changed, so a service setting that cut the device off was not put back after 30 minutes. It now writes the change down before it reports.
  - **Runs by itself:** everything, when the updated agent starts.
  - **By hand:** nothing.
  - **Rolling back:** an older agent forgets such changes again.

- **Replace device:** when the new hardware was enrolled before (a spare PC used again), it now takes the replaced device's primary user instead of keeping the user of its own earlier record, the way it already took the group. Runs by itself, nothing to do; audited as `device.assign_user` with reason `replaces`. Roll back: set the user on the device page.
- **Agent files on the release page have new names, and there are more of them** ([guide](UPDATES.md#where-agent-packages-come-from)). Every name now carries the platform and one word for the processor: `mydm-agent-<version>-windows-<arch>.msi`, `-windows7-<arch>.msi`, `-linux-<arch>.deb`, `-linux-<arch>.rpm`, `-linux-<arch>` (static), `-freebsd-<arch>.pkg` (as before), `-android.apk`, the same for `mydm-agent-desktop` and `mydm-tray`. `<arch>` is `x86_64`, `aarch64` or `i686`, also for .deb files (it was `amd64`, `arm64`, `i386`). New on the release page: the agent for Windows 7 to 8.1, FreeBSD 14 on 32-bit x86, and the Android app. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything on servers and devices. They find packages by the signed index and the SHA-256, never by file name, and the package names inside (`mydm-agent`, `mydm-agent-desktop`) are unchanged, so updates install over the old version. Releases up to 26.12.19 keep their old file names.
  - **By hand:** only if a script of yours downloads agent files from GitHub by name, or builds a Yocto image from a downloaded binary: use the new names, or read the address from `agent-index.json`. The Yocto recipe takes a file with the old name when only that one is there.
  - **Older servers:** read the new index and ignore what they don't know (platform, supported systems, the Android app).
  - **Rolling back:** nothing to do.
- **The tray icon is on every device with a desktop** (owner, 15 Dec 2026; [guide](WINDOWS-LINUX.md)). No migration or setting.
  - **Runs by itself:** with its update to this release, a Linux agent on a machine with a desktop also installs `mydm-agent-desktop` where it was missing; servers without a desktop stay as they are. On Windows and Linux the tray then starts for people who are signed in, without signing out first.
  - **By hand:** only to keep the tray off a Linux desktop: before the update, run `sudo touch /var/lib/mydm/no-desktop-addon` there. New installs with `--desktop no` do that themselves. A Linux agent already on this release gets the tray with the update after it, or by running the install command again.
  - **Rolling back:** the tray package stays; remove it with `apt remove mydm-agent-desktop` or `dnf remove mydm-agent-desktop`.
- **The agent shows as "MyDM Device Management Agent"** in Task Manager, systemd and package managers (it was "MyDM device management agent"), and the other programs' names are in title case too. Service names (`MyDMAgent`, `mydm-agent.service`), package names and the installed app "MyDM Agent" are unchanged, so nothing has to be done.

- **Replace the root CA in the browser** ([guide](WEB-ADMIN.md#certificate-authorities)). **Certificate authorities** makes the next root and signs intermediates with the recovery kit from Key setup, without a command line. No migration, variable, secret or port.
- **CA files as PEM, CER, DER and P12** ([guide](WEB-ADMIN.md#certificate-authorities)). **Certificate authorities** shows certificates as PEM and saves them in the other formats, uploads accept all four, and Key setup can start from a root CA you already have. Nothing to do on upgrade.
  - **Runs by itself:** nothing changes until you start a replacement.
  - **By hand:** nothing. A kit that holds a later root needs a `mydmctl` at least as new as the server for `keytool kit-open`; an older one writes only the first root. `kit-open` now also writes the RSA root, as `root-ca-rsa.json`, which it left out before.
  - **Rolling back:** the older release works with the new root, and its Key setup page refuses the new kit after the switch. Sign intermediates on the command line then.

## 26.12.19

- **Enrolling Windows computers with an unsigned agent** ([guide](WINDOWS-LINUX.md#when-the-windows-agent-is-not-signed)). The Windows install command stopped with `agent MSI signature is not valid (NotSigned)` because the release MSIs have no Authenticode signature (26.12.18's, and this release's too). The new Owner-only setting **Allow an unsigned Windows agent** (`enrollment.allow_unsigned_windows_agent`, off by default) lets the command install such an MSI with a warning, once its SHA-256 matches the one the server wrote into the script; an MSI whose signature is present but not valid is still refused. The console shows an error in place of a Windows command that would stop, `POST /api/v1/enrollment/one-liners` answers with the new field `windows_agent`, and the upgrade wizard checks it. No migration, variable, secret or port.
  - **Runs by itself:** the install scripts change, so commands copied before the upgrade stop with a hash mismatch, as after every release: generate new ones.
  - **By hand:** to enroll Windows computers while your agent packages are unsigned, an Owner turns the setting on under **Settings → Devices → Enrollment and check-in**, or publishes signed packages. Until then the Windows command and network installs of Windows still stop before installing the agent. Devices already enrolled are not affected, and their agent updates go on as before.
  - **Rolling back:** the older release ignores the setting and refuses unsigned MSIs again.

- **Agents refuse a leaked server CA** (contract §50.6; [guide](WEB-ADMIN.md#certificate-authorities)). Revoking an intermediate because its key leaked now also puts its certificate's and its key's hashes into the signed list of roots (`server_trust@1`, new optional field `revoked`, entries `sha256` and `spki_sha256`), and the Windows, Linux and Android agents refuse any server, edge or MQTT broker that presents a revoked CA certificate or any certificate with a revoked key (so a re-signed copy of the leaked certificate is refused too), from their next sync. A tenant with one root now gets such a list as soon as it revokes a CA. The API now refuses (409) to revoke a CA whose key another CA in use still holds, and to register a root or intermediate whose key was revoked: make a new key. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything. Within a minute of starting, the server publishes a list naming every CA already revoked; devices take it at their next sync once their agent is updated.
  - **By hand:** nothing.
  - **Older agents** ignore `revoked` and keep trusting a revoked intermediate until the root is replaced: while any remain, replace the root after a server TLS key leaks, as before.
  - **Rolling back:** the older server keeps the lists already published (agents keep refusing what they name) and publishes none for new revocations; its next change of roots publishes a list without them.

- **The tray starts again on Windows 7, 8 and 8.1** ([guide](WINDOWS-LINUX.md)). Since 5 Dec 2026 the tray of the Windows 7, 8 and 8.1 agent imported a Windows 10 function, so Windows refused to start it there (the agent itself was unaffected). The build of that agent now checks every program against the functions Windows 7 has and fails otherwise. No migration, variable, secret, port or setting.
  - **Runs by itself:** devices on Windows 7, 8 and 8.1 get the fixed tray with the agent update; it starts at the next sign-in.
  - **By hand:** nothing.
  - **Rolling back:** the older release's tray doesn't start on these Windows versions.

- **MyDM's roots in the FreeBSD trust store** ([guide](FREEBSD.md#settings-shared-with-windows-and-linux)). The built-in policy **MyDM roots** now names FreeBSD too in its `desktop.ca_certificates@1` setting (`default-mydm-roots`), so FreeBSD devices get MyDM's roots in use like Windows and Linux ones: the agent writes each to `/usr/local/share/certs` and runs `certctl rehash`. No migration, variable, secret, port or setting type.
  - **Runs by itself:** within a minute of the start, **MyDM roots** gets a new version that includes FreeBSD, every group moves to it, and FreeBSD devices install the roots at their next sync.
  - **By hand:** nothing.
  - **Rolling back:** the older release sees the same certificates and leaves the version in place, so FreeBSD devices keep the roots until the roots change.

- **Numbers across the console open what they count** ([guide](WEB-ADMIN.md#devices)). Additive filters, each with the rules of the number it opens, never matching a retired device, an unknown value a `400`: `GET /api/v1/devices` takes `profile_results=none` (Windows, Linux and FreeBSD devices without any compliance profile result), `services` (`reporting`, `finding`, `failed`, `rolled_back`, `pending_reboot`, as Compliance → Services counts them) and `security` (`reporting`, `stale` with `stale_days`, `with_<kind>`, `without_<kind>`, as Security tools counts them); with `counts=true` its `counts` also carry `not_seen` (devices not seen for `devices.not_seen_days`; `not_seen_day` is unchanged). `GET /api/v1/compliance/results` takes `platform`, matches `state=unknown` to what the summary counts as unknown, and answers `total` (when no device is named) and each result's `hostname` and `platform`. The Services summary is now counted per device with the same conditions as the filter: the same numbers as before. The console links names of devices, groups, policies, apps, people and scripts only where the caller's role may open them, and the device list takes a group (`#/devices?group=<id>`). `mydmctl devices list` gains `--profile-results`, `--services`, `--security` and `--stale-days`, `mydmctl compliance results` `--profile`, `--platform`, `--state` and `--limit`. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything.
  - **By hand:** nothing.
  - **Rolling back:** older releases ignore the new filters, so a link from a newer console opens the unfiltered list; nothing is stored.

- **The home page's figures open the devices they count** ([guide](WEB-ADMIN.md#home-page)). `GET /api/v1/devices` takes two optional filters, `compliance` (`compliant`, `non_compliant`, `pending`, `not_reporting`) and `seen` (`recent`, `not_seen`, `never`, against `devices.not_seen_days`), with the home page's rules: they never match a retired device, and `counts` follows them; an unknown value is a `400`. With `counts=true` the answer also carries `not_seen_days`. A caller limited to device groups may now list devices without naming one of its groups and gets the devices of all its groups (before: `403`); naming a group outside them is still refused. The console's device list keeps its filters in the address (`#/devices?compliance=…`; `#/devices` still opens the whole list), and `mydmctl devices list` gains `--compliance` and `--seen`. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything.
  - **By hand:** nothing.
  - **Rolling back:** older releases ignore the two filters (the list is then unfiltered) and refuse a scoped list without a group again.

- **What needs attention on the home page** ([guide](WEB-ADMIN.md#home-page)). `GET /api/v1/dashboard` gains `certificates`, `approvals` and `failed_commands`, each only for callers who may see the same items on their own page (password views and settings changes only while their two-admin rule is on or one still waits); `GET /api/v1/pki/health` gains `keys` and `key_warn_days`. New route `GET /api/v1/commands/failed` (`device.view`) and the console pages **Devices → Failed commands** and **Devices → Password views to approve**. New server settings `pki.key_warn_days` (default 60) and `devices.failed_commands_days` (default 7). `GET /api/v1/store-requests` now lists only requests of devices in the caller's device groups, as the other request lists already did; `GET /api/v1/credential-requests` applies the groups before its limit of 200 and adds each device's `hostname`. No migration, variable, secret or port.
  - **Runs by itself:** everything.
  - **By hand:** nothing. An API token limited to device groups that read App Store requests of other groups now gets only its own groups'.
  - **Rolling back:** older releases leave the new fields out and ignore both settings.

- **Compliance over time** ([guide](WEB-ADMIN.md#compliance)). Migration `20261216000200` adds the table `compliance_daily` (expand only: append-only, row-level security like every tenant table). Once a day, after the cleanup hour (`cleanup.hour_utc`, UTC), `mdm-api` writes a summary per device group, platform and profile; **Compliance → Over time**, `GET /api/v1/compliance/trend` (`device.view`) and `mydmctl compliance trend` read it. New server setting `history.compliance_trend_days` (default 730; the nightly cleanup deletes older days). No variable, secret or port.
  - **Runs by itself:** the migration, and the first summary on the first day after the upgrade once the cleanup hour has passed (or at once, when the upgrade happens after it).
  - **By hand:** nothing. **The trend starts empty on upgrade**: nothing is filled in for days before the first summary, since the live tables keep only each device's newest state.
  - **Rolling back:** older releases don't read or write the table and leave it as it is; the next upgrade carries on from the days already written (the days in between stay empty).

- **Files the agent writes for people are readable by them** (fix, 16 Dec 2026; [guide](WINDOWS-LINUX.md#branding-images)). On Linux and FreeBSD the agent left folders it made, and files made by programs it ran, readable by root only. GNOME then ignored the wallpaper and lock screen (`desktop.branding@1`) and the screen lock (`desktop.screen_lock@1`), although the device reported them as applied; kiosk sessions, browser policies for silent sign-in, the list of default apps per file type (after a web app was added) and time servers for `systemd-timesyncd` could be affected too. On Windows, people could not read the icons of web apps. No migration, variable, secret, port or setting.
  - **Runs by itself:** the updated agent opens what an older one left closed, at the end of its first round, and rebuilds GNOME's settings. Signed-in people may have to sign out and in again. Only folders with exactly mode 0700 and files with exactly 0600 from a fixed list are changed; the agent's own state, keys and passwords stay readable by root only.
  - **Changed:** programs and scripts the agent starts (`mdm.script@1`, `run_script`) now run with umask 022 instead of 077, like an administrator's shell. A script that writes a secret outside its own run folder must set the file's rights itself (`umask 077` or `chmod 600`).
  - **Scripts are cleaned up in every case:** a run's folder was already deleted after the script ended, but stayed when the agent was stopped during the run. The updated agent deletes such leftovers when it starts, and its own update and uninstall scripts delete themselves.
  - **By hand:** nothing. GNOME devices start to enforce the screen lock they already reported.
  - **Rolling back:** what was opened stays open; an older agent closes GNOME's settings again at its next change.

## 26.12.18

This is the release planned as 26.12.17. A server already on the 26.12.17 image has these changes and can move to 26.12.18 like any other.

- **New app versions from feeds are found again.** In 26.12.16 the staging service ran out of database connections whenever it had a new app version to record. Tracked apps then showed the error `pool timed out while waiting for an open connection` and got no new versions.
  - **Runs by itself:** everything. Each tracked app is checked again at its feed's next interval (6 hours by default). The staging service now uses up to 9 database connections instead of 5.
  - **By hand:** nothing.
  - **Rolling back:** 26.12.16 has the error again.
- **Start menu icons on Windows** ([guide](WINDOWS-LINUX.md)). The Start menu entries **MyDM** and **MyDM App Store** had a blank page instead of the MyDM icon. The agent's MSI now makes ordinary shortcuts to `mydm-tray.exe`, which carry its icon. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything. The agent update replaces both shortcuts.
  - **By hand:** nothing.
  - **Rolling back:** an older agent package brings the blank icons back; the entries still work.

- **Code signing of uploaded Windows programs and installers** ([guide](WEB-ADMIN.md#code-signing), [design](design/code-signing.md)). An EXE or MSI uploaded without a signature is signed with a certificate from the new **code-signing** intermediate under the MyDM root and time-stamped (by MyDM's own RFC 3161 authority by default), and Windows devices trust it through the new setting type `windows.code_signing_trust@1` in each group's Settings policy. Migration `20261216000600_code_signing` adds the intermediate role `code_signing`, the tables `signing_certs` and `signed_content`; new settings `codesign.*` (Settings → Keys and secrets → Code signing), new routes `GET /api/v1/code-signing`, `POST /api/v1/code-signing/renew`, `POST /api/v1/content/{sha256}/sign` and, off until `codesign.tsa_public` is on, the public `POST /pki/tsa` on the device API. No new variable, secret or port.
  - **Runs by itself:** the migration. Nothing is signed until the code-signing intermediate exists; until then uploads are used as they come and the upload result says why.
  - **By hand:** create the intermediate (**Certificate authorities → New intermediate → Code signing**), sign its request offline and upload it. Uploads from before stay unsigned: sign them with `POST /api/v1/content/<sha256>/sign` and point their policies at the new SHA-256, or upload them again. With `MDM_PKI_URL` unset and `MDM_PUBLIC_URL` not reachable over plain HTTP from Windows PCs, set `MDM_PKI_URL` (Windows checks the CRL address in the signing certificate).
  - **Older agents:** report `windows.code_signing_trust@1` as an unknown setting type and keep working; update them so Windows trusts the signed files without an unknown-publisher prompt. Linux, FreeBSD and Android agents never get it.
  - **Rolling back:** the older release ignores the new tables and settings; the signed copies stay in the content store and policies that use them keep working. Devices keep the certificates the agent added until the setting is removed (an older server publishes Settings policies without it, and the agent then removes what it added).

- **RSA 4096 beside ECDSA P-384, both roots in device trust stores, and withdrawing a CA** ([guide](WEB-ADMIN.md#certificate-authorities)). New roots and intermediates are ECDSA P-384 (was P-256), and the server TLS chain can have an RSA 4096 twin for clients that take only RSA: the server picks the chain by what the client offers. **Key setup** on a new server makes both roots and both server TLS intermediates, and the recovery kit holds the RSA root as `root_ca_rsa`. Every root in use (`active`, `next`, `retiring`) goes into the trust store of every Windows, Linux and Android device through the built-in **MyDM roots** policy (next entry). Intermediates can now be cancelled (pending), withdrawn (the RSA server CA) or revoked because their key leaked (a replaced one: every certificate it issued is revoked, and the console asks to confirm how many devices must be enrolled again; agents don't check revocation lists, so for a leaked server TLS key replace the root as well); the RSA root can be withdrawn once its intermediates are. Migration `20261216000400_ca_key_family` adds `cert_authorities.key_family` (`ecdsa` for every existing row) and allows one active intermediate per role and key family. New route `POST /api/v1/pki/intermediates/{id}/withdraw` (`key.manage`); `POST /api/v1/pki/intermediates` takes `key_type` (`ecdsa-p384` default, `rsa-4096` for `server_tls` only, `ecdsa-p256`); `mydmctl keytool ca-root-new` takes `--key-type ecdsa-p384|rsa-4096`. No variable, secret, port or setting.
  - **Runs by itself:** the migration, when `mdm-api` starts. Existing P-256 roots and intermediates keep working; a root made with `keytool ca-root-next` from a P-256 root is P-384. Within a minute of the start the **MyDM roots** policy gets a version with the roots and every group carries it, and devices install them at their next sync.
  - **By hand:** the new upgrade check **Certificate authorities use ECDSA P-384 and RSA 4096** lists what is left: rotate a P-256 root to P-384 (`keytool ca-root-next`, then the steps under **Roots**), create P-256 intermediates again, and, for the RSA chain, make a root with `mydmctl keytool ca-root-new --key-type rsa-4096`, register it, then create a **Server TLS** intermediate with key **RSA 4096** and sign it with that root. All optional: nothing stops working without them.
  - **Older agents** don't use RSA: the RSA chain only serves clients that offer nothing but RSA.
  - **Rolling back:** the older release ignores `key_family`, so with an RSA intermediate active it could serve either chain to agents; withdraw the RSA server CA before going back. Devices keep the roots in their trust store until a policy changes them.

- **Devices stop applying the policies of a group they left** ([contract §7](contracts/v1.md)). The sync answer now names every group the device is in, in a list signed for that device with the command key (`group_membership@1`, with the device's ID, the time and a counter that only moves forward), and 26.12.18 agents (Windows, Linux, FreeBSD and Android) drop what they held for any other group and undo its settings. Before, an agent kept the manifest of every group it had ever been in. MyDM has no way to move a device between groups yet (devices keep the group they enrolled into, and a replacement inherits it), so this mostly matters for devices whose group a database change or a future feature moves; it also keeps a device's merged policy equal to the one the server expects. Agents ignore a list that doesn't verify, names another device, or is older than the last one they took, so nobody can strip a device's policies without the command key. Migration `20261217000200_group_membership_counter` adds the table `group_membership_counters`. No variable, secret, port or setting; a server without `MDM_KEK` sends no list, and its devices keep what they hold.
  - **Runs by itself:** at the first sync after both the server and the agent are on 26.12.18. A device that was ever moved between groups undoes the settings of its old groups then; its next report no longer lists them.
  - **By hand:** nothing. If a device should keep settings from an old group, assign that policy to its current group before upgrading the agents.
  - **Older agents** ignore `group_membership` and keep what they hold, as before. A 26.12.18 agent with an older server keeps everything too.
  - **Rolling back:** an older server doesn't send the list, so agents keep what they hold from then on; settings already undone come back only if their group is the device's group again. Restoring a database backup needs nothing either: counters follow the server's clock, so devices take the next list.

- **MyDM's roots on every device** ([guide](WEB-ADMIN.md#mydm-roots-on-every-device)). A built-in policy **MyDM roots** carries every root in use into the trust store of Windows, Linux and Android devices (`desktop.ca_certificates@1`, `android.ca_certificate@1`). The server keeps it current with the roots and assigns it to every device group, custom ones too, at priority −1000, below anything an admin assigns, also when an admin changes a group's assignments. Devices without a group, enrolled before the default groups existed, get it through the new built-in group **Devices without a group**: they stay without a group, but are sent that group's manifest, and the group also counts for them for the files its policies name, Windows update approvals, sign-in settings, readiness and update rollouts. The policy can't be edited or deleted, nor the group deleted. Migration `20261217000100_root_policy` adds the table `root_policies`; the policy list (`GET /api/v1/policies`) marks the policy `root_policy: true`, and the effective policy shows it as kept by MyDM. No variable, secret, port or setting.
  - **Runs by itself:** within a minute of the start, once a root is registered: the policy and the group are made, the policy is published, and every group gets a new manifest revision with it. Devices install the roots at their next sync. A server that ran an earlier build of this release, whose default policies carried the roots, publishes the default policies again without them; the settings keep their ids and values, so devices change nothing in their trust stores.
  - **By hand:** nothing. To give devices without a group more policies, assign them to **Devices without a group**, or move the devices into a group.
  - **Older agents** take the roots like any policy setting; agents that don't know `android.ca_certificate@1` or `desktop.ca_certificates@1` report them `unsupported`.
  - **Rolling back:** the older release ignores `root_policies` and sends nothing to devices without a group; groups keep the roots policy assigned until their assignments are changed. Devices keep the roots in their trust store.

- **Shorter server certificates, renewed at two thirds; no certificate outlives its CA.** The server certificates MyDM issues itself (`MDM_TLS_NAMES`, `MDM_SSO_DEVICE_URL`, the reverse proxy's files in `MDM_DEVICE_PROXY_CERT_DIR`, the sign-in broker) now last 47 days, the lifetime the CA/Browser Forum sets for public TLS certificates from March 2029, instead of 90, and are replaced once two thirds of their lifetime have passed (about 16 days before they end) instead of 30 days before. Device, edge and staging certificates keep `devices.cert_days` (365) and renewal at 70 %; device-user certificates keep 7 days. Every certificate, intermediates too, now ends at the latest when the CA that signed it ends. No migration, variable, secret, port or setting.
  - **Runs by itself:** each service replaces its 90-day certificate once two thirds of it have passed, then issues 47-day ones; a reverse proxy picks up the new files as before.
  - **By hand:** nothing. If something outside MyDM pins the server certificate itself (not the CA), it has to follow the faster changes; pin the root CA instead.
  - **Rolling back:** the older release issues 90-day certificates again and renews them 30 days before they end.

- **MSIs that register no product are no longer installed in every round** ([guide](WINDOWS-LINUX.md)). Mozilla's Firefox MSI only runs its EXE installer, so its product code never shows up and agents ran it again at every sync. Updated Windows agents learn the entry the install adds under Apps and features and find the app by it; when they can't tell, the setting reports that the MSI registered no product and the package isn't run again. No migration, variable, secret, port or setting.
  - **Runs by itself:** after the agent update, such an app is installed at most once more per package; the next rounds find it or report it.
  - **By hand:** for an app that reports "registered no product", set **Installed name** (`display_name`) in its setting to its name under Apps and features (for Firefox, e.g. "Mozilla Firefox (x64 en-US)").
  - **Rolling back:** an older agent ignores what the new one remembered and installs such an MSI in every round again.

- **Issuer and revocation addresses in issued certificates** ([guide](WEB-ADMIN.md#certificate-authorities)). Device, edge, staging, device-user and server TLS certificates issued from now on carry Authority Information Access (`caIssuers`: `<base>/pki/ca/<ca id>`) and CRL Distribution Points (`<base>/pki/crl/<ca id>`), where the base is the new optional variable `MDM_PKI_URL`, else `MDM_PUBLIC_URL`. New public route `GET /pki/ca/{ca_id}` on the device API serves the CA certificate (DER). Their subject now also names the organization (and country) of the intermediate that issued them, and new intermediates take the **Organization** setting (`branding.organization`), else the root's organization, instead of always "MyDM". `mydmctl keytool ca-root-new` gains `--organization`. No migration, secret, port or setting.
  - **Runs by itself:** certificates are renewed as before (server certificates 30 days before they end, device certificates at their renewal), and the new ones carry the addresses. Existing certificates and intermediates keep working unchanged.
  - **By hand:** nothing. Where devices can't reach `MDM_PUBLIC_URL` without TLS problems (for example Windows clients that check revocation before they trust MyDM's CA), set `MDM_PKI_URL` to a plain-HTTP address of the device API that devices reach, e.g. `http://mdm.lan:8081`. To have the organization in the names of existing intermediates, create them again (**New intermediate**) and sign them offline; the root's own name can't change without replacing the root.
  - **Rolling back:** the older release ignores `MDM_PKI_URL` and doesn't serve `/pki/ca/<id>`, so the caIssuers address in certificates issued meanwhile answers 404 until they are renewed. Clients that already trust the chain are unaffected; the CRL address keeps working.

- **Warning for edges on the central database** ([guide](BRANCH-SITES.md#moving-off-the-old-edge)). An edge started with `MDM_ROLE=edge` and the central `MDM_DATABASE_URL` (no `MDM_SERVER_URL`) is the old interim edge. It still runs, but it is deprecated and goes in a later release. No migration, variable, secret, port or setting.
  - **Runs by itself:** the old edge logs the warning when it starts, and writes `edge.legacy_running` to the audit log when it starts and once a day while it runs (at most once per host and 12 hours). Until a week after its last entry, the check **Edges on the central database** under **Settings → MyDM updates → After the upgrade** names the hosts, and Owners and Admins see the upgrade banner.
  - **By hand:** move each such edge to the edge cache: add it under **Settings → Sites**, then start it with `MDM_SERVER_URL` and the join token instead of the database URL.
  - **Rolling back:** older releases ignore the audit entry and have no such check.
- **Storage use per category** ([design](design/storage-limits-and-logging-controls.md)). The Storage panel under Settings shows how much of the content store each kind of content takes (apps, Windows updates, update catalogs, drivers, agent packages, boot images, Administrative Templates, scripts, web app icons, other files). `GET /api/v1/storage` adds `categories`. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything, at the next storage check (hourly, or **Check now**).
  - **By hand:** nothing.
  - **Rolling back:** older releases leave `categories` out and the panel doesn't show the table.
- **Certificate health** ([guide](WEB-ADMIN.md#certificate-authorities)). **Settings → Signing keys and certificates → Certificate authorities** shows when each root and intermediate ends and how many device, edge and staging certificates end soon or have ended, from the new route `GET /api/v1/pki/health` (permission `key.view`, like `/api/v1/pki`) and `mydmctl pki health`. New server settings `pki.ca_warn_days` (default 180) and `pki.cert_warn_days` (default 30). No migration, variable, secret or port.
  - **Runs by itself:** everything. If a root or intermediate in use ends within 180 days, everyone with `key.view` sees a warning on every page after the upgrade.
  - **By hand:** nothing. To warn earlier or later, change **Warn before a certificate authority ends** under Settings.
  - **Rolling back:** older releases ignore the two settings and have no such route or banner.
- **Failing-rule report** ([guide](WEB-ADMIN.md#compliance)). **Security → Compliance → Failing rules** lists the rules failing on the most devices across the fleet, with filters by profile, group and platform, the devices behind each rule and an export. `GET /api/v1/compliance/failing-rules` now also works without `profile_id`, takes `group_id` and `platform`, and adds `profile_id`, `title` and `reporting` to each item and `not_reporting` to the answer; the new route `GET /api/v1/compliance/failing-rules/devices` needs `device.view` like the report. `mydmctl compliance failing-rules` takes `--profile`, `--group` and `--platform` (without them it failed before), and `failing-devices <rule>` is new. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything.
  - **By hand:** nothing.
  - **Rolling back:** older releases need `profile_id` again and ignore the other filters.
- **Home page** ([guide](WEB-ADMIN.md#home-page)). The console now opens on **Devices → Overview**: devices by platform and compliance, devices not seen for a while and compliance profile rates by profile, platform and group, from the new route `GET /api/v1/dashboard` (permission `device.view`, limited to the caller's device groups). New server setting `devices.not_seen_days` (default 7). No migration, variable, secret or port.
  - **Runs by itself:** everything. The device list is still at **Devices → All devices** (`#/devices`), and bookmarks to it keep working.
  - **By hand:** nothing.
  - **Rolling back:** older releases open on the device list again and ignore the setting.
- **TortoiseGit and RabbitVCS in the development templates** ([guide](APP-STORE.md#application-templates)). **Development (open source)** and **Development (free of charge)** now also offer TortoiseGit on Windows (winget) and RabbitVCS for GNOME's Files on Debian and Ubuntu (apt). No migration, variable, secret, port or setting.
  - **Runs by itself:** nothing. Groups that already have one of these templates keep the apps they have.
  - **By hand:** to offer the new app to such a group, apply the template to it again. Apps already tracked are kept. On Ubuntu the universe feed supplies RabbitVCS.
  - **Rolling back:** an app already tracked stays tracked and offered; untrack it if you don't want it.
- **New home screen for multi-app kiosks on Android** ([guide](KIOSK.md#what-happens-on-the-device)). Updated Android agents show the locked Launcher3 home screen instead of the basic grid for `android.kiosk@1` with `multi_app`, with the same apps, title and buttons. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything, at the first sync after the agent update. Kiosks stay in lock task throughout; the home screen changes once.
  - **By hand:** nothing. Tell the people at the kiosks that the screen looks different.
  - **Rolling back:** an older agent shows the basic grid again. A device whose new home screen stopped three times already uses the basic grid by itself.
- **Android no longer asks which home app to use.** The agent's kiosk, lost-mode and sign-in screens were always listed as home apps, so fully managed phones without a kiosk could show Android's chooser when Home was pressed. They are now home apps only while in use. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything, when the updated agent starts.
  - **By hand:** nothing. A person who chose the agent's screen as home app before gets the phone's own launcher back.
  - **Rolling back:** an older agent lists its screens as home apps again.
- **Location reports on Android: no more report every minute.** With location reporting or lost mode on, the agent took its own network listener for a network change, reported once a minute, kept the phone awake, and put off the scheduled and lost-mode reports. The report at shutdown, which never came, works now. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything, when the updated agent starts. Device pages then list far fewer `network_change` reports.
  - **By hand:** nothing. The extra reports already stored go with `location.retention_days`.
  - **Rolling back:** an older agent reports every minute again.
- **Replacing the root CA without losing a device** (contract §50; [guide](WEB-ADMIN.md#certificate-authorities), [design](design/root-ca-rotation.md)). Migration `20261215000100_root_ca_rotation` adds the table `server_trust_versions`, the columns `cert_authorities.cross_cert_pem` and `devices.server_trust_version`, and the root statuses `next`, `retiring` and `revoked`. New routes `POST /api/v1/pki/roots/{id}/activate` and `/retire` (`key.manage`), new commands `mydmctl pki` and `mydmctl keytool ca-root-next`. No new variable, secret or port.
  - **Runs by itself:** the migration. Nothing changes for devices until you register a second root. From this release on the services renew the certificates they issue themselves (`MDM_TLS_NAMES`, `MDM_SSO_DEVICE_URL`) 30 days before they end, and within a minute after a new server TLS intermediate, without a restart.
  - **Changed:** a root registered after the first one starts as **next**; it used to be in use at once. It must have the same subject name as the root before it (`keytool ca-root-next` makes it so), and new intermediates are accepted only when the root in use signed them. Scripts that register a second root have to switch to it as a step of its own.
  - **By hand:** nothing. Two things only when you replace the root: with your own certificate files (`MDM_TLS_CERT`), add the cross-signed certificate and the old root to the chain file; with `MDM_CA_SHA256` set, remove it or set the new root's hash before you retire the old root.
  - **Older agents:** ignore the list of roots and stay connected through the cross-signed certificate until the old root ends. The console counts them as not reporting. Update them before you retire a root whose key leaked.
  - **Rolling back:** finish a rotation first (no root **next** or **retiring**), or take the server back before switching. The older release doesn't send the cross-signed certificate, so devices that know only the old root would refuse a server certificate of the new one.
- **Install scripts offer the new agents right after a server update** (fix, 15 Dec 2026). The one-line commands kept installing the agent version the server had stored before, until something fetched the new one. They now name the newest version the server's agent index lists; its package is fetched when the first device asks, and the stored version stays in use where the download failed. No migration. **By hand:** nothing; one-line commands copied before the update stop with a hash mismatch, as after every new agent release, so make new ones.
- **A feed that asks to wait is checked again after that wait** (fix, 16 Dec 2026). When a feed answers that it is limiting requests (HTTP 429, or GitHub's limit without a token, with `Retry-After` or `X-RateLimit-Reset`), staging used to check the app again only after the feed's poll interval (6 hours by default), so a newly tracked winget app could stay without a version that long. It now checks again after the wait the feed asked for, at least 30 seconds and at most the feed's poll interval. Migration `20261216000100_app_source_next_poll` adds the column `app_sources.next_poll_at`. No variable, secret, port or setting.
  - **Runs by itself:** the migration, when `mdm-api` starts. Apps polled before it stay on their schedule.
  - **By hand:** nothing.
  - **Rolling back:** the older release ignores the new column and checks a limited feed after its poll interval again.
- **Windows 7 and 8: the agent starts again** (fix, 15 Dec 2026). Agents for Windows 7 and 8 built since ransomware protection was added did not start, because they asked Windows for a function that only Windows 8.1 and later have.
  - **Runs by itself:** nothing to migrate. Windows 8.1 and later are unchanged.
  - **By hand:** on Windows 7 and 8, skip agents built from 26.12.15 and 26.12.16 and install this release's.
  - **Rolling back:** don't go back to those two agents on Windows 7 and 8.
- **Download pause in the Android kiosk follows `in_kiosk`** (contract §45). The App store now offers **Pause downloads** and **Resume downloads** in its menu, and in a kiosk both the store and the kiosk's Device settings screen offer a new pause only when `mdm.download_rules@1` has `user_pause.in_kiosk` on (before, Device settings in a kiosk offered it whatever the setting said). The reminder before a pause ends opens, in a kiosk, only a screen the kiosk's buttons open. No migration, variable, secret, port or setting.
  - **Runs by itself:** everything, when the updated agent starts.
  - **By hand:** turn on **Also in kiosk mode** (under the user pause) where people at kiosks should keep pausing downloads.
  - **Rolling back:** an older agent shows the pause on Device settings in a kiosk again and none in the store.
- **Rescan before automatic approval** ([design](design/app-lifecycle-and-internal-app-store.md)). The setting `scan.max_age_hours` (default 24) is now in use: with malware scanning on (`scan.mode` `warn` or `block`, for the app or everywhere), a version due for automatic approval whose newest scan is older than that is scanned again first, and is approved only once the new result is clean. A failed or unclear rescan (`error`, `unknown`; under `scan.require_result`) moves the version to review, a detection too; a `pending` one is asked again. No migration, variable, secret or port; the engine's summary (`POST /api/v1/app-updates/run`) gains `waiting_for_rescan`.
  - **Runs by itself:** the first engine pass after the update queues a rescan for every automatically approved app whose waiting version was scanned more than `scan.max_age_hours` ago. Staging takes 20 per round; those approvals come one or more rounds later than before.
  - **By hand:** nothing. While no scanner is configured, queued rescans wait, and so do those approvals; the versions say so in their review notes. Set `scan.mode` to `off` where you have removed ClamAV and VirusTotal. Pass-through packages (kept only at their source) are downloaded again into a temporary file for the rescan and deleted after it; one that can't be fetched, or no longer matches at its source, goes to review with a note saying which, and so does a version whose package file is gone from the content store. Manual approvals are unchanged.
  - **Rolling back:** the older release ignores the setting again and leaves queued rescans for staging to finish.

## 26.12.16

- **Devices download only the files meant for them** (security fix, 15 Dec 2026). `GET /device/v1/content/{sha256}` now serves a device a file only when something sent to that device names it: a policy assigned to its own group, a command for it that is queued or delivered, a script run of its own that hasn't finished, or a current agent package. Any other hash answers `404`, as an unknown one always did, so a device can no longer fetch another group's packages, pictures or script bodies by their hash. Branch edges (`/edge/v1/content`) still fetch any file of their tenant. No migration, variable, secret or port.
  - **Runs by itself:** everything. Agents already fetch only what their policies and commands name, so they need no update.
  - **Check:** a device that is between policy versions can get `404` for a file its new policy no longer names; agents retry after their next sync and pick up the current files. A `404` that doesn't go away shows in the device's report as a failed download, and the server logs it at info level as `content not named for this device`.
  - **By hand:** nothing.
  - **Rolling back:** the older release serves any file of the tenant again.
- **Virtual machines: guest tools and serial console** (contract §49; [guide](WINDOWS-LINUX.md#virtual-machines)). New settings `linux.vm_guest_tools@1`, `windows.vm_guest_app@1` and `desktop.serial_console@1`, the inventory section `virtualization`, the mode `vm` when an app is added to a policy, and **Serial console** in Linux boot profiles. Migration `20261212000600_vm_app_adds` widens a check on `app_policy_adds`. No new variable, secret, port or permission.
  - **Runs by itself:** the migration. Devices with the new agent report whether they are virtual machines. Nothing is installed and no start-up configuration changes until a policy carries one of the settings.
  - **By hand:** nothing.
  - **Older agents:** report the settings unsupported (counted as compliant) and don't report the section.
  - **Rolling back:** take the settings out of the policies first and let the devices sync, so the agents put the start-up configuration back; the older release refuses to publish policies with them, and an older agent can't undo them. The older release also refuses an app waiting to be added with mode `vm`: add or remove it before.
- **TPM unlock of encrypted Linux drives, two fixes** (`mdm.disk_encryption@1`, [guide](WINDOWS-LINUX.md)). No migration, no setting change.
  - **Runs by itself:** updated agents rebuild the start-up image again when the rebuild after enrolling the TPM failed or was cut short, and report the setting pending until it is done. Packages that automatic setup (`mdm.device_setup@1`) installed for disk encryption (`tpm2-tools`, `systemd-cryptsetup`) are no longer removed while `/etc/crypttab` names `tpm2-device`, so later `dracut -f` runs (kernel updates) keep working after the setting is dropped.
  - **By hand:** devices enrolled by an older agent whose start-up image never got the TPM unlock (they still ask for the passphrase at every start although the setting is compliant) are not found by themselves: run `dracut -f` on them once, or with `tpm2-tools` missing after the setting was dropped, install it again (`apt-get install tpm2-tools systemd-cryptsetup`, `dnf install tpm2-tools`) and then run `dracut -f`.
  - **Rolling back:** older agents ignore the pending mark in `/etc/dracut.conf.d/mydm-tpm2.conf` (a comment) and remove the packages again when the setting is gone.

## 26.12.15

The baseline release (see [Baseline](#baseline)): installations of 26.12.2 are reinstalled, not upgraded. The notes below are for servers that ran a build of `main` between 4 and 15 Dec 2026.

- **Built-in default policy per platform** ([guide](WEB-ADMIN.md#built-in-default-policies), [design](design/default-agent-policies.md)). Migration `20261214000300_default_policies` adds the table `default_policies`. New read-only field `default_platform` on policies in `/api/v1/policies`. No new variable, secret, port or setting type.
  - **Runs by itself:** at the first start of the new release, once a policy signing key is active, the setup step `default_policies` creates the groups **Windows (default)**, **Linux (default)**, **Android (default)** and **FreeBSD (default)** and the policies **MyDM agent (…)**, signs version 1 of each with the existing policy key and assigns it to its group at priority 0 (audited as `system:setup`). A name that is already taken gets " (2)". Without `MDM_KEK` the step waits for a start with it.
  - **Devices that already have a group are not touched**, and devices enrolled earlier without a group stay without one. From now on a device enrolled with a token that names no group joins its platform's default group; tokens with a group, and on Android a group set for the management mode (`enrollment.android_group.<mode>`), still win.
  - **By hand:** nothing. To give ungrouped devices that were enrolled earlier the default policy, move them to their platform's default group on the Devices page. Windows devices in a default group get the agent watchdog; turn it off in **MyDM agent (Windows)** if you don't want it.
  - **Older agents:** the settings are existing ones (`mdm.agent_ui@1`, `mdm.agent_protection@1`); an agent that doesn't know one reports it `unsupported`, which counts as compliant.
  - **Rolling back:** the previous release ignores the table and the field; the groups and policies stay as ordinary ones, and new devices without a group are enrolled without one again.

- **Android work profile follow-ups** ([guide](ANDROID-MANAGEMENT.md#work-profiles), design `docs/design/android-work-profile-follow-ups.md`; migration `20261214000800_work_profile_notices`, runs by itself): new columns on `devices` (`work_off_since`, `work_profile_likely_removed_at`, `work_profile_removed_at`, `work_profile_removal_disputed_at`) and `enrollment_tokens.require_signin`, table `work_profile_notice_keys`; device routes `POST /device/v1/work-profile/notice-key` and `/work-profile/notice` (no port change, behind a reverse proxy pass them like the rest of `/device/v1`); settings `enrollment.android_group.fully_managed|byod_work_profile|cope_work_profile` (empty), `devices.byod_removed_after_days` (30) and `devices.byod_unenroll_after_days` (90); optional fields `android.wifi@1` `allowOnPersonalDevices` and `require_signin` on `POST /api/v1/enrollment/android-byod`.
  - **Runs by itself:** nothing moves enrolled phones. From the upgrade on, a personal phone silent for 30 days shows **Work profile likely removed** and is retired 60 days later; set both settings to 0 first if you don't want that.
  - **By hand:** nothing. To use groups per mode, press **Create a group per mode** on the Settings page.
  - **Devices and agents:** work-off and removal notices need the new app on the personal side, and a phone set up again (the key is made at setup); older phones age as before. Older agents ignore `allowOnPersonalDevices` and keep reporting Wi-Fi not allowed on work-profile phones. A link with **Require sign-in** enrolls only with this release's app.
  - **Rolling back:** older code ignores the new columns and table; a sign-in-only link then enrolls without a sign-in, so revoke such links before rolling back.
- **Rolling back to an older release works again.** Until now a server refused to start on a database a newer release had migrated (`migration … was previously applied but is missing`), so the "Roll back" steps of this file failed. From this release on the server leaves migrations it doesn't know alone, as the expand-then-contract rule allows. Runs by itself: nothing. By hand: nothing. Roll back: only to this release or a later one; an older release still refuses a database a newer one migrated, so restore the backup taken before the upgrade instead (docs/design/backup-upgrade-and-rollback.md).
- **Key setup in the browser and the upgrade wizard** ([guide](FIRST-RUN.md#key-setup), [design](design/key-setup-and-upgrade-wizards.md)). Migration `20261214000700_server_versions` adds the table `server_versions` (row-level security): which server versions started and whether an admin read their upgrade notes. New routes `GET /api/v1/key-setup` (`key.view`), `GET /api/v1/upgrade` (`setting.view`) and `POST /api/v1/upgrade/acknowledge` (`setting.edit`); new command `mydmctl keytool kit-open`. No new variable, secret or port.
  - **Runs by itself:** the migration. The first start of this release records the version; on an existing installation the console then shows Owners and Admins a banner with this page's notes since the version that ran before (where known) and the checks that need attention.
  - **Root CA pin from the database:** with `MDM_CA_SHA256` unset, one-liners, QR codes, network boot and staging setup files now pin the active root CA the server has registered. With the variable set nothing changes; Settings → Key setup warns when the two differ.
  - **Device API and MQTT wait for their CA:** with `MDM_TLS_NAMES` set and no server TLS intermediate yet, `mdm-device` no longer stops; it serves plain HTTP as before and starts its TLS listener within 15 seconds of the intermediate being signed.
  - **By hand:** nothing. Servers whose keys were made with `setup-keys.py` or `mydmctl keytool` show Key setup as done.
  - **Devices and agents:** not affected.
  - **Rolling back:** set `MDM_CA_SHA256` to the root CA's hash first (Settings → Key setup shows it), because the older release reads the pin only from the variable. The older release ignores the table.
- **Choose where PCs get Windows updates** ([guide](WEB-ADMIN.md#where-pcs-get-windows-updates)). New settings `windows_update.*` point every Windows PC at MyDM's built-in WSUS function or at your own WSUS server; the first-run wizard asks too. No migration, variable, secret or port.
  - **Runs by itself:** nothing. The choice starts as **Not managed**, and policies that already carry `windows.update_source@1` keep working and win over it. With **your own WSUS server** chosen, MyDM stops downloading the update catalog and looking up drivers, and refuses new update and driver approvals.
  - **By hand:** nothing. To use it, see the guide; with MyDM's function approve updates first, or PCs get none.
  - **Devices and agents:** no newer agent needed.
  - **Rolling back:** set it to **Not managed** first and let devices sync. The older release ignores the settings, and its next change to agent timing would drop the update server from the groups' policies.
- **The Windows update catalog downloads itself** ([guide](WEB-ADMIN.md#the-windows-update-catalog), [design](design/windows-updates-from-the-wsus-catalog.md#downloading-the-catalog)). Staging downloads Microsoft's `wsusscn2.cab` every week, and `mdm-api` imports it. Migration `20261212000500_os_catalog_sync` adds the table `os_catalog_sync` (row-level security). New routes `GET` and `POST /api/v1/os-updates/catalog-sync`, settings `os_catalog.mode`, `os_catalog.interval_days` and `os_catalog.keep_files`, and the optional variable `MDM_WSUS_CATALOG_URL` (staging).
  - **Runs by itself:** the migration. Where staging runs and a Windows device is enrolled (or a catalog was imported before), the first download (about 700 MB) starts within minutes of the upgrade, or when the last import is a week old. Your automatic approval rules run over each import, as they do after an import by hand.
  - **To keep it by hand:** set **Settings → Windows and driver updates → Windows update catalog** to manual after the upgrade; a download that already started finishes.
  - **By hand:** let staging reach `catalog.s.download.windowsupdate.com` over HTTPS where a firewall lists allowed hosts. With a separate staging login you manage yourself, run `mdm-staging --db-grants <role>` again and apply what it prints.
  - **Check:** catalog files older than the newest two no longer count as in use unless a policy names them, so the nightly cleanup and the storage budget may delete them where you let those delete files. Raise **Catalogs to keep** to hold on to more.
  - **Policies** with `windows.updates@1` keep the catalog they were published with.
  - **Devices and agents:** not affected.
  - **Rolling back:** the older release ignores the table and settings; import catalogs by hand again.
- **Unenroll releases fully managed Android phones** (no migration, variable or port). The Android agent used to answer an `unenroll` command on a fully managed phone with `unsupported`; it now removes its settings, gives up device owner and keeps apps and data (the design's Release mode). **Runs by itself** once phones have the new agent. **By hand:** phones that answered an earlier unenroll `unsupported` are still managed; send unenroll again after they update, or wipe them. **Roll back:** older agents answer `unsupported` again; a released phone can't be taken back and has to be enrolled again.
- **Agent packages from the publisher's index are stored again** (fix, 15 Dec 2026). Staging's restricted database role `mdm_staging` may now add agent releases and move a flavour's current release (`INSERT`, and `UPDATE (is_current)`, on `agent_releases`). Before, a downloaded package was never recorded, it stayed "wanted", and devices got `503` "being downloaded" for ever. No migration, variable, secret or port.
  - **Runs by itself:** `mdm-api` grants the role its rights at every start, so the upgrade fixes it, and packages already waiting are fetched within a minute.
  - **By hand:** nothing. To fix an older server before upgrading: `docker exec <postgres container> psql -U mdm -d mdm -c "GRANT INSERT ON agent_releases TO mdm_staging; GRANT UPDATE (is_current) ON agent_releases TO mdm_staging;"`.
  - **Rolling back:** the grants stay and are harmless to the older release.
- **Automatic sign-out of the web console** ([guide](WEB-ADMIN.md#signing-in), no migration). The idle timeout `auth.idle_minutes` now defaults to **30 minutes** (it was 0, off), and it counts only real use of the console: the console sends `X-MyDM-Idle` (seconds since the person last clicked or typed) with every request, and its background refreshes no longer keep a session alive. New setting `auth.idle_warn_minutes` (default 2): how long before an automatic sign-out the console warns, with **Stay signed in** for the idle timeout. `GET /api/v1/me` gains `session` (`expires_at`, `last_active_at`, `idle_minutes`, `warn_minutes`; null for tokens). New tabs also take the session of an open console tab instead of asking to sign in again.
  - **Runs by itself:** everything. Servers that never changed **Idle timeout** get the new default of 30 minutes; a value an Owner saved, including 0, stays.
  - **By hand:** to keep the old behaviour, set **Settings → Sign-in and protection → Idle timeout** to 0. Scripts and API clients are not affected: requests without `X-MyDM-Idle` count as activity, as before.
  - **Devices and agents:** not affected.
  - **Rolling back:** the older release ignores `auth.idle_warn_minutes` and the header, and its console doesn't warn; the idle default goes back to off unless an Owner saved a value.
- **Apps bring what they need** ([guide](APP-STORE.md#what-an-app-needs), [design](design/app-dependencies.md)). Migration `20261212000200`: new columns in `app_sources` and `app_upstream_versions`. New optional fields `mdm.components` and `mdm.package_sets` in `desktop.applications@1`, `desktop.store_app@1` and `desktop.app_upgrade@1`; new optional inventory field `os.releases` (Linux). No new variable, secret or port.
  - **Runs by itself:** staging records for every new version what it needs. The review note "depends on …: track it as its own app first" goes away for stored versions, and a version that waited for nothing else goes back to quarantine and from there the usual way. **Policies don't change on upgrade**: a group gets an app's components or packages with its next rollout.
  - **By hand:** existing tracked apps don't track what they need by themselves; tick **Also track what it needs** on the app's page where you want it. To complete groups at once, use **Add it now** (Windows) or **Add its packages** (apt, dnf). For Linux, add the distribution's repositories as feeds beside the vendor's.
  - **Disk space:** the content store keeps the packages of every open or approved apt and dnf version, at most 2 GB per version and release; the nightly cleanup removes them with the version. Check the storage budget under Settings.
  - **Older agents:** ignore the new fields and install the app as before; nothing becomes non-compliant.
  - **Rolling back:** the older release ignores the columns and fields. Versions approved meanwhile keep working; their components stay in the policies until the next rollout.
- **Storage budget on Android.** The setting type `mdm.agent_storage@1` now also applies to Android (its budget fields; the log fields stay desktop-only). Updated Android agents check their downloaded APKs and branding pictures against the budget once an hour, also without the setting, delete APKs left by installs that never finished after 7 days, and report the check as `storage` in the `mdm` inventory section, so Android devices appear under **Storage on devices**. No migration, variable, secret or port.
  - **Runs by itself:** everything, after the Android agent updates. Older Android agents keep reporting the setting `unsupported` and stay out of the storage counts as not reporting.
  - **By hand:** nothing. Android policies that already hold the setting start using its budget.
  - **Rolling back:** an older agent ignores the setting again; deleted files are downloaded again when a setting needs them.

- **Old server history is deleted by the nightly cleanup** (migrations `20261214000100_history_indexes` and `20261214000110_history_prune_guard`, run by themselves: indexes, and the append-only triggers of `device_reports` and `inventory_changes` now let only the cleanup delete; to roll back, the previous release runs unchanged on the new schema). New settings under Settings, Cleanup (0 = keep forever): settings reports `history.report_days` (90), compliance results `history.compliance_days` (365), finished commands `history.command_days` (365), script runs `history.script_run_days` (365), Windows Update events `history.wsus_event_days` (180), device sign-in events `history.signin_event_days` (365), closed requests and network boot sessions `history.request_days` (365), and the inventory change log `history.inventory_change_days` (0, kept as before). Each device keeps its newest report and the newest result of each compliance rule, and open requests and waiting commands always stay.
  - **Runs by itself:** the migration adds indexes; on a large database it can take a few minutes, during which writes to those tables wait. The first nightly cleanup after the upgrade (at `cleanup.hour_utc`) deletes history older than the defaults, in batches of 10,000 rows, with one `history.pruned` audit entry per table.
  - **By hand:** to keep more, raise the settings before the first nightly cleanup (or set them right after the upgrade). **Cleanup, Preview** (`GET /api/v1/cleanup/preview`, field `history`) shows how many rows each table would lose.
  - **Devices and agents:** not affected; only server rows are deleted.
  - **Rolling back:** the older release ignores the settings and the indexes. Deleted rows come back only from a backup.

- **Boot images from a folder on the server, and network boot behind a UDP relay** ([guide](NETBOOT.md#boot-images-from-a-folder-on-the-server)). New optional variables `MDM_BOOT_IMAGE_DIR` (a mounted folder of ISOs) and `MDM_NETBOOT_TFTP_SINGLE_PORT`. New route `/api/v1/boot/folder` (`boot.view`, `boot.manage`). No migration, secret or port. A Windows network install whose connection drops now goes on from where it stopped (`/boot/v1` answers byte ranges); this needs an agent of this release as the MSI the server hands to Windows PE, and an older one works as before.
  - **Runs by itself:** nothing changes until a variable is set.
  - **By hand:** to use the folder, mount it read-only and set `MDM_BOOT_IMAGE_DIR`. Where you copied `menu.ipxe` and the loaders to a NAS's own TFTP server, you can set `MDM_NETBOOT_TFTP_SINGLE_PORT=1`, publish UDP 69 from MyDM and turn the other server off.
  - **Boot profiles for Windows** get fields for edition, time zone, product key and, for Windows 7, 8 and 8.1, the updates to install first. Saving a profile in the console no longer drops settings it has no field for (SSH keys, trusted certificates). A profile without an edition now installs the Pro edition of the ISO's own Windows; before, it asked for Windows 11 Pro on Windows 10 media, and for Windows 7 Professional on Windows 8 and 8.1 media.
  - **Devices and agents:** not affected.
  - **Rolling back:** boot images added from the folder stay: they are copies in the content store.
- **Agent packages are downloaded beside the feed rounds** (no migration): staging fetches a package an install asks for in its own task, so it no longer waits for the first refresh of every app feed after a start, which made installs fail with `504` behind a proxy. `/mdm/agent/<sha256>` waits at most 50 seconds and then answers `503`, and `install.sh` and `install.ps1` ask again for up to 15 minutes. **Runs by itself.** The install scripts' hashes change, so one-line commands copied before the upgrade fail with "bootstrap hash mismatch": make new ones on the Enrollment page. **Roll back:** nothing to undo.
- **Device address without a DNS record is remembered** (no migration): new server setting `agent.dns_memory_minutes` (Settings, Agent timing; default 60, 0 = look it up for every connection), sent to agents as `mdm.agent_config@1` `dns_memory_minutes`. **Runs by itself:** one new version of each group's managed `Settings: <group>` policy. Agents remember for an hour by default once they run this release; older agents keep looking the name up for every connection. Nothing to do by hand. **Roll back:** set it to 0.
- **QR codes with Wi-Fi work again** ([guide](ANDROID-ENROLLMENT.md)). The Android QR code now puts the Wi-Fi name in double quotes, as Android's managed provisioning wants it; without them Android 15 refused the network and the phone stopped at "Can't set up device". No migration, variable, secret or port.
  - **By hand:** print or show again any QR code made earlier with a Wi-Fi network. QR codes without Wi-Fi are unchanged.
  - **Devices and agents:** phones enrolled already are not affected.
  - **Rolling back:** the older release makes the unquoted QR codes again.
  - **Agent downloads resume** (no admin action): the public agent APK and package routes now answer byte ranges, so a phone whose download broke off during QR setup carries on instead of stopping. Reverse proxies in front must pass `Range` and `If-Match` through (Nginx does by default).
- **Remote staging on a machine of its own** ([guide](ADMIN-CLI.md#remote-staging-regular-sync), no migration): `mdm-staging setup` pairs a machine that has its own PostgreSQL database and exchanges signed bundles with the server, over HTTPS (`/staging/v1` on the device address) or through a carried folder. New variables for that machine only: `MDM_STAGING_STATE_DIR`, `MDM_STAGING_SETUP_FILE`, `MDM_STAGING_SYNC_SECS`, `MDM_STAGING_TRANSFER_DIR`. **Runs by itself:** nothing changes for staging beside the server. `mdm-staging` now refuses an unknown command instead of ignoring it. **Rolling back:** stop the remote machine; the server keeps what it took in.
- **Remote staging, multipart uploads, setup files and versions** (migration `20261209000520_staging_uploads`, runs by itself): column `staging_machines.version`, routes `POST /api/v1/staging-machines/{id}/join-token` and `/join` (air-gapped join request), `mydmctl staging`; table `staging_uploads`, routes under `/api/v1/staging-machines/{id}/results/uploads`, settings `staging.bundle_part_mb` (default 64; a client may ask for parts up to 4 GiB), `staging.bundle_max_gb` (default 64) and `staging.upload_keep_hours` (default 168); unfinished uploads' parts wait in the content store's `tmp/` folder. **Rolling back:** older code ignores the table; delete `tmp/staging-upload-*` folders by hand.
- **Remote staging, work and results bundles** (migration `20261209000510_staging_bundles`, runs by itself): table `staging_bundles` (the exchange log), routes `POST /api/v1/staging-machines/{id}/work` and `/results`, `GET …/bundles`. Nothing changes until an admin exports work for a paired machine; work bundles need an active command key. **Rolling back:** older code ignores the table.
- **Remote staging, pairing** (migration `20261209000500_staging_machines`, runs by itself): tables `staging_machines` and `staging_keys`, CA role `staging`, `issued_certs.staging_id`, routes `/api/v1/staging-machines` and `/staging/v1`. Nothing changes until an admin pairs a staging machine. **By hand, for staging certificates:** create the `staging` intermediate like the others and sign it offline. **Rolling back:** older code ignores the tables.
- **Automatic setup of what settings need** (contract §48; [guide](WEB-ADMIN.md#automatic-setup-of-what-settings-need)). New setting `mdm.device_setup@1` for Linux, permission `device.setup` (Owner and Admin) and the inventory section `device_setup`. No migration, variable, secret or port.
  - **Runs by itself:** nothing is installed on any device until a policy sets the mode to approve or automatic.
  - **By hand:** nothing. Custom roles that should approve installations need `device.setup` added.
  - **Devices and agents:** until a Linux device has the new agent, the readiness report shows its firewall and disk encryption settings as not reported instead of ready. Compliance doesn't change.
  - **Rolling back:** set the mode back to report. An older agent doesn't remove packages that the newer one installed; they can stay.
- **Ransomware protection** ([guide](RANSOMWARE-PROTECTION.md), contract §47). New setting type `desktop.ransomware_protection@1` (Windows 10 and later, Linux), console page **Ransomware**, `mydmctl ransomware`. Migration `20261212000400_ransomware_incidents` adds the table `ransomware_incidents` (row-level security). New server setting `ransomware.retention_days` (365), new permissions `ransomware.view` (Owner, Admin, Helpdesk, Auditor) and `ransomware.manage` (Owner, Admin). No new variable, secret or port.
  - **Runs by itself:** the migration and the permissions of the built-in roles. Nothing is watched until a policy carries the setting, and that only reports unless **What to do** is **Stop**.
  - **By hand:** add the permissions to custom roles where wanted. Devices that may be cut off need a running Windows firewall or, on Linux, `nftables`.
  - **Older agents:** report the setting `unsupported` (counted as compliant) and get no ransomware commands.
  - **Rolling back:** remove the setting from policies and let devices sync before you go back, so blocked files, decoy files and network cut-offs are undone. The older release ignores the table.
- **Server images built from `main` report their own version.** The images tagged `main` and `sha-…` said they were version `0.1.0`, so **Updates** offered them every release, also ones older than the image. They now report the date of their commit and the commit, e.g. `26.12.12+g81f4f63`, and are offered only releases made after it. Release images keep the release's version (`26.12.2`). Edges report the image's version too. No migration, variable, secret or port.
  - **Runs by itself:** pull the newer image and recreate the container.
  - **By hand:** on a server running an earlier `main` image, approve no server update while **About** shows `0.1.0`: the offered release can be older than the image and is not made for its database. An image you build yourself needs the version as a build argument (`MDM_AGENT_VERSION`, from `sh scripts/server-version.sh`); without it the image still reports `0.1.0`.
  - **Devices and agents:** not affected.
  - **Rolling back:** nothing to undo.
- **Devices through your own reverse proxy on 443** ([guide](REVERSE-PROXY.md), [design](design/device-api-behind-a-reverse-proxy.md)). New optional variables `MDM_DEVICE_PROXY_KEYS` (a new secret) and `MDM_DEVICE_PROXY_CERT_DIR`; `deploy/compose.yml` also passes `MDM_TRUSTED_PROXIES`. No migration, setting or port.
  - **Runs by itself:** nothing changes while the variables are unset; devices keep using `MDM_DEVICE_TLS_LISTEN`.
  - **By hand:** to use it, follow the guide. Devices already enrolled keep the address they enrolled with, so keep that port open for them.
  - **One DNS name:** a devices' name that starts with `mydm-device.` needs no DNS record for agents of this release or later. Older agents need one.
  - **Older agents:** work unchanged; the device API is the same.
  - **Rolling back:** the older release ignores the variables, and devices that enrolled through the proxy can't sign in until the newer release is back.
- **The first-run wizard says where its setup code is** ([guide](FIRST-RUN.md#the-first-run-wizard)). With `MDM_SETUP_CODE` set, the wizard names that variable instead of sending people to a log that never holds the code. `GET /api/v1/setup/wizard` has the new field `code_preset`. No migration, variable or port; existing installations don't show the wizard. Nothing to do by hand, and nothing to undo when rolling back.
- **Runtime templates: Visual C++, .NET, ASP.NET Core** ([guide](APP-STORE.md#runtime-templates-visual-c-and-net)). New setting type `desktop.runtime@1`, three application templates, optional `variant` and `prefs.version_below` on `POST /api/v1/app-updates/sources`. Migration `20261212000300_app_source_variants` adds `app_sources.variant` and widens the unique key with it. No new variable, secret or port.
  - **Runs by itself:** the migration. Nothing is installed until a template is applied.
  - **By hand:** nothing. To use it, apply a runtime template to a group; .NET Framework 4.8 also needs the Chocolatey feed.
  - **Older agents:** report the setting `unsupported` (counted as compliant) and install nothing. Update the agents to get the runtimes.
  - **Rolling back:** take the `Apps: Visual C++ runtime (latest) …` and .NET policies off their groups first, since the older release doesn't know the setting type. Installed runtimes stay. Tracked lines of one package remain as separate apps; untrack them if you don't come back.
- **Signing in as another console account, and not being asked again for a second step** ([guide](WEB-ADMIN.md#signing-in-as-another-account-owner-or-admin), [design](design/role-based-access-control-for-admins.md#build-spec-signing-in-as-another-account)). Migration `20261212000100_impersonation` adds `impersonated_user_id` and `own_session_id` to `admin_sessions` and `second_factor_prompt_off` to `admin_users`. New setting `auth.impersonation_minutes` (60, 0 = off), new permission `user.impersonate` (Owner and Admin; custom roles can't hold it), new routes `GET /api/v1/impersonation/accounts`, `POST /api/v1/users/{id}/impersonate` and `DELETE /api/v1/me/impersonation`; the sign-in answer gains `skip_remembered` and `POST /api/v1/auth/login/verify` takes `dont_ask_again`. No new variable, secret or port.
  - **Runs by itself:** the migration. From the upgrade on, Owners can sign in as every other console account, and Admins as every one that isn't an Owner or Admin.
  - **By hand:** nothing. If you don't want this, set `auth.impersonation_minutes` to 0.
  - **Devices and agents:** not affected.
  - **Rolling back:** the older release ignores the new columns. A session as another account that is still running keeps the borrowed role until its end time, but the older release doesn't end it together with the own session, so return to your own account before rolling back. People who chose not to be asked are offered a second step again.
- **FreeBSD repositories as app feeds, and more settings on FreeBSD devices** ([guide](FREEBSD.md#packages), [design](design/freebsd-agent.md#pkg-repositories-as-app-feeds)). New feed kind `freebsd`, presets for FreeBSD 14 and 15, new optional field `mdm.abi` in `freebsd.pkg_package@1`; scripts (`mdm.script@1`), signed time (`mdm.signed_time@1`) branch download sources (`mdm.content_sources@1`) and business hours (`mdm.update_schedule@1`) now work on FreeBSD; every release carries FreeBSD agent packages for x86_64 and aarch64. No migration, variable, secret or port.
  - **Runs by itself:** FreeBSD devices update to the new agent like the others. Policies that already carry scripts, signed time, download sources or business hours for every platform **take effect on FreeBSD devices once their agent is updated**; until now those devices reported them as not supported.
  - **By hand:** look through such policies before rolling the new agent out to FreeBSD devices. An existing installation gets no new feeds: add one under **Settings, App feeds, Start from a preset**.
  - **Older agents:** ignore `mdm.abi`; `pkg` itself refuses a package for another release, so they report `failed` where a new agent reports `unsupported`.
  - **Rolling back:** delete the FreeBSD feeds first; the older release doesn't know their kind. Settings already in policies keep working.
- **Container hosts and GitLab runners** ([guide](CONTAINER-HOSTS.md)). New setting types `linux.k3s@1` and `linux.k3s_app@1`, a kind `package` in `desktop.runtime@1`, three policy templates, two application templates and the feed presets `ubuntu-24.04-updates-universe` and `ubuntu-26.04-updates-universe`. No migration, variable, secret or port.
  - **Runs by itself:** nothing changes until a policy or template is used. A k3s that is already on a device is left alone.
  - **By hand:** nothing. To use the runner, put its token on each host once; it never goes into MyDM.
  - **Older agents:** report the new settings `unsupported` (counted as compliant).
  - **Rolling back:** take the policies made from these templates off their groups first, since the older release doesn't know the setting types. Devices then uninstall the runner and k3s; the cluster's data stays.
- **Downloads on roaming and metered networks** ([guide](ANDROID-MANAGEMENT.md#roaming-metered-networks-and-pauses), contract §45). New setting type `mdm.download_rules@1` (Android); new optional field `mdm.critical` in `android.applications@1`; **Update now** for agent releases sends `update_agent` with `critical: true`; new optional inventory section `downloads`; report events `download_pause_started` and `download_pause_ended` on the device timeline; `GET /api/v1/devices?downloads_held=true`. No migration, variable, secret or port.
  - **Runs by itself:** nothing changes until a policy carries the new setting.
  - **By hand:** nothing. To use it, add **Downloads on roaming and metered networks** to an Android policy.
  - **Older agents:** report the setting `unsupported` (counted as compliant) and keep downloading on any network; they ignore `mdm.critical` and send no `downloads` section, so the device page shows no Downloads line for them.
  - **Rolling back:** the older release refuses to publish policies with the new setting type; remove it from policies first. Stored `downloads` sections and events stay and are ignored.
- **Effective policy: which devices hold it** ([guide](WEB-ADMIN.md#effective-policy)). `GET /api/v1/device-groups/{id}/effective-policy` also returns `devices`: counts in sync, not yet applied and not reported, and the devices per reported merged policy hash (device names only with `device.view`). No migration, setting or contract change.
  - **Runs by itself:** the group's Effective policy tab shows the new Devices section.
  - **By hand:** nothing.
  - **Devices and agents:** not affected.
  - **Rolling back:** the older release leaves the field out.
- **Linux business hours see more busy apps** ([design](design/business-hours-and-activity-aware-updates.md)). The agent now also asks each active desktop session's bus whether an app keeps the screen awake (GNOME's session manager and KDE's power management, which also take the freedesktop screensaver's inhibitors), not only logind. No migration, setting or contract change.
  - **Runs by itself:** on Linux devices with `mdm.update_schedule@1` and a hold while busy, updates and restarts now also wait while, for example, a browser plays video or a presentation runs on GNOME or KDE, up to the deadline as before.
  - **By hand:** nothing.
  - **Rolling back:** the older agent sees logind's inhibitors only.

- **Replace device** ([guide](ANDROID-MANAGEMENT.md#replace-a-device), contract §43). Migration `20261209000180_device_replacements` adds the table `device_replacements` (row-level security). New endpoints `POST /api/v1/devices/{id}/replace`, `GET /api/v1/devices/{id}/replace/preview`, `GET /api/v1/replacements`, `DELETE /api/v1/replacements/{id}` and the permission `device.replace` (Owner and Admin). `mdm-api` runs a replacement step every 5 minutes. No new setting, secret, port or environment variable; wipes use the existing command key.
  - **Runs by itself:** the migration; the built-in Admin role gets `device.replace`.
  - **By hand:** nothing. Custom roles and API tokens with a custom permission list get no `device.replace`; add it where wanted (choosing a wipe also needs `device.wipe`).
  - **Older agents:** nothing changes for them: the new hardware enrolls with an ordinary token and the old one receives the ordinary `wipe` command.
  - **Rolling back:** the older release ignores the table. Replacements still waiting are not linked any more: their tokens enroll an ordinary device in the old device's group, and no wipe is sent for the old device, so cancel waiting replacements before rolling back.
- **Ubuntu 24.04 and RHEL 9 hardening templates follow the current CIS benchmarks** ([guide](CIS-HARDENING.md)): Ubuntu 24.04 v2.0.0 (was v1.0.0) and RHEL 9 v3.0.0 (was v2.0.0). The NIST SP 800-53 and PCI DSS templates for both are built from the same rules and gain the new ones. No migration, no new setting types.
  - **Runs by itself:** nothing on devices. Policies already made from these templates keep their settings, rules and numbers.
  - **By hand, if you like:** make a policy from the updated template and use **Compare and merge** to bring your policy up to date. New enforced values: hard and symbolic link protection, a restricted kernel log, hidden kernel addresses and forwarding off per interface (RHEL 9 also: loopback addresses never routed). `net.ipv4.ip_forward` moved to Level 2 on servers, but forwarding stays off at Level 1 where the per-interface values are Level 1. On container hosts remove all the forwarding values.
  - **Rolling back:** the older release offers the older templates again; policies keep working.
- **CIS hardening templates for Ubuntu 26.04, Rocky Linux 9 and Rocky Linux 10** ([guide](CIS-HARDENING.md)). New templates only; no migration, no new setting types.
  - **Runs by itself:** the templates appear under **Start from a template**. Existing policies don't change.
  - **By hand, if you like:** Rocky Linux 9 devices on a policy made from the RHEL 9 family template can move to one made from the Rocky Linux 9 template. It names the Rocky Linux benchmark; its rules are those of this release's RHEL 9 template.
  - **Older agents:** the templates use only setting types and checks that released agents know.
  - **Rolling back:** policies already made from the new templates keep working; the older release just doesn't offer them.
- **Boot profiles for machines that already booted** ([guide](NETBOOT.md#machines-without-a-boot-profile)). New route `POST /api/v1/boot/hosts/assign` (`boot.manage`); `GET /api/v1/boot/hosts` also returns each machine's `device` and `last_profile_id`. No migration, variable, secret or port.
  - **Runs by itself:** the hardware list recognises PCs that enrolled without a network install by their serial number. Nothing is installed until an admin assigns a profile or arms a reinstall.
  - **By hand:** nothing.
  - **Devices and agents:** not affected.
  - **Rolling back:** assigned profiles stay. The older release also installs machines without an enrolled device at their next network boot; remove their profile first if you don't want that.
- **Emergency Owner account** ([guide](WEB-ADMIN.md#the-emergency-account-owner), [design](design/role-based-access-control-for-admins.md)). A console account with a printed password for when nobody can sign in with their own. Migration `20261209000100_break_glass` adds `break_glass` and `password_set_at` to `admin_users` and the table `break_glass_uses` (row-level security). New setting `auth.break_glass_max_age_days` (365), new permission `user.break_glass` (Owner only), new routes under `/api/v1/break-glass`. No new variable or port.
  - **Runs by itself:** the migration. No account is made.
  - **By hand:** make the account under **Settings → Console accounts** and lock the printed sheet away. After that you can take `MDM_ADMIN_TOKENS` out of the environment, unless scripts use it; give those an API token.
  - **Devices and agents:** not affected.
  - **Rolling back:** remove the emergency account first. The older release ignores the new columns and would treat it as a normal Owner account that sets up its second step at the first sign-in.
- **Ubuntu 26.04 LTS** ([devices](WINDOWS-LINUX.md), [feeds](APP-STORE.md)). The agent packages are the same as for Ubuntu 24.04. No migration, variable, secret or port.
  - **Runs by itself:** on Debian and Ubuntu devices that use chrony (Ubuntu's default since 25.10), updated agents now put the time servers of `desktop.time@1` into `/etc/chrony/chrony.conf` and turn off the distribution's own pools in `/etc/chrony/sources.d`. Earlier agents wrote a systemd-timesyncd file there, which chrony ignores, and reported the setting as applied. A device upgraded from Ubuntu 24.04 to 26.04 is moved over at the agent's next round.
  - **By hand:** new installations get the feeds for Ubuntu 26.04, Microsoft for Ubuntu 26.04 and Docker for Ubuntu 26.04; on an existing one add them under **Settings → App feeds → Start from a preset**. Microsoft signs its 26.04 repository with its newer key (fingerprint `AA86 F75E 427A 19DD 3334 6403 EE4D 7792 F748 182B`), which the preset carries. If policies name time servers, check that devices on chrony can reach them, since they are really used now. For the TPM unlock of encrypted drives on Ubuntu 26.04 install `systemd-cryptsetup` and `tpm2-tools`.
  - **Unenrolling Linux devices with the desktop add-on:** the updated agent removes `mydm-agent-desktop` together with itself. Earlier agents left both packages installed, because the add-on depends on the agent; remove them by hand there (`apt purge` or `dnf remove` `mydm-agent-desktop mydm-agent`). The install script no longer puts the add-on on Ubuntu servers, which it took for desktops; where it is installed it does no harm.
  - **Older agents:** run on Ubuntu 26.04, but the time servers have no effect there.
  - **Rolling back:** feeds already added stay. Drop the time setting before going back to an older agent, which doesn't undo the chrony files.
- **Apps you add are approved in app control** ([guide](APP-CONTROL.md#apps-from-the-catalog), [design](design/app-provenance-tracing.md)). Allow lists with the **Catalog** rule get an entry for every catalog app MyDM can install, matching the copy MyDM installed instead of the app's name. Migration `20261207000900_app_origin` adds `origin` and `catalog_app_id` to `device_apps`. Blocking an app tracked from a Linux or F-Droid feed, or a Play app, now names its package; before, the block entry matched nothing. On Windows, programs an app's installer writes outside the app's folder are allowed by hash; this covers installs made by the new agent, so reinstall an older app if its programs outside Program Files are blocked.
  - **Runs by itself:** the migration. Within 15 minutes of the upgrade, allow lists with the Catalog rule get entries for the apps already in the catalog. They wait in the list's draft (a list that publishes by itself gets a new version); no policy changes until someone publishes it. After that, adding an app publishes the list and the policies using it when the person adding it may do both and nothing else on the list is unpublished.
  - **By hand:** look at each allow list's new entries under **Apps → App control** and publish, or remove those you don't want: a removed approval stays removed. To keep approvals manual, remove the **App catalog** rule from the list. For apps tracked from a feed or Google Play that you blocked earlier: unblock and block them again, then check the policy.
  - **Older agents:** skip the new entries and are judged by publisher, package and name as before. Update the agents before removing entries made from the app's name.
  - **Rolling back:** the older release ignores the columns. It can't publish a list that holds the new kind of entry, so remove those entries first; policies already published keep working.
- **Approved files** ([guide](APP-CONTROL.md#seeing-which-files-are-approved)). App control lists the file paths of each app and what approves them, and an app's page shows its files over all devices. Nothing to do and no migration. Devices with an older agent show "Folder or hash" until their agent is updated.
- **Files added to an app's folder later are blocked** ([guide](APP-CONTROL.md#seeing-which-files-are-approved)). On Windows, the approval of an app MyDM installed now covers the programs that were in its folder after the install, by hash, instead of the folder as a whole.
  - **Runs by itself:** after its update the agent takes every app it installed as it is then. Migrations `20261209000200` and `20261209000300` add the tables `file_lookups` and `app_training_policies`. With a separate staging login you manage yourself, run `mdm-staging --db-grants <role>` again and apply what it prints.
  - **Check before:** apps that update themselves or download plugins into their own folder stop after the next change on devices with an enforced allow list, until you approve the new files or the learning rule does. Put such lists into audit mode for a while, turn the rule on, or add the rule **Apps that update themselves** for browsers and the like (off unless you add it; older agents read its entries as ordinary publisher entries). Before rolling the server back, remove that rule.
  - **Rolling back:** an older agent approves the folder as a whole again.
- **App updates learned from devices** ([guide](APP-CONTROL.md#app-updates-learned-from-devices), [design](design/app-provenance-tracing.md)). Allow lists for Windows and Linux can have the automatic rule **Learned from install traces**. Migration `20261207001200_trace_learning` adds the table `app_list_learnt` (row-level security). New routes `GET /api/v1/app-lists/{id}/learnt` (`app_control.view`) and `POST /api/v1/app-lists/{id}/learnt/{vid}` (`app_control.manage`). No new variable, secret, setting or port.
  - **Runs by itself:** the migration. Nothing is learned until an admin adds the rule to a list, and no policy changes until they also tick **Update policies by itself**.
  - **By hand:** nothing.
  - **Devices and agents:** learned versions are ordinary file hash entries, which older agents know. Only agents that report where apps came from teach anything.
  - **Rolling back:** the older release ignores the rule and the table. Learned entries stay on the lists and in policies and keep working.
- **Where apps came from** ([guide](APP-CONTROL.md), [design](design/app-provenance-tracing.md), contract §24). The console shows each app's way from the feed and policy to the installer and its programs, on the app's page and under **Where apps came from** on a device. New routes `GET /api/v1/apps/{id}/provenance` and `GET /api/v1/devices/{id}/app-provenance` (`device.view`; account names only with `user.view`). No migration, variable, secret or port.
  - **Runs by itself:** updated agents report the new inventory section `app_provenance`. It names the installer, its source and signer, the account that installed the app where the system records it, and what changed in places such as services, scheduled tasks and sudoers (Android: permissions and special access the app gained). The content of those places stays on the device.
  - **By hand:** nothing. If your privacy notice lists what MyDM collects, add the download source of installed apps and the account that installed them.
  - **Older agents:** send no section; the console shows what their app list says and marks the other steps as not reported.
  - **EXE apps from winget and Chocolatey:** where the feed doesn't say which name Windows lists, the agent now also finds names that start with the package's title ("WinMerge x64"). Before, such an app was reported failed and installed again at every check. An app already in a policy gets this with its next version; to fix it now, set **Match the installed name** to the start of the name in the policy.
  - **Demo mode:** demo servers get three sample devices with app origins. An existing demo server that still runs with `MDM_DEMO=1` gets them by itself after the upgrade, once. They stay: MyDM has no way to delete a device, and a sample never syncs to be unenrolled.
  - **Rolling back:** the older server refuses the section once and the agent then leaves it out.
- **Untracking apps, and one entry per app across platforms** ([guide](APP-STORE.md#one-app-on-several-platforms)). Migration `20261207000700_tracked_apps` adds `app_sources.untracked_at`, `app_sources.untracked_by` and `apps.family`. New routes `DELETE /api/v1/app-updates/sources/{id}` (`app.feed.manage`), `GET /api/v1/app-updates/matches` (`app.view`) and `PUT /api/v1/apps/{id}/family` (`app.upload`). No new setting, variable, secret or port.
  - **Runs by itself:** the migration. Apps tracked before stay tracked, with their versions, approvals and policies, and the catalog groups them by app when it is opened.
  - **By hand:** nothing. Correct a wrong group on the app's page under **On other platforms**.
  - **Devices and agents:** not affected; nothing is installed or removed.
  - **Rolling back:** the older release doesn't know about untracking, so it follows untracked apps again, including automatic approval and rollout. Before rolling back, set those apps to manual approval or pause their rollout. The catalog shows one row per feed again.
- **Web app icons from the site, and web apps on Android** ([guide](WEB-APPS.md#icons), contract §28). Migration `20261207000500_web_app_icons` adds `icon_origin` and `icon_publish` to `web_apps` and the table `web_app_icon_lookups` (row-level security). New setting `web_apps.detect_icons` (on), new route `POST /api/v1/web-apps/{id}/icon/detect` (`app.upload`). No new variable, secret or port.
  - **Runs by itself:** the migration queues a lookup for every web app with an `https://` address and no uploaded icon. Staging reads the icon from the site, and MyDM then signs a new version of the policies that use the web app, with only the icon changed, and moves their groups to it (audited as `system:web-app-icons`). Uploaded icons are never touched. Policies with a draft, or where a group is on an older version, get the icon with their next version.
  - **By hand:** nothing in the single container. A staging on its own database login: run `mdm-staging --db-grants <role>` again after the upgrade, or no icon is looked up. Internal sites and servers without internet access keep the drawn icon until you upload one. The lookups wait for staging, so to keep MyDM from contacting the sites of your web apps, upgrade with staging stopped (`MDM_STAGING` unset), turn **Find icons on the sites** off, then start staging again.
  - **Devices and agents:** Windows and Linux agents of the previous release show the new icon too, though Windows may keep the old picture until the next sign-in; this release's agent avoids that. Android agents of this release add home screen shortcuts for `android.web_app@1`: people with a required web app get a notification asking them to add it, and the setting is pending until they do. Older Android agents keep reporting it `unsupported`.
  - **Rolling back:** the older release ignores the new columns and table, and keeps the icons already found. Lookups still waiting continue after the next upgrade.
- **The server's version is no longer shown to visitors.** `GET /system/v1/status` carries `version` only when the request has a valid bearer credential (a signed-in admin or an API token); `/system/v1/events`, the status page, the console's "server is starting" overlay and an edge's `/edge/status` no longer have it. Signed-in admins see it on **About** and **Updates** as before. No migration.
  - **Runs by itself:** updates with the host updater, also with the older [`deploy/mdm-host-update.sh`](../deploy/mdm-host-update.sh), which reads the version without its token: after an approved update the new server shows its version until the updater reports, 15 minutes at most. The new script sends its token; replace the old one when convenient.
  - **Runs by itself:** release images now report the release's version (`26.12.2`) instead of `0.1.0`. The host updater waits for that version, so with earlier images it put the previous image back.
  - **By hand:** a monitoring check that reads `version` from `/system/v1/status` needs an API token (a read-only one is enough). Checks of `state` need no change.
  - **Devices and agents:** not affected. The device API never sent the server's version; `/device/discovery` and `/api/versions` list protocol versions (`1`), which agents and API clients need before they sign in, and stay public.
  - **Rolling back:** nothing to undo.
- **Custom roles** ([guide](WEB-ADMIN.md#roles), [design](design/role-based-access-control-for-admins.md#build-spec-custom-roles)). Migration `20261206002100_custom_roles` adds the tables `custom_roles` and `custom_role_versions`. New routes `/api/v1/roles` and `/api/v1/permissions` with the new permission `role.manage` (Owner only); `GET /api/v1/me` also returns `role_name`. Accounts, API tokens and single sign-on mappings may now hold a role key such as `custom:field-techs`.
  - **Runs by itself:** the migration. Nothing changes until an Owner makes a role and gives it to someone.
  - **By hand:** nothing. Integrations that read `role` from accounts or tokens should expect values they don't know.
  - **Devices:** not affected.
  - **Rolling back:** the previous release doesn't know custom roles and refuses everyone who holds one: accounts and people signed in through such a mapping can't use the console, and such API tokens stop working, until they get a built-in role. Give them one before rolling back.
- **Platforms of policies and templates** ([guide](WEB-ADMIN.md#policies)). The console shows the platforms a policy's settings are sent to, where it used to list every platform their setting types could run on. Policies made from the compliance, CIS and Microsoft baseline templates, and demo mode's **Workstation security** and **Phone security**, are now limited to the platforms they are written for. No migration.
  - **Runs by itself:** the display. New policies made from a template get the right platforms.
  - **By hand, if you like:** policies published before keep what they were signed with (for example a Windows baseline also sent to Linux and FreeBSD devices, where its checks don't belong). It matters only where such a policy is assigned to a group with other platforms. The policy's page offers it in one click: **Limit to Windows** (or the platforms it is written for), then publish and **Move to** the new version under **Device groups**. MyDM doesn't sign new versions by itself, because that would change what devices in mixed groups get without an admin deciding it.
  - **Rolling back:** the older console lists every platform the setting types could run on again; devices are not affected.
- **Adding a driver by hand** ([guide](DRIVER-UPDATES.md#add-a-driver-by-hand)): the console reads name, version and hardware IDs from the package. No migration, no new settings.
  - **Runs by itself:** the nightly cleanup now keeps the file of drivers added by hand even while no group has them approved. Remove a driver on **Driver updates** to free its space.
  - **By hand:** nothing. A hand-added driver whose file an earlier cleanup already dropped has to be added again.
  - **Devices and agents:** not affected.
  - **Rolling back:** nothing to undo.
- **Navigation as a tree** ([guide](WEB-ADMIN.md#pages)). The console's 16 navigation entries are six areas (Devices, People, Policies, Apps, Security, Settings) that open to their pages; the tabs of Apps, App control, Compliance and Network boot are pages in that tree, a device and Groups have a tree of their sections, and related Settings sections are combined. Console only: no migration, variable, permission or API change, and nothing changes for devices.
  - **Runs by itself:** everything. Bookmarks keep working, also to Settings sections that are now part of another one (`#/settings/branding` opens **Name, helpdesk and language** at Branding).
  - **By hand:** nothing. Internal instructions that name the old menus (Fleet, Configuration, System) need new wording.
  - **Rolling back:** the older console shows its own navigation again; new addresses of a section it doesn't have (`#/device/<id>/inventory`, `#/settings/mydm-updates`) open the device's overview or the first Settings section.
- **Remote password reset** ([guide](WEB-ADMIN.md#devices), contract §40). Migration `20261206002200_password_resets` adds the table `password_resets` (row-level security). New permission `device.password_reset` for Owner, Admin and Helpdesk; new settings `password_reset.admin_approval` (on) and `password_reset.valid_hours` (24). No new variable, secret or port.
  - **Runs by itself:** the migration; updated agents make their seal key and report their local accounts at the next round.
  - **By hand:** nothing. If helpdesk staff shouldn't reset passwords, give them another role. `POST /api/v1/devices/{id}/commands` now refuses `reset_password`, which no released agent carried out.
  - **Older agents:** send no `local_accounts` section; the console says so and the server never sends them a reset.
  - **Rolling back:** the older release ignores the table and the section. Resets already sent still run on updated agents, which keep their end time themselves.
- **Silent sign-in to web apps on managed devices** ([guide](WEB-ADMIN.md#signing-in-silently-on-managed-devices), contract §41). Migration `20261206002300_device_sso` adds `device_sso_sessions`, `device_sso_certificates`, `device_sso_proofs` and `device_sso_tickets` (row-level security), and columns on the `sso_…` tables and `device_user_accounts`. New setting `sso.device_signin` (Owner, off), setting type `desktop.device_sso@1`, and the optional variables `MDM_SSO_DEVICE_URL`, `MDM_SSO_DEVICE_LISTEN`, `MDM_SSO_DEVICE_CERT` and `MDM_SSO_DEVICE_KEY`. `deploy/compose.yml` now also passes `MDM_CONSOLE_URL` on.
  - **Runs by itself:** the migration. Nothing changes until the address, the setting and a policy are there. Existing SSO apps accept a second factor that only the managed device checked; untick it per app if you don't want that.
  - **By hand, to use it:** the guide's steps: a new host name and port (for example 8444) that browsers reach directly, because TLS has to end at MyDM. Devices need this release's agent and, on Linux, `certutil` (`libnss3-tools`, `nss-tools`), which `mydm-agent-desktop` now recommends. Older agents report the setting `unsupported` and people there get the normal sign-in page.
  - **Rolling back:** the older release doesn't answer the certificate address, so people get the normal sign-in page. Certificates on devices end within 7 days.
- **Single sign-on for web apps** ([guide](WEB-ADMIN.md#single-sign-on-for-web-apps)). Migration `20261206002000_sso_provider` adds the `sso_…` tables (row-level security) and the key purpose `sso_oidc`. New permissions `sso.apps.view`, `sso.apps.manage` and `sso.sessions.manage`; new settings `sso.…` (off by default). No new variable or port: it uses `MDM_CONSOLE_URL` and `MDM_KEK`.
  - **Runs by itself:** the migration. Until an Owner sets **Single sign-on source** to MyDM, every `/sso` address answers a bare 404.
  - **By hand:** a reverse proxy that forwards only known paths must also forward `/sso` to the console port. The issuer is `MDM_CONSOLE_URL` + `/sso`: changing that address later means entering the new issuer in every app.
  - **Rolling back:** the older release doesn't answer `/sso`, so apps can't sign people in until you upgrade again. Apps, secrets and keys stay in the database.
- **First-run wizard** ([guide](FIRST-RUN.md#the-first-run-wizard), [design](design/first-run-setup-recovery-and-system-status-in-the-web-admin.md)). A new installation opens a setup wizard in the console instead of the sign-in page: a one-time setup code from the server's log (or `MDM_SETUP_CODE`), the first Owner and optionally a second one, the organization's name, region, time zone and language, two-step sign-in, which of the preset app feeds to keep and the outbound proxy, and an empty device group per platform. New public routes `GET` and `POST /api/v1/setup/wizard` and `POST /api/v1/setup/wizard/code`, which exist only while a new installation waits for setup (afterwards a bare `404`); new environment variable `MDM_SETUP_CODE` (optional); new setting `locale.time_zone` (empty by default). No migration, secret or port, and nothing changes for devices or agents.
  - **Runs by itself:** at its first start after the upgrade, `mdm-api` records the step `first_run_wizard` as `skipped: existing installation` (any console account, device, group or policy counts), so an existing server never shows the wizard, even if all its accounts are deleted later. Demo mode (`MDM_DEMO=1`) skips it too.
  - **By hand:** nothing. The bootstrap token keeps working; `locale.time_zone` can be filled in under **Settings → Language**.
  - **Rolling back:** the older release ignores the recorded step and the setting, and shows the sign-in page as before.
- **API description with types** ([design](design/rest-api-and-webhooks.md)). `GET /api/v1/openapi.json` now describes request bodies, query parameters and answers, and the console shows it on its [API documentation](WEB-ADMIN.md#api-documentation) page. The API itself doesn't change.
  - **By hand:** nothing. Clients generated from the document get types where they had generic objects; let them ignore unknown fields and values.
  - **Rolling back:** the older release serves the document without types.
- **Region setting** (`locale.region`, Settings, **Language**; [guide](WEB-ADMIN.md#settings)): the country or region the organization is in, empty by default. While it is empty, the console fills it in from the browser of the first admin who may change settings and signs in (its language and region settings), as an ordinary audited settings change. The new environment variable `MDM_REGION` (a two-letter code, e.g. `SG`) fixes it instead. Demo mode now waits for it before adding its device users, company name and helpdesk, which it picks at random for the region from `schema/demo/regions.json` (fictional names; phone numbers from ranges reserved for fiction, or an internal extension); demo device users get employee IDs `DEMO-01` to `DEMO-08`.
  - **Runs by itself:** nothing on the server; the setting appears with its default. On an existing installation the next admin with **Settings** rights to sign in sets it from their browser.
  - **By hand:** nothing. Set `MDM_REGION`, or pick the region on the Settings page, if the browser guess is wrong.
  - **Rolling back:** the older release ignores the stored value.
- **Demo mode sets up a whole server; boot images downloaded by staging** (README "Trying it out: demo mode"). Migration `20261206000700_boot_image_downloads` adds the table `boot_image_downloads` (row-level security; staging's restricted role gets read and write on it through `mdm-staging --db-grants`, which `mdm-api` runs for the single container by itself; the same grants now also cover `agent_source_state` and `agent_source_packages` (read and write) and `agent_releases` (read), which staging's agent index round needs and was refused before, so agent packages from the publisher download again. A staging on its own database login: run `mdm-staging --db-grants <role>` again after the upgrade). New routes `GET /api/v1/setup` (`setting.view`: the first-start steps and what each did), `GET /api/v1/boot/image-presets`, `GET` and `POST /api/v1/boot/downloads` (`boot.view` / `boot.manage`), and the bundled Linux boot image presets with their signing keys in `schema/boot-images/`. New environment variables, read only in demo mode: `MDM_DEMO_KEYS_DIR`, `MDM_DEMO_TLS_NAMES`, `MDM_DEMO_BOOT_IMAGES`.
  - **Runs by itself:** the migration. On an existing installation nothing else happens: demo mode only acts on a new database, and nothing is downloaded until an admin queues a boot image.
  - **By hand:** nothing. A separate staging host (`MDM_ROLE=staging` with its own login) needs the grants `mdm-staging --db-grants <role>` prints applied again, so it may use the new table.
  - **Rolling back:** the older release ignores the table and the routes; boot images already added stay. Queued downloads wait until the upgrade comes back.
- **SAML 2.0 single sign-on** ([guide](WEB-ADMIN.md#saml-20), [design](design/identity-sso-and-sign-in-security.md#saml-20)). Migration `20261206001900_saml_service_provider` adds SAML columns to `identity_providers` (metadata address or XML, the identity provider's SSO address and certificates, last metadata read and error, user ID, e-mail and display name attributes), `oidc_logins.protocol` (`oidc` for existing rows), on `secret_keys` the purpose `saml_sp` with `certificate`, `not_after` and `activated_at`, and the table `saml_assertions_seen` (replay cache, row-level security). New routes: public `GET /api/v1/auth/saml/login`, `POST /api/v1/saml/acs` and `GET /api/v1/saml/metadata`; admin `/api/v1/saml`, `/saml/refresh` and `/saml/sp-keys…` (permission `token.manage`, Owner). `GET /api/v1/auth/oidc` gains the optional fields `saml` and `kind`. No new environment variable, secret or port: MyDM's SAML signing key is made on first save and sealed with the existing `MDM_KEK`.
  - **Runs by itself:** the migration; the daily metadata refresh starts with `mdm-api`. An OIDC provider configured before keeps working unchanged.
  - **By hand:** nothing, unless you want SAML (see the guide). A reverse proxy in front must pass `POST /api/v1/saml/acs` and `GET /api/v1/saml/metadata` like the OIDC callback.
  - **Devices and agents:** not affected.
  - **Rolling back:** the older release ignores the new columns and table; a provider switched to SAML shows there as an OIDC provider without a working issuer, so switch it back to OIDC (or sign in with a token or local account) before rolling back. MyDM's SAML keys stay sealed in `secret_keys` and come back on the next upgrade.
- **Linux sign-in with directory accounts** ([guide](LINUX-DIRECTORY-SIGNIN.md), contract §39). New setting type `linux.directory_signin@1` and inventory section `directory_accounts`. No migration, no new variable, secret or port.
  - **Runs by itself:** nothing changes on devices until a policy carries the setting.
  - **By hand:** nothing. To use it, register an app in Entra ID (or a client in Keycloak) and add the setting; on Debian and Ubuntu upload Himmelblau's `.deb` files to the content store first.
  - **Older agents:** report the setting `unsupported` (counts as compliant) and don't send the inventory section.
  - **Rolling back:** the older server refuses to publish a policy holding the new type, but published versions keep working, and devices keep their sign-in client until the setting is dropped under a server that knows it. Drop the setting before rolling back if devices should go back to local sign-in only.
- **Apps page, feed refresh and preset feeds marked public** ([guide](WEB-ADMIN.md#apps)). Migration `20261206001740_feed_refresh_progress` adds `started_at` and `progress` to `feed_indexes` and sets `visibility` to `public` on feeds that match a preset of `schema/feeds/presets.json` (same kind and address), carry no credential and had no visibility set. New routes `GET /api/v1/feed-packages` (`app.view`) and `POST /api/v1/apps/{id}/add-to-policy` (`policy.publish`); `GET /api/v1/apps` and `/apps/{id}` add `sources` and `policies`, and `GET /api/v1/app-feeds` adds `refreshable` and `index`. Migration `20261206001750_app_policy_adds` adds the table `app_policy_adds` (apps added to a policy before any version was approved; runs by itself, nothing to move). New routes `POST` and `DELETE /api/v1/apps/{id}/block` (`policy.publish`, and `app_control.manage` in the handler); `POST /api/v1/apps/{id}/add-to-policy` takes `when_approved`, and `GET /api/v1/apps` adds `blocked` and `waiting_policies`. Rolling back to the previous release leaves the new table unused. List endpoints now accept `limit` up to 1000 (was 200; the app versions list 100, feed packages 200), for the console's new rows-per-page choices. No new setting, secret or port, and nothing changes for devices or agents.
  - **Runs by itself:** the migration. Feeds marked public let the malware scan look their packages up on VirusTotal (when VirusTotal is on), as for any public feed.
  - **By hand:** nothing. To keep a preset feed private, set its visibility on the feed. The console's App updates, Package browser, Web apps and App control pages are now tabs of **Apps**, and feeds are under **Settings → App feeds**; old bookmarks open the new place.
  - **Rolling back:** the older release ignores the two columns and the new routes; feeds stay marked public (set them back by hand if needed: `UPDATE app_feeds SET visibility = NULL WHERE …`).
- **App details belong to the app** ([guide](WEB-ADMIN.md#apps), [design](design/app-lifecycle-and-internal-app-store.md)). Migration `20261206001760_app_details` adds `category`, `publisher`, `details_edited_by` and `details_edited_at` to `apps` and fills category and publisher of apps tracked from a feed from that feed's package list. New routes `PATCH /api/v1/apps/{id}` and `POST /api/v1/installed-apps/catalog` (both `app.upload`); `GET /api/v1/installed-apps` takes `not_in_catalog`. At publish, app settings that name a catalog app in `mdm.app_id` now take its name, category, publisher and description, and `mdm.size` (Android also `mdm.versionCode` and `mdm.signingCertSha256`) from the stored package. The policy editor shows those fields read-only. No new setting, secret or port; the setting schemas only gain the console annotation `x-from-app`.
  - **Runs by itself:** the migration. Published policy versions don't change; a policy takes the app's details the next time it is published, so a name or category typed into a store offer by hand gives way to the app's at that publish (where the app holds one).
  - **By hand:** check the details on each app's page (**Apps → Catalog**, open the app, **Edit details**) before republishing policies whose store offers you named or filed differently from the app.
  - **Older agents:** nothing changes; they receive the same fields.
  - **Rolling back:** the older release ignores the new columns and doesn't stamp the details; settings keep the values they were last published with.
- **Settings in a tree** ([guide](WEB-ADMIN.md#settings)). The console's Settings page lists every configuration section in a tree, and the Access, Signing keys, Updates and Sites pages moved into it as sections (`#/settings/accounts`, `#/settings/signing-keys`, `#/settings/agent-server-updates`, `#/settings/sites`). Console only: no migration, route, setting, secret or port, and nothing changes for devices or agents.
  - **By hand:** nothing; old bookmarks (`#/access`, `#/keys`, `#/updates`, `#/sites`) open the new place.
  - **Rolling back:** the older console has the separate pages again; addresses `#/settings/<section>` then open the Settings page at its top.
- **Location and lost mode, Android agent** ([guide](ANDROID-MANAGEMENT.md#location-and-lost-mode), contract §42). The agent sends reports to `POST /device/v1/locations`, runs `start_lost_mode`, `stop_lost_mode` and `locate`, offers **Leave lost mode** on the offline unlock screen and reports the capabilities `location` and `lost_mode` (not on personal phones). New Android permissions: approximate and background location (the device owner grants them to itself). No migration, setting, secret or port.
  - **Runs by itself:** nothing; devices start reporting once a policy holds `mdm.location@1`.
  - **By hand:** nothing.
  - **Older agents:** keep reporting the setting `unsupported` and the console keeps hiding the lost-mode buttons for them.
  - **Rolling back the agent:** lost mode ends with the older agent (it doesn't know it); the server still counts the device as lost until you stop lost mode.
- **Location and lost mode, server side** (contract §42). Migration `20261209000190_locations` adds the tables `device_locations` and `location_sites` (row-level security). New setting type `mdm.location@1`, command type `locate`, device endpoint `POST /device/v1/locations`, admin endpoints under `/api/v1/devices/{id}/locations`, `/locate`, `/lost-mode`, `/api/v1/locations/latest` and `/api/v1/location-sites`, permissions `device.locate`, `device.lost_mode` and `location.manage` (Owner and Admin), and the server setting `location.retention_days` (30; the nightly cleanup deletes older reports). No new secret, port or environment variable.
  - **Runs by itself:** the migration; the Admin role gets the three permissions.
  - **By hand:** nothing. Custom roles and API tokens with their own permission list get none of them. Helpdesk can no longer send `start_lost_mode` or `stop_lost_mode` through the generic commands endpoint; give a custom role `device.lost_mode` if it needs to.
  - **Older agents:** report `mdm.location@1` `unsupported` (counts as compliant) and acknowledge `locate` `unsupported`; their devices show "not reported".
  - **Rolling back:** the older release ignores the tables; newer agents get `404` from the new endpoint and keep their reports queued.
- **Scripts with "Wait for the device's allowed hours" now wait** ([guide](SCRIPTS.md)). New agents hold a `when: allowed` script run (policy or on demand) while the device's `mdm.update_schedule@1` says no, up to its `max_deferral_hours`, whatever the schedule's `applies_to` list holds. No migration, no setting or API change.
  - **Runs by itself:** nothing on the server. Updated agents apply it to runs queued from then on and to runs already waiting.
  - **By hand:** nothing. A script that must run at once on devices with an update schedule uses **Run now** (`when: now`, the default).
  - **Older agents:** run `allowed` scripts at once, as before, and say so in the result.
  - **Rolling back:** an older agent runs held scripts at once on its next look at the queue.
- **App Store category "AI and machine learning"** ([guide](APP-STORE.md#application-templates)). New category kind `ai` with its own icon in every set, the application templates `ai-oss` and `ai-free` (Ollama, llama.cpp, Jan, GPT4All, ComfyUI Desktop, Upscayl, Buzz, Unsloth; LM Studio in the free-of-charge set), and `ai` as a value of `mdm.agent_ui@1` `store_icon_overrides` `kind`. Apps a template offers now carry the template's category in their `desktop.store_app@1` setting. Migration `20261206000800_feed_categories_ai` clears the stored category of feed packages so they are sorted again.
  - **Runs by itself:** the migration; `mdm-api` sorts the packages again in the background at its first start (the console's category filters show fewer packages for a minute or two on a large catalogue). Apps a template already offered keep their setting until the template offers its next app or an admin edits it.
  - **By hand:** nothing. Several of the templates' Windows apps only ship per-user installers: allow user-scope installers on their tracked app, or they wait in review.
  - **Older agents:** they don't know the `ai` kind and show the general apps icon for such apps; an `ai` entry in the own icons list is ignored.
  - **Rolling back:** the older release leaves `ai` categories in place (its filters list them as an unknown category until the next index refresh); the templates disappear, while apps they offered stay in their policies.
- **Install plan check** (contract §38; [design](design/policy-drafts-and-install-plans.md#b-install-plans-and-short-lived-approvals)). Migration `20261206000600_install_plans` adds the table `device_install_plans` (one row per device, row-level security) and an index on `app_upstream_versions (tenant_id, sha256)`. New setting type `mdm.install_plan@1`, device endpoint `POST /device/v1/install-plans` answered with a `plan_approval` envelope signed by the existing command key, and the server setting `install_plans.max_per_device_hour` (12). No new key, secret, port or permission.
  - **Runs by itself:** the migration. Nothing changes for any device until a policy carries the setting with `prefer` or `require` (default `off`).
  - **By hand:** nothing. Before choosing `require`, make sure the devices it reaches run an agent that knows the setting and can reach the server; offline devices then wait with their new versions `pending`.
  - **Older agents:** report the setting `unsupported` (counts as compliant) and install as before.
  - **Rolling back:** the older release ignores the table; newer agents get `404` from it and install as before under `prefer`, while under `require` they hold new versions and say the server does not check install plans, so take the setting out (or set `prefer`) before rolling back.
- **Ingest queue** ([design](design/scalability-device-side-decisions-queues-and-server-pools.md#build-spec-ingest-queue)). Migration `20261207001300_ingest_queue` adds the table `ingest_queue` (row-level security). New server setting `ingest.max_waiting` under Settings, Enrollment (default 50,000). While a device API process is more than three quarters busy, inventory, reports and compliance results are kept in the table and applied as soon as there is room; until then the device's page says that reports are waiting. `GET /api/v1/devices/{id}` gains `waiting_reports`.
  - **Runs by itself:** the migration and the queue. A server that is never that busy works as before.
  - **By hand:** nothing. To keep the earlier behaviour, set `ingest.max_waiting` to 0.
  - **Older agents:** nothing changes for them; the answers have the same fields.
  - **Rolling back:** first set `ingest.max_waiting` to 0 and wait until Settings, Server sizing shows no waiting reports. The older release ignores the table, so anything still in it would not be applied.
- **Busy answers to devices, shared backoff and signed discovery** (contract §37 and §8). No migration. New server settings `devices.max_concurrent` (default 400 scheduled device requests at once per process; 0 = no limit) and `devices.busy_retry_secs` (default 120) under Settings, Enrollment. Beyond the limit, check-ins, syncs, reports and acknowledgements get `503` with `Retry-After`; enrollment, recovery and downloads never do. `GET /device/discovery` now lists the setting types and, for a device that names itself, carries a copy signed with the command key.
  - **Runs by itself:** everything. Agents of this release wait as long as a busy server asks (at most 6 hours) and read the signed discovery document once a day; they report a problem when their device API version is marked deprecated.
  - **By hand:** nothing. A large fleet on a small server: lower `devices.max_concurrent` if the database is the bottleneck, raise it on bigger hardware. Watch for `device API busy` in the debug log.
  - **Older agents:** they treat a busy answer as a failed round and back off with their own numbers, and ignore the signed copy.
  - **Rolling back:** the older release has neither setting (stored values are ignored) and never answers busy; newer agents find no signed copy and carry on.
- **Remote scripts and commands** ([guide](SCRIPTS.md), contract §32). Migration `20261206000300_scripts` adds the tables `scripts`, `script_versions`, `script_runs` and `script_run_output` with row-level security. New setting type `mdm.script@1`, command type `run_script`, device endpoint `POST /device/v1/script-runs`, permissions `script.view`, `script.view_output`, `script.edit`, `script.run`, `script.run_adhoc` and `script.approve`, and server settings in the new **Scripts** category: `scripts.two_admin` (off, Owner), `scripts.adhoc_enabled` (on, Owner), `scripts.command_expiry_hours` (24), `scripts.output_retention_days` (90), `scripts.max_group_run_devices` (5000), `scripts.max_runs_per_device_hour` (60). No new secrets, ports or environment variables; run output is sealed with the existing `MDM_KEK`.
  - **Runs by itself:** the migration; the built-in roles get their script permissions (Owner and Admin all, Policy author view and edit, Helpdesk view and run, Auditor and Read-only view); the nightly cleanup deletes run output older than the retention. Agents gain scripts with their next update.
  - **By hand:** nothing. Custom roles and API tokens with a custom permission list get no script permission; add the ones they need. Turn on `scripts.two_admin` once a second admin exists.
  - **Older agents and Android:** a run is answered **Not supported** and a policy script is reported `unsupported` (counts as compliant); nothing runs.
  - **Rolling back:** the older release ignores the tables and the setting type (a policy holding `mdm.script@1` can't be published there, but published versions keep working); newer agents keep running the scripts of the policy they hold and, against the older server, put each run's summary into the command acknowledgement.
- **Enrollment tokens stay out of argument lists and logs on Linux and FreeBSD.** The one-liner the console, `mydmctl` and network installs give now pipes the token into `/mdm/install.sh` (`printf '%s\n' <token> | sudo sh /tmp/mdm-install.sh … --token-stdin`), so it no longer shows in `ps` or in sudo's journal entry, and the script hands it to the agent in a root-only temporary file (`mydm-agent enroll --token-file`). No migration, no new setting, secret or port.
  - **Runs by itself:** everything. The script still takes `--token <t>` (older one-liners, scripts of your own) and still passes `--token` to agent packages from before `--token-file`, found by `mydm-agent enroll --help`. A one-liner copied before the upgrade fails its hash check, as with every script change: copy it again.
  - **By hand:** nothing. Windows (`install.ps1 -Token`) is unchanged.
  - **Rolling back:** the older script doesn't know `--token-stdin`; one-liners copied after the upgrade fail its hash check, so copy them again.
- **Identity providers; Microsoft Entra ID sign-in** ([guide](WEB-ADMIN.md#microsoft-entra-id-microsoft-365), [design](design/identity-sso-and-sign-in-security.md)). Migration `20261205001100_identity_providers` renames the table `oidc_providers` to `identity_providers` and adds the columns `kind` (`oidc`), `subject_mode` (`sub`), `roles_claim` (`roles`), `graph_tenant_id` (empty) and `graph_base_url` (`https://graph.microsoft.com`). `GET`/`PUT /api/v1/oidc` return and take these as optional fields; nothing else changes in the API.
- **Sign-in broker and enrollment for the person who signs in** ([guide](WINDOWS-LINUX.md#enrolling-for-the-person-who-signs-in), contract §34). Migration `20261205001200_signin_requests` adds the table `signin_requests` (with row-level security), the column `oidc_logins.signin_request_id` and, on `end_users`, `idp_subject`, `upn`, `idp_groups` and `groups_synced_at` (empty for existing users). New routes: `/device/v1/enroll/signin-requests`, `/device/v1/signin-requests`, `/device/v1/signin-tickets` and the public page `/s/<code>` on the console port; `POST /device/v1/enroll` takes `signin_ticket` as an optional alternative to `token`. `mdm-device` now reads `MDM_CONSOLE_URL` (falling back to `MDM_PUBLIC_URL`) to build the page's address. The broker uses the single sign-on provider already configured and its registered redirect address, so nothing changes at the identity provider. Runs by itself: the migration. By hand: nothing; token enrollment is unchanged. Roll back: an older release ignores the new table and columns; open sign-in requests simply expire.
- **Second factors at the OS sign-in** (contract §35; server part). Migration `20261205001300_signin_factors` adds `signin_factor_holders`, `signin_factor_bindings`, `signin_factors` and `signin_recovery_codes` (all with row-level security). New device routes `/device/v1/factors…`, admin routes `/api/v1/end-users/{id}/signin-factors` and `…/reset`, the command type `reset_signin_factors`, the `unlock@1` action `bypass_signin_factor`, the setting type `desktop.signin_factor@1` and the permission `end_user.factors.manage` (Owner, Admin and Helpdesk get it; custom API tokens with a fixed role get it through their role). Registration needs `MDM_KEK` on `mdm-device`, which existing installs already set. Runs by itself: the migration. By hand: nothing; no one is asked for a factor until a policy turns the setting on. Roll back: an older release ignores the new tables; factors registered meanwhile come back when you upgrade again.
- **Hardware tokens for sign-in factors** (contract §35.8). Migration `20261206000100_signin_tokens` adds `signin_tokens` (row-level security) and the column `signin_factors.token_id`. New admin routes `/api/v1/signin-tokens…` and the permission `end_user.tokens.import` (Owner and Admin). Runs by itself: the migration. By hand: nothing. Roll back: an older release ignores the table; factors made from tokens keep working, since devices hold them like app factors.
- **Security keys as sign-in factors** (contract §35.9). No migration: the `security_key` kind and its columns were already in `20261205001300`. `POST /device/v1/factors` now takes `kind: "security_key"` with `credential_id` and `public_key`. Runs by itself: nothing. By hand: list **Security key** under the setting's factors to offer them. Roll back: an older server refuses new keys (the tray says the change was refused) and keeps the keys already added, which devices go on checking.
  - **Runs by itself:** the migration, at the first start. The configured provider keeps its row, secret and mappings, and people keep being named by `sub`, so single sign-on works as before. Mappings now also match values of the token's `roles` claim (app roles); a token without that claim behaves as before.
  - **By hand:** nothing. On Entra ID, switching to `"subject_mode": "entra_oid"` (`PUT /api/v1/oidc`) names people by tenant and object ID from then on; it changes the subject in new sessions and audit entries (sessions are short, so nothing else is keyed by it). People in more than about 200 groups need app roles, or a client secret with `GroupMember.Read.All` (see the guide).
  - **Rolling back:** the migration leaves a view under the old name `oidc_providers` with the old columns, so the previous release reads and saves the provider unchanged; it ignores the new columns and app roles.

- **Bazzite and other bootc images over the network** ([guide](NETBOOT.md#bazzite-and-other-bootc-images)). New boot image family `fedora` (Fedora netinstall ISO) and new boot profile setting `bootc_image` (a container image reference such as `ghcr.io/ublue-os/bazzite:stable`), allowed on `fedora` and `rocky` images and required on `fedora`. The Linux install script (`/mdm/install.sh`) now installs the static agent on image-based systems (`/run/ostree-booted`). No migration, no new secret, port or permission.
  - **Runs by itself:** everything; existing images and profiles are unchanged. Kickstarts now also delete `/root/anaconda-ks.cfg` and `/root/original-ks.cfg` at first boot (they held the install's used token). Fedora Atomic and Bazzite machines that failed to enroll with the old script (dnf can't install on them) enroll when the one-liner is run again.
  - **By hand:** to install Bazzite, upload the Fedora netinstall ISO as a boot image, upload a `static-<arch>` agent release if the server has none, and make a profile with a container image.
  - **Rolling back:** the older release ignores `bootc_image`, so a profile on a Rocky image installs packages again, and it can't start an install from a `fedora` image (the machine is told network installs of fedora are not supported); retire those profiles first. Agents already installed keep working.
- **Offline codes no longer depend on the clock; offline unenroll and break-glass codes** ([guide](OFFLINE-CODES.md), contract §27). New setting type `mdm.offline_codes@1`, new vault account kind `breakglass:<action>`, new permission `secret.view_breakglass` (Owner and Admin), new server setting `offline_codes.max_per_hour` (default 10 codes per device and per admin per hour), and new device events `offline_unlock.breakglass_used` and `offline_unlock.unenroll` (the latter retires the device). No migration.
  - **Runs by itself:** agents count the challenge, lockout and kiosk pause on a clock-free countdown; Windows and Linux agents ask for a new offline secret after a code was used. Codes for the challenge are made the same way, so consoles, `mydmctl` and agents of the baseline release keep working with it.
  - **By hand:** nothing. To use offline unenroll or break-glass codes, add the setting to a policy. Helpdesk can still make codes for the challenge but can't view break-glass codes.
  - **Rolling back:** an older agent ignores the setting and the codes; stored break-glass codes stay in the vault and can't be used. A pause or lockout the new agent saved is not read by an older one (the kiosk comes back, the lockout ends).
- **Signed server time and wrong device clocks** (contract §33). New device API routes `POST /device/v1/time` and `POST /device/v1/recover/time`, new setting type `mdm.signed_time@1`, new server setting `time.max_per_device_hour` (default 6), new optional inventory field `os.clock`. No migration, no new key: timestamps are signed with the existing command key (and its ML-DSA key where there is one).
  - **Runs by itself:** new agents ask for signed time once a day, and at once when their clock is impossible or a certificate looks expired or not yet valid; with the default setting they correct only an impossible clock and never touch a device with a working time source. The server needs an active command key to answer; without one it answers `503` and agents carry on as before.
  - **By hand:** nothing. To let agents also correct a clock that is merely off on devices without NTP, add `mdm.signed_time@1` with `set_clock: when_no_time_source`.
  - **Rolling back:** an older server answers `404` on the new routes and new agents carry on as before; an older agent reports the setting `unsupported` (counted as compliant) and ignores the field.
- **Categories in the Package browser.** Migration `20261205000500` adds the column `category` to `feed_packages` and an index on it.
  - **Runs by itself:** the migration, then `mdm-api` fills the category of every package staging already copied, in batches of 5,000, in the background after it starts (logged as `feed package categories filled`); staging writes it with every index it reads from then on. Until that finishes the filter lists some packages under **Other**.
  - **By hand:** nothing.
  - **Rolling back:** the older release ignores the column.
- **Row-level security** (migration `20261205000900_row_level_security`, runs by itself at the
first start). Every table with a `tenant_id` gets a forced row-level security policy, and the
migration creates the role `mdm_app` (no login) with rights on this database's tables; requests
then run as that role with their tenant set. Nothing to do by hand when the services connect as
the database owner or a superuser, as the shipped compose file does.
  - **Managed PostgreSQL** where the migrating user can't create roles: the migration says so in a
  notice and skips `mdm_app`; requests then keep the login role, which the forced policy still
  binds unless it is a superuser or has `BYPASSRLS`. To get `mdm_app` there, have the provider's
  admin run `CREATE ROLE mdm_app NOLOGIN` and `GRANT mdm_app TO <the services' login>`, then rerun
  the grants from the migration.
  - **Several databases on one PostgreSQL server:** `mdm_app` is a server-wide role; each MyDM
  database grants it rights on its own tables only.
  - **Rollback:** an older release's code runs on the new schema unchanged (outside a request the
  policy shows every row). To remove the policies by hand: `ALTER TABLE <t> NO FORCE ROW LEVEL
  SECURITY; ALTER TABLE <t> DISABLE ROW LEVEL SECURITY; DROP POLICY mdm_tenant ON <t>;` per table.
- **Effective policy tab** on devices and groups ([guide](WEB-ADMIN.md#effective-policy)). New read-only endpoints `GET /api/v1/devices/{id}/effective-policy` (permission `device.view`) and `GET /api/v1/device-groups/{id}/effective-policy?platform=` (`group.view`), both limited to a token's device groups like the other device and group routes, and `GET /api/v1/policies/{id}/setting-history` (`policy.view`) for each setting's field history across policy versions. No migration, no new setting, secret or port, and nothing changes for devices or agents: the server merges the stored signed policies the same way the agents do.
  - **Runs by itself:** everything; the tab appears in the console after the upgrade.
  - **By hand:** nothing. Custom roles need no change (the endpoints use the existing view permissions).
  - **Rolling back:** the older release has no tab and answers `404` for the two endpoints.
- **FreeBSD agent** (phase 18, [guide](FREEBSD.md)).
  - **Database:** migration `20261205000300_freebsd_platform` widens the platform checks of
    `devices`, `enrollment_tokens`, `agent_releases`, `apps` and `app_lists` so they also allow
    `freebsd`. It runs by itself at the first start and only allows more values, so the previous
    release keeps working on the migrated database. Rollback: run the previous release; the wider
    checks don't bother it (drop and re-add the narrower checks only once no `freebsd` row is left).
  - **Enrollment:** `POST /api/v1/enrollment/one-liners` returns a third command, `freebsd_sh`.
    `/mdm/install.sh` changes (it gained the FreeBSD branch), so its hash changes and one-liners
    copied before the upgrade fail with "bootstrap hash mismatch": generate new ones.
  - **Agent releases:** a release may carry FreeBSD packages (`pkg-x86_64`, `pkg-aarch64`, file
    `mydm-agent-<version>-freebsd-<arch>.pkg`); `/device/v1/agent-release` now offers a release to a
    device only when it has a package for the device's platform, which is what Windows and Linux
    agents already checked.
  - **Setting schemas:** `freebsd` was added to the platforms of `desktop.password@1`,
    `desktop.time@1`, `desktop.ca_certificates@1`, `desktop.credential_rotation@1`,
    `desktop.compliance_profile@1`, `mdm.agent_config@1`, `mdm.agent_ui@1` and `mdm.helpdesk@1`.
    Policy versions already published keep the platforms they were published with; publish a new
    version for FreeBSD devices to receive those settings.
  - Nothing to do on Windows, Linux or Android devices.

- **Encrypted backups** (`docs/design/backup-upgrade-and-rollback.md` "First build"). New migrations `20261205000310_backups.sql` (table `backups`) and `20261205000910_backups_row_level_security.sql` (its row-level security policy), both run by themselves; new settings `backup.hour_utc`, `backup.keep_daily`, `backup.keep_weekly`, `backup.keep_monthly`, `backup.verify_every_run`, new environment variables `MDM_BACKUP_DIR`, `MDM_BACKUP_RECIPIENTS` and optional `MDM_BACKUP_WORK_DIR`, and the PostgreSQL 17 client in the image.
  - **Runs by itself:** nothing until both variables are set; an installation that sets nothing takes no backups, as before.
  - **By hand:** to turn backups on, make a backup key offline (`mydmctl keytool backup-key-new --kid backup-1 --out backup-1.txt`), keep that file away from the server and set `MDM_BACKUP_RECIPIENTS` to the printed `kid:age1…` line in the env file. With the new `deploy/compose.yml` (take it from the release: it adds the volumes `pgwal` and `mdmbackups`, the files `deploy/postgres/pg_hba.conf` and `deploy/postgres/start.sh`, and starts PostgreSQL with WAL archiving while backups are on) that is all; `podman compose up -d` restarts PostgreSQL once with the new settings. With your own compose file, mount a backup folder into the `mdm` container as `MDM_BACKUP_DIR`; for point-in-time restores also set `MDM_BACKUP_WAL_DIR` to a folder PostgreSQL's `archive_command` copies WAL into, and give the role `mdm` a `replication` line in `pg_hba.conf`. Restore a nightly copy with `mdm-supervisor restore --from <backup folder> --identity <key file>` into an empty database, or to a time with `--at <time> --from <backup target> --pgdata-out <new data folder>`.
  - **Rolling back:** an older release ignores the variables and the `backups` table; backups already written stay readable with the key.

- **Network edge sites, server side** (migration `20261205000400_edge_sites`, runs by itself): tables `sites`, `site_groups` and `edges`, the routes `/api/v1/sites`, `/api/v1/edges` and `/edge/v1` on `mdm-device`, the permissions `site.view` (every role that can view) and `site.manage` (Owner, Admin), and the server setting `edge.join_token_hours` (default 24). Migration `20261205000410_site_policy` adds `sites.policy_id` and `sites.published_sources`; each site with edges gets a managed policy `Edges: <site>` with the new setting type `mdm.content_sources@1`, assigned to its groups (agents older than this release report it unsupported and stay compliant, downloading from the server as before). `MDM_ROLE=edge` with `MDM_SERVER_URL` now runs the new `mdm-edge`; without it the old database-connected edge still runs, deprecated (it goes in a later release). Nothing changes until an admin adds a site. Migration `20261205000420_edge_certs` allows the CA role `edge` and adds `issued_certs.edge_id`. **By hand, to give edges certificates:** create the `edge` intermediate like the others (`POST /api/v1/pki/intermediates` with role `edge`, sign its CSR offline with `mydmctl keytool ca-sign-intermediate`, upload it); edges that joined before keep their bearer credential until they join again (**New join token**). Migration `20261205000430_edge_reports` adds `edge_reports`; the new setting `edge.revoke_after_mismatch_devices` (default 3 devices in 24 hours; 0 = never) revokes an edge that several devices report for serving files that don't match. **Rolling back:** older code ignores the tables and the setting; edges that joined stop being served, and devices download from the server.

- **Compliance plans can pause work apps on Android.** Migration `20261209000400` adds `device_noncompliance.apps_paused_at`; new command type `pause_work_apps`.
  - **Runs by itself:** the migration. Nothing is paused until a plan has the new step or an admin uses **Pause work apps**.
  - **By hand:** nothing. Android agents older than this release acknowledge the command `unsupported` and keep their apps.
  - **Rolling back:** the older release ignores the column. Phones paused at that moment stay paused until an admin sends **Resume work apps** from a release that has it, or the agent is reinstalled; resume them before rolling back.
- **Storage budget on the server** ([design](design/storage-limits-and-logging-controls.md)). New server settings in the new **Storage budget** category: `storage.mode` (`report`, Owner), `storage.free_percent` (80), `storage.fixed_gb` (0), `storage.min_free_gb` (2), `storage.start_percent` (90), `storage.stop_percent` (80); new routes `GET /api/v1/storage` (`setting.view`) and `POST /api/v1/storage/check` (`setting.edit`); `mydmctl storage show|check`. No migration, no new variable, secret or port.
  - **Runs by itself:** an hourly check of the content volume. In the default `report` mode it only warns (Settings → Storage budget, and a `storage budget reached` log line); nothing is deleted.
  - **By hand:** nothing. To let MyDM delete unused content files when the budget is reached, set `storage.mode` to `prune`. Files any policy, approval, catalog or app version uses are never deleted.
  - **Rolling back:** the older release ignores the settings; files already deleted were unused and are listed in the audit log (`content.deleted`).
- **Policy drafts** ([guide](WEB-ADMIN.md#drafts)). Migration `20261206000500_policy_drafts` adds the table `policy_drafts` (row-level security). New routes `GET`/`PUT`/`DELETE /api/v1/policies/{id}/draft` (`policy.view` to read, `policy.edit` to save or discard) and `POST /api/v1/policies/{id}/draft/publish` (`policy.publish`); `GET /api/v1/policies` gains an optional `draft` object. No new setting, secret, port or permission, and nothing changes for devices.
  - **Runs by itself:** the migration. Publishing directly (`POST …/versions`) works as before.
  - **By hand:** nothing. Policy author accounts can now save drafts for an Owner or Admin to publish.
  - **Rolling back:** the older release ignores the table; unpublished drafts are kept and come back when you upgrade again.
- **Business hours and update timing** (new setting type `mdm.update_schedule@1`, [design](design/business-hours-and-activity-aware-updates.md)). Additive: new setting type, new local socket op `activity` with `Status.activity_wanted`, optional `params.when` on the `reboot` command. No migration, no new variable, secret or port.
  - **Runs by itself:** nothing changes until a policy carries the setting. Agents keep a small file of held updates (`update-holds.json`, and `restart.json` for restarts) in their state folder.
  - **By hand:** nothing. Add the setting to a policy to use it; on Windows the tray must be of this release for idle time, full screen and call holds (an older tray simply doesn't report, so only business hours, windows and battery hold).
  - **Rolling back:** an older agent reports the setting `unsupported` and installs updates as soon as they are due; a **Restart when allowed** command restarts an older agent at once.
- **Settings sync, end-to-end encrypted** ([design](design/user-settings-sync.md), contract §36). Migration `20261206000400_user_sync` adds the tables `user_sync_links`, `user_sync_vaults`, `user_sync_items`, `user_sync_link_codes`, `user_sync_group_limits`, `user_sync_daily` and the column `end_users.user_sync_max_mb` (only additions). New setting types `desktop.user_sync@1` and `android.user_sync@1`, new server settings under **Settings, Settings sync** (`user_sync.max_mb_per_user` 10 MB, `max_total_gb` 0 = no limit, `max_item_kb` 256, `max_batch_kb` 2048, `max_items_per_user` 50,000, `tombstone_days` 90, `kdf_memory_mb` 128), new permissions `user_sync.view` (every built-in role) and `user_sync.manage` (Owner, Admin, Helpdesk), new device routes `/device/v1/user-sync/*` and the MQTT message kind `user_sync` on a device's own `msg` topic. Migration `20261206000410_user_sync_apps` adds the table `user_sync_apps` (admin-uploaded app definitions, insert-only) and the permission `user_sync.manage_apps` (Owner, Admin); policies with `desktop.user_sync@1` get the definitions in `app_definitions` when they are next published. No new port, secret or environment variable.
- **Branding a person may change** (`desktop.branding@1` and `android.branding@1` option `person_override`, default `never`): nothing changes for existing policies. With `allowed`, the wallpaper and lock screen become a default the person may replace (Windows: no wallpaper or lock screen policy, the tray sets each new picture once; Linux: no dconf locks; Android: a picture is not put back). Rolling back: older agents ignore the field and keep enforcing the pictures.
  - **Runs by itself:** the migration, on start. Nothing syncs until a policy carries the setting and a person sets a sync password. Devices get the program `mydm-sync` with the agent update (in the MSI and in `mydm-agent-desktop`, nothing to install by hand); the tray starts its watcher only while sync is on for the person.
  - **By hand:** nothing. API tokens with an explicit permission list get the new permissions only when you add them.
  - **Rolling back:** the previous release ignores the new tables and setting types (older agents report them `unsupported`, counted as compliant) and its broker drops the new message kind; people's encrypted data stays in the tables for when you upgrade again.
- **Bookmarks across browsers and the person's own choices of what syncs** ([guide](USER-SYNC.md#choosing-what-syncs)). `desktop.user_sync@1`'s existing fields `bookmarks_scope` (`shared`: one set of bookmarks for the default profiles of every browser) and `browsers` now take effect; people switch kinds of data, apps and browsers off in the tray's **Settings sync** tab or with `mydm-sync choose`. New synced item kind `sync.choices@1` (ciphertext like every other item). No migration, setting, port or secret.
  - **Runs by itself:** nothing changes until a policy sets `bookmarks_scope` to `shared` or a person switches something off. Turning `shared` on matches bookmarks already in several browsers, so nothing doubles.
  - **By hand:** nothing.
  - **Rolling back:** an older `mydm-sync` keeps the shared bookmarks and the choices on the server without reading them (it treats them as waiting, never as deleted) and syncs everything the policy allows again.
- **Bookmarks on Android as a read-only Chrome folder** ([guide](USER-SYNC.md#on-the-device)). `android.user_sync@1` `providers` gains the value `browser.bookmarks@1`. Policies with an empty list (everything allowed) give phones the folder **My bookmarks** in Chrome when the person opens My settings; policies that list providers give it only once `browser.bookmarks@1` is added. No migration, port or secret.
  - **Runs by itself:** the agent sets Chrome's managed configuration key `ManagedBookmarks`, keeping any managed bookmarks you already give Chrome and adding the folder at their end.
  - **By hand:** nothing. To keep bookmarks off phones, list the providers you want without `browser.bookmarks@1`.
  - **Rolling back:** an older Android agent leaves the folder Chrome last got until the next agent with this feature removes it; to clear it at once, remove `browser.bookmarks@1` from the policy before rolling back. A policy that lists `browser.bookmarks@1` fails validation on an older server.
- **Inventory history** (migration `20261209000170`, `docs/contracts/v1.md` §44): new tables `inventory_section_versions` and `device_hardware`, and two indexes (`audit_log` by target, `inventory_changes` by received time).
  - **Runs by itself:** the migration copies every device's current inventory into `inventory_section_versions` as its first version, so the past-inventory view and the timeline work from the upgrade on (earlier dates show nothing). Hardware components appear from each device's next hardware report. On a large fleet the copy and the `audit_log` index take a while at the first start. New setting **Keep past inventories for** (`inventory.retention_days`, default 730 days); the nightly cleanup drops older copies.
  - **By hand:** nothing. No agent or device API change.
  - **Roll back:** an older server ignores the new tables and setting; drop them only once you're sure you won't upgrade again.

## Baseline

The first release built after 4 Dec 2026 is the **baseline**: its database starts from a single
baseline migration, and its agents and packages carry only the `mydm-` names. Installations of
earlier builds (including 26.12.2) are not upgraded in place: install the baseline release fresh
and enroll the devices again. Every later release adds a section above this one with what changes
for a running server, its devices and its settings, and anything you must do by hand.

Windows 7, 8 and 8.1 PCs (SP1, KB4474419 and WMF 5.1 first; [guide](WINDOWS-LINUX.md#older-windows-versions))
use their own agent MSI, `mydm-agent-<version>-win7-<arch>.msi` (package keys `msi-win7_x86_64`
and `msi-win7_i686`), uploaded under **Apps, Agent releases** as "MSI for Windows 7, 8 and 8.1"
(`variant=win7`); the one-line install picks it on those Windows and turns on TLS 1.2 first.
Nothing changes for Windows 10 and 11.

Windows agent MSIs built before 5 Dec 2026 (26.12.2 included) could leave a PC without
`mydm-agent.exe` (and `mydm-tray.exe`) when one was upgraded in place by a newer one, by hand or
by the agent's self-update: msitools left the MSI's file versions empty, so Windows Installer kept
the installed files and then deleted them with the old product. MSIs from the baseline on carry
the file versions and remove the old product before installing, so upgrades **to** them are safe
whatever is installed. A PC that already lost its agent shows as no longer checking in: run the
PowerShell one-liner again (`install.ps1` repairs the install), or `msiexec /fa` with the current
MSI.

Temporary admin rights (in the baseline): nobody can approve or grant admin rights for an account
with their own name; optional two-admin approval (`admin_access.two_admin`, off; with it on,
`POST /api/v1/devices/{id}/admin-access` answers `202` with a waiting request instead of `201`);
and per-device limits of 5 waiting requests and 20 requests a day (`admin_access.max_open_per_device`,
`admin_access.max_per_day`), refused at once with the reason. Migration
`20261205000100_admin_access_two_admin` adds four columns to `admin_access_requests`.

Compliance actions (in the baseline): migration `20261205000200_compliance_actions` adds the
tables `compliance_action_plans` and `device_noncompliance` (runs by itself). Nothing happens to
devices until you set a plan on a device group (Compliance, tab **Actions**). Rolling back: the
older release ignores both tables.

Disk encryption (`mdm.disk_encryption@1`, in the baseline): three optional Windows fields for
TPM + PIN, `users_can_change_pin`, `pin_on_touch_devices` and `windows_pin_prompt`. Their
defaults keep the earlier behaviour, so existing policies change nothing until you set them; no
migration. Agents from before them ignore the fields and keep asking for the PIN in the tray.
Rolling back: clear the fields (the agent puts back the BitLocker values it changed), then
downgrade.

Changing the startup PIN and the MyDM password from the tray and the Android status screen (in
the baseline): additive operations on the local socket (`change_startup_pin`, `change_password`)
and new status fields; no migration, no new setting, nothing to do by hand. A tray from this
release against an older agent doesn't show the entries (the agent doesn't report them), and an
older tray ignores them. Rolling back is a plain downgrade.

New in the baseline for new installations only (an existing database is never changed by them):
the public feed presets are added as feeds at the first start (`MDM_DEFAULT_FEEDS`, default
`all`; `none` adds none), and `MDM_DEMO=1` adds demo data (README "First start"). Migration
`20261204000200_setup_steps` records these one-time steps; rolling back means dropping that
table with the release.
The Windows agent's `agent.log` (in `%ProgramData%\MyDM`) is size-limited from the baseline on:
at 10 MB it rolls over to `agent.log.1`, `.2` and `.3`, and older text is deleted. A large
`agent.log` left by an earlier build is rolled over at the agent's first write; nothing to do by hand.

Windows service hardening (contract §26) is part of the baseline: on Windows the agent turns on
its own crash recovery, the service SID `NT SERVICE\MyDMAgent` and the permissions of its state
folder `%ProgramData%\MyDM` (SYSTEM, the service and Administrators only) at its first start.
With `mdm.agent_protection@1` `service_lock` on, local administrators can't stop the agent or
edit that folder: turn the lock off before repairing an install with
`mydm-agent enroll --reenroll` (or run it as SYSTEM). Removing the settings from the policies
puts every service, the agent's own service permissions and the watchdog task back.

Android work profiles (contract §31) are part of the baseline. They need no migration: tokens use
the baseline's `enrollment_tokens.management_mode` column, empty on existing tokens, which keep
accepting any mode. What changes for a running server and its phones:
tokens made by **Android QR code** now carry the QR code's mode, so a fully managed QR code no longer
enrolls a work profile and the other way round (a company-owned work profile QR code still accepts a
phone with Android 8 to 10 that falls back to fully managed). Fully managed phones report
settings with scope `work_profile` or `personal` and the new type `android.work_profile@1` as
**not allowed** (counted compliant), and acknowledge `remove_work_profile` as not allowed. On a
personal phone with a work profile, **Wipe** and **Unenroll** remove only the work profile, and the
server drops the serial number, IMEIs, MAC addresses and the `network` inventory section before
storing them. The new public routes `/mdm/byod` and `/mdm/byod/app.apk` sit on the bootstrap
address beside `/mdm/install.*`; a reverse proxy that lists routes one by one needs them added.
Nothing must be done by hand, and rolling back needs nothing either.
