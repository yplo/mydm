# Changelog

What changed in each MyDM release, newest first. Releases are named by date (`yy.m.d`, Singapore
time; [`docs/RELEASING.md`](docs/RELEASING.md)). What an admin must do when upgrading
is in [`docs/UPGRADING.md`](docs/UPGRADING.md); the full list of features is in
[`FEATURES.md`](FEATURES.md). The GitHub Release of each version starts with its section here.

<!-- toc:begin -->
**Contents**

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
<!-- toc:end -->

## 27.1.1

Compliance now says only what matters: just profiles you enforce can make a device non-compliant, a
profile tests only the Windows or app it is for, and each profile is listed once per device. Chosen apps
can start as administrator without a prompt, Sysinternals Suite can be installed, and one switch removes
people's own copies of every app.

Upgrading from 26.12.31 runs by itself, without database migrations. Make new install commands under
**Enrollment**: commands copied before stop working once the server offers the new agent packages, as after
every agent update. The details are in
[`docs/UPGRADING.md`](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#2711).

**If you rely on compliance profiles in audit mode to act on devices:** they no longer do. Audit mode only
tests and reports. Set a profile's mode to **enforce** if failing it should make a device non-compliant.

**If you imported Microsoft security baselines before:** import them again to get their own setting ids,
the services they turn off, and the check of which devices they are for.

**Compliance**

- A compliance profile in audit mode (test and report) never makes a device non-compliant;
  only enforce mode does. Its results still show on the Compliance page, and the device's report says
  "test only". This also holds for agents of earlier releases.
- Each profile is listed and counted once per device, also when two policies carry it, with
  its latest result. Open a profile on a device's Compliance card for its **History**. Results of profiles
  a device no longer has go away at its next report. Before, they stayed on the card as duplicates and could
  keep the device quarantined.
- Results of a profile in audit mode show as **Test only**, never as not compliant, and never
  start a compliance action such as a quarantine.
- Microsoft security baselines you import now also turn off the services they want off (the
  Xbox services in Windows 10 and 11). Before, they were only tested, so those rules always failed.
- Microsoft security baselines you import get setting ids of their own, so several baselines
  (Windows 11, Edge, Microsoft 365 Apps) can be assigned to the same group without replacing each other's
  settings.
- A compliance profile tests only the devices it applies to. Microsoft security baselines
  you import now name their Windows (Windows 10, 11 or Server and the builds) or their app (Edge, Microsoft
  365 Apps): a Windows Server baseline no longer fails on a Windows 11 PC, and the Microsoft 365 Apps
  baseline no longer on a PC without Office. Those devices show "not applicable" and stay out of the counts.
- Importing a Microsoft security baseline fills in its release from the name of the zip file.

**Apps**

- Chosen apps start as administrator without Windows' prompt for people who are standard users,
  such as CPU-Z and HWMonitor: **Administrator rights → Start without asking** in the app's row of a policy
  (Owners and Admins, with a reason). Only for apps MyDM installed for everyone on Windows 10 and 11, and
  only while the program, its folder and its signature are exactly those of the install; every start is in
  the audit log.
- Packages built only for Arm PCs, such as the Visual C++ 2022 Redistributable (Arm64), can be
  added to a policy: staging takes their Arm64 installer, and only Arm PCs install it. Before, they
  stayed in review with "no installer for architectures". Zip files, single programs (Sysinternals
  Suite) and MSIX packages are offered only for **Install** when you add them to a policy from the
  catalog, from several apps at once or from a policy's list. Before, those dialogs also offered
  **Upgrade** and **Offer in the App Store**, which the server then refused.
- Sysinternals Suite can be installed. It has 76 programs, more than the 32 commands a device
  takes for one app (that limit stays at 32), and winget names most of its 64-bit programs like the
  32-bit ones beside them, so every policy with it was refused. MyDM now lists 32 commands and leaves the programs their own names;
  all of them lie in one folder on `PATH` and can be started by name, for example `procexp64`. A version
  approved before is read again by itself after the update and stays approved. MyDM no longer lets
  anyone approve a zip file that no device could install.
- A tracked app whose newest version can't be downloaded from its feed is marked
  **Download failing** in the catalog, on its page and in its list of versions, with the reason,
  instead of looking like a version in quarantine. MyDM keeps trying every hour. TechPowerUp GPU-Z
  2.72.0 is such a case: the address in winget's manifest answers 404 at TechPowerUp.
- A server setting removes people's own copies of every app at once: **Remove people's own copies
  of every app** under Settings → Updates. Turned on, every Windows MSI or EXE app a policy installs or
  upgrades also removes the copies people installed only for themselves, as the app's own **Remove people's
  own copies** does, except apps set to leave copies installed by hand alone. Turning it on publishes the
  policies it changes.

**App Store on devices**

- An app whose update is installing stays under **Updates** on Windows and Linux, and so
  does one whose update failed, so it can be tried again there. Before, it dropped out of the tab as
  soon as the update started.

**Policies**

- **Security settings (Windows)** shows the accounts and groups of a user right by name
  (Administrators, Remote Desktop Users, LOCAL SERVICE) instead of as SIDs, and you pick them from a
  list. The list of unsaved changes and the compliance pages show the names too. An account that
  belongs to one PC or domain still shows its SID. Policies keep storing SIDs, so nothing changes on
  devices.

**Server**

- A full server tells devices to come back later at once. Before, they waited up to 28 seconds for that
  answer.
- Windows Update from MyDM serves neither of two organizations whose active devices report the same
  Windows Update ID. Before, it served the one that reported last. Those PCs still get their updates
  through the agent.

## 26.12.31

Every app in a policy now answers four questions: what happens on a device without it, with an older or
a newer version, and when someone removes it. Windows refuses what a revoked certificate authority
signed, and MyDM can sign programs with RSA as well as ECDSA. MyDM lists the ports on which Windows and
Linux computers wait for other machines and can close those nobody uses, and approved container images
replace the running containers. Large fleets come back sooner after a server outage, a slow server no
longer looks like one that is down, and the download service needs far less memory. Since the first
build of this day: Install all updates in the App Store, MyDM as the network's time server, About MyDM
in the Windows App Store, and automatic agent releases that need only your switch.

**Agent updates**

- **Automatic agent releases need only your switch.** Agents now carry MyDM's publisher key, so
  **Release new versions automatically** under Settings, Agent updates can be turned on without
  signing the publisher's key into your key manifest offline. Your offline trust root is still
  needed for root CA and key manifest changes and can turn the key off. Devices need this agent
  version once, signed by you. ([guide](https://github.com/yplo/mydm/blob/main/docs/UPDATES.md#release-new-versions-automatically))

**App Store on devices**

- **About MyDM in the Windows App Store** is now at the foot of its navigation, as in the MyDM window,
  and opens a box with the version, copyright, licence and a link to the source code. It used to be a
  few lines under the list of apps.
- **Install all updates** in the App Store on Windows, Linux and Android asks for every update your
  organization's policy leaves to the person in one press. Optional apps, drivers and firmware keep
  their own **Update** button. Devices need the new agent. ([guide](https://github.com/yplo/mydm/blob/main/docs/APP-STORE.md))
- **Android:** an app the policy installs whose update waits for the person shows **Update** instead
  of **Open**.

**Time**

- **MyDM can be the network's time server.** With `MDM_NTP_LISTEN` set it answers NTP from the
  server's clock, also on networks without internet. The new setting **Names that lead to MyDM** makes
  `time.windows.com`, `pool.ntp.org` and other names lead to MyDM on Windows and Linux devices, and keeps
  following MyDM's address. ([guide](https://github.com/yplo/mydm/blob/main/docs/WINDOWS-LINUX.md#time-from-mydm))
- **Wrong clocks on the home page:** devices whose clock is more than 5 minutes off are counted there,
  and the number opens the list of them. The limit is the setting **Clock off by more than**.

Upgrading from 26.12.29 runs by itself, with 6 database migrations. Make new install commands under
**Enrollment**: commands copied before stop working once the server offers the new agent packages, as after
every agent update. The details are in
[`docs/UPGRADING.md`](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#261231).

**Decide this before the agents update:** they begin to record which of a computer's ports other machines
use, from which networks and by which program. Nothing is closed. If you don't want that, set **Settings →
Listening ports → Incoming ports** to **Off** first.

**If you ever revoked a code-signing CA as compromised:** the certificates it had issued stayed trusted
until now. The upgrade ends that, and Windows devices now block that CA once no policy uses a file it
signed. The upgrade check names such a CA: sign its files again under **Settings → Certificate
authorities → Blocking**, and put the new copies in their policies.

**Your policies keep doing what they do now:** the four questions for apps start with the answers that
match each app's earlier choice, and nothing is signed again.

**Large fleets come back after an outage** (fix of a known problem of 26.12.29): in a test with 20,000
simulated devices on a server with 2 processors, all were back after about 15 minutes. Devices need the
new agent for this.

**Apps**

- **Four questions for every app in a policy:** when a device doesn't have the app (do nothing, install it
  automatically, offer it in the app store), with an older version, with a newer version, and when
  someone uninstalls it. They are the same for Windows, Linux, FreeBSD and Android, and can be answered for
  several apps at once.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/WEB-ADMIN.md#what-happens-with-an-app-on-devices))
- **Versions waiting for approval are listed by app:** an app from several feeds is one row, and
  **Approve** takes only what is ready unless you also tick versions in quarantine or review.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/WEB-ADMIN.md#app-updates))
- **Portable versions are hidden** where the app has an installer, until you tick **Show portable
  versions**. Apps you track as portable stay as they are.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/APP-STORE.md#portable-versions))
- **One entry for many devices**: **From policy to program** on an app's page shows devices that got the
  app the same way as one entry with their number, and says in what the others differ, such as another
  policy version or a program with another hash. Each entry's devices are in a list with a search.
- **The catalog filters by form:** packages, Helm charts or container images.

**Devices**

- **Listening ports on Windows and Linux:** a new page under **Security** lists them and marks new ones.
  Devices record for about two weeks which are used, MyDM proposes exceptions, and you close the rest for
  one device group at a time. Connections a computer makes itself are never touched, and opening the ports
  again takes one click. ([guide](https://github.com/yplo/mydm/blob/main/docs/LISTENING-PORTS.md))
- **Containers updated to approved images**: on a device's **Containers**, **Manage…** puts a Docker or
  Podman container into a policy. Approved versions of its tracked image then replace it with its
  name, volumes, networks, ports and environment kept, and the old container comes back when the new
  one doesn't stay healthy. Works for Compose, systemd units and plain containers, also offline: the
  device gets the image from MyDM. Needs this release's agent.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/CONTAINER-HOSTS.md#updating-containers))
- **Newer container images:** a device's page shows which containers of Docker, Podman and other engines
  have a newer image, and **Track** follows an image from there.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/CONTAINER-HOSTS.md#which-containers-have-a-newer-image))
- **Enrolling a computer again keeps track of what MyDM put on it** (fix). After `mydm-agent enroll
  --reenroll`, certificates, blocks and apps from the earlier enrollment are taken out again when a policy
  no longer wants them, and when the computer leaves MyDM. Before, they stayed for good.

**App Store and the MyDM window on devices**

- **Whole descriptions.** Click an app to see its details: the whole description, publisher, category,
  version and website. Apps your organization installs by itself now have them too. This needs the new
  agent, but no new version of your policies.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/APP-STORE.md#what-users-see))
- **Installs say what they do.** The App Store and the notification now say whether an app is being
  downloaded or installed, and what it waits for ("Downloaded. Waiting for Git to finish"). An open App
  Store also notices by itself, within seconds, when an app is installed that was asked for elsewhere or
  that your organization requires.
- **Refresh and Sync show what they do.** Refresh in the App Store asks MyDM to look for changes instead
  of only drawing the list again. The button is busy while it runs, and a line says how it ended:
  "Checked just now. Nothing new", the number of changes, or why it failed. The tray shows the same in
  one notification.
- **"No category"** lists the apps without a category, so the numbers add up.
- **Required apps show their own icons** in the MyDM window's settings, and Android's App Store no longer
  shows package names under the apps (fixes).

**Security and sign-in**

- **Windows refuses what a revoked certificate authority signed:** a CA revoked as compromised is put in
  Windows' untrusted certificates on every device, once no policy uses a file it signed.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/WEB-ADMIN.md#blocking-a-revoked-ca))
- **RSA 4096 code signing beside ECDSA:** with an RSA code-signing CA, uploaded programs get RSA
  signatures, and Windows devices can stop trusting either kind.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/WEB-ADMIN.md#rsa-and-ecdsa-signatures))
- **Revoking a code-signing CA as compromised** also takes away the trust in the certificates it issued
  (fix).
- **Sign in the browser with keys made on the command line:** `mydmctl keytool kit-make` makes a
  recovery kit from key files, so the console can sign new certificate authorities on such servers
  too. A kit that doesn't fit now says which server it was made for.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/WEB-ADMIN.md#certificate-authorities))
- **The emergency account is just a password:** choose it yourself or let the console make one, save it as a
  file, and sign in with **Use the emergency password**, without a username.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/WEB-ADMIN.md#the-emergency-account-owner))
- **Confirming that it's you** shows only the ways your account has, and sets up an authenticator app there if
  it has none.

**Server**

- **A slow server isn't reported as down** (fix): the console shows that it is loading, waits, and keeps what
  you typed. Requests wait for a busy server instead of being refused.
- **The download service needs less memory** (fix): it kept the package lists of all feeds, about 1.2 GB with
  the default ones. Now it keeps only those of feeds with a tracked app.
- **The console's port and the plain download port** can stay on the server itself, for servers behind a
  reverse proxy.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/PORTS.md#keep-the-plain-http-ports-to-the-server-itself))

**Console and command line**

- **The console stays where you were when you refresh:** the page of a list, the tab, filters, searches
  and the part of a policy. ([guide](https://github.com/yplo/mydm/blob/main/docs/WEB-ADMIN.md#pages))
- **One card for a policy's device groups:** "Every device group" is a choice in its list, with version,
  priority and exceptions in the same card; the user groups card says why a policy can't go to them.
- **Copy buttons** beside names, serial numbers, addresses, IDs and passwords that are shown.
- **`mydmctl devices container-images`** lists a device's containers and their updates.

## 26.12.29

MyDM can erase Windows and Linux computers, install Windows app packages (MSIX), and connect network drives
and shortcuts. It can release new agent versions by itself if you allow it, put a policy on every device
group, and ask a second admin before keys and roles change. Apps in the catalog are recognised more reliably
and get sharp icons.

Upgrading from 26.12.28 runs by itself, with 18 database migrations. Make new install commands under
**Enrollment**: commands copied before stop working once the server offers the new agent packages, as after
every agent update. Two things work differently from the start: a new version of a Windows app whose signer
changed waits for you, and well-known apps show an icon that comes with MyDM. The details are in
[`docs/UPGRADING.md`](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#261229).

**If scripts use the API or `mydmctl`:** the revision of a device group's policies is now a large number
that follows the clock, and a wipe of a computer that can't be erased is refused with the reason instead of
being queued.

**Many devices can enroll at the same moment** (fix of a known problem of 26.12.28): they no longer block
each other. In a test, 500 simulated devices enrolled in 15 seconds.

**Known problem:** when a very large fleet loses the server and comes back at once, some devices take long
to reconnect. In a test with 20,000 simulated devices on a server with 2 processors, 430 weren't back after
45 minutes.

**Not tested yet:** driver cleanup on real hardware and on Windows 10, telling machines their boot loader
(proxyDHCP) on a real network, downloading update files from Microsoft's servers, and this release's agent
on a FreeBSD computer. Its packages may be built with the files of FreeBSD 14.4 instead of 14.0 when the
older ones can't be downloaded; the build checks that the agent needs nothing 14.0 lacks.

**Devices**

- **Erase Windows and Linux computers:** **Wipe** now works on Windows 10 and 11 (except Home) through
  Windows' own reset, and on Linux computers that start with GRUB by reinstalling them (not with Debian
  yet). The internal drives are overwritten once. It isn't a certified erasure.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/REPLACE-AND-RESET.md))
- **A reinstall can start the computer from the network by itself,** at once or at its next restart, on UEFI
  computers with Windows or Linux.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/NETBOOT.md#starting-from-the-network-by-itself))
- **MyDM can tell machines which boot loader to fetch** (proxyDHCP, off), for routers that can name only one
  boot file or none.
- **New agent versions can be released automatically** (off): you allow the publisher's key once with your
  offline trust root, and new versions no longer wait for your signature.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/UPDATES.md#release-new-versions-automatically))

**Windows**

- **Windows app packages (MSIX):** signed MSIX and APPX packages from winget or your own upload install on
  Windows 10 version 1809 and later.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/APP-STORE.md#windows-app-packages-msix))
- **Network drives and shortcuts:** two new settings connect shared folders to drive letters and put
  shortcuts on the desktop and in the Start menu.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/WINDOWS-LINUX.md#network-drives-and-shortcuts))
- **Driver cleanup:** a device's page shows which driver packages the PC no longer needs, and removes them
  there or by policy.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/DRIVER-UPDATES.md#remove-drivers-a-pc-no-longer-needs))
- **Windows updates:** MyDM can download the files of approved updates, and policies can follow the newest
  update catalog by themselves (both off).
- **The MyDM tray icon comes back by itself** after Explorer or the Linux panel crashed, or after the tray
  was ended.
- **The MyDM window's content is centred** in wide windows and no longer moves sideways (fix).
- **Sharp app icons on enlarged displays** (fix) in the App Store and the MyDM window.
- **Flat MyDM pictures at the Windows 10 and 11 sign-in,** like the MyDM icon.

**Apps**

- **Apps from the catalog work without setting their name by hand:** Windows devices learn under which name
  and version an EXE installer lists its app, instead of reporting "not detected" or a wrong version. An
  installer that does nothing runs once a day, not in every round. The app's page and **Add to policy** show
  whether it has installed on your devices, or why not.
- **Firefox, Thunderbird and similar winget apps no longer fail with "not detected"** (fix).
- **Sharp icons for well-known apps** such as GIMP, 7-Zip and VLC come with MyDM, for apps whose own icon is
  small, missing or on a solid background. **Sharp icons from MyDM** under **Settings → App icons** turns
  them off.
- **Unapproved apps in the App Stores,** and on Android apps that aren't installed yet, show their icon.
- **Descriptions and release notes:** an app without a description takes the one of the same app from
  another feed, and **Show release notes** on a tracked app's page lists what the newest versions changed.
- **Your own application templates:** make one from scratch or from tracked apps, and export or import it.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/APP-STORE.md#your-own-templates))
- **Installers from an address:** give the https address of an installer, and MyDM downloads it.
- **Leave copies installed by hand alone:** a new choice for apps that a policy installs or upgrades.
- **Updates wait when the signer changes:** a new version signed by another company, or no longer signed,
  goes to **Needs review**.
- **Alpine apps bring the packages they need,** as apt and dnf apps already do.

**Policies and people**

- **A policy on every device group** at once, also groups made later, with exceptions.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/WEB-ADMIN.md#a-policy-on-every-device-group))
- **Effective policy** says which user groups change what devices should hold.
- **Groups checked every day at Microsoft Entra ID** (off), so that leaving a group counts within a day.
- **A script taken out of a policy no longer runs later** (fix).
- **Deleting a person** with sign-in factors no longer fails (fix).

**Security and sign-in**

- **A second admin** can be required for key operations, and for roles and accounts (both off).
  ([keys](https://github.com/yplo/mydm/blob/main/docs/WEB-ADMIN.md#a-second-admin-for-key-operations),
  [roles](https://github.com/yplo/mydm/blob/main/docs/WEB-ADMIN.md#a-second-admin-for-roles-and-accounts))
- **Replacing keys takes less work:** the server signs stored policies again when a signing key changes, and
  moves everything to a new key-encryption key. The console reminds you when a key in the server's
  environment is old, and shows the state of the server's own certificates.
- **Single sign-on:** a certificate instead of the client secret, encrypted SAML assertions, and `mydmctl
  login --sso` through the console.
- **The server starts without an admin token** once an Owner can sign in.
- **A server restored from a backup** is followed by its devices.
- **The agent index can carry a second, quantum-safe signature** (ML-DSA).

**Console and command line**

- **Settings stay in sight** beside the section list in narrow windows (fix).
- **Group names are links** to the group in the policy card and other lists.
- **`mydmctl --version` shows the release** (fix): it always said `0.1.0`.

## 26.12.28

The App Store on devices has a history of what was installed, updated and removed, lists the computer's
Windows updates, and finishes installations that need a restart. GNOME, KDE and Xfce get real Linux apps.
MyDM can remove more Windows programs, antivirus trials included.

Upgrading from 26.12.27 runs by itself, with one database migration. Make new install commands under
**Enrollment**: commands copied before stop working once the server offers the new agent packages, as
after every agent update. If you sign agent releases yourself, sign the new Linux app packages with
them. The details are in
[`docs/UPGRADING.md`](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#261228).

**If you added an F-Droid app by hand** because the catalog refused it (a known problem of 26.12.27): it
doesn't move to new versions by itself. Publish the policy without that setting, add the app from the
catalog, and only then move the device groups to the newest version.

**Known problem:** when many devices enroll at the same moment with the same enrollment code, they block each
other, and most get an error after about 30 seconds. In a test, 75 of 500 simulated devices got through in
ten minutes. Older releases have this too. Until it is fixed, enroll about ten devices at a time, fewer
if you lowered `MDM_DB_CONNECTIONS`, and enroll a device that got the error again. Devices that are
enrolled already aren't affected.

**Known problem:** in a wide or maximized window on Windows 10 and 11, the MyDM window's content isn't
centred, and it moves sideways when you change the view.

**Known problem:** app icons in the App Store and the MyDM window look blurred on Windows displays scaled
above 100 %.

**Not tested yet:** removing a real McAfee trial, the history in the older App Store window on real
Windows 7 and 8 computers, and this release's agent on a FreeBSD computer. Its packages may be built with
the files of FreeBSD 14.4 instead of 14.0, whose download server was down; the build checks that the agent
needs nothing 14.0 lacks.

**App Store on devices**

- **History:** the App Store on Windows, Linux and Android lists what was installed, updated and removed
  on the device in the last year. It starts with the agent's update and stays on the device.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/APP-STORE.md#history))
- **Apps that need a restart are finished after it:** the App Store shows that the app waits and offers
  **Restart now**. The new policy setting **App installs at startup and their restarts** can restart by
  itself after a warning, and on Windows install missing required apps and Windows updates before anyone
  signs in. Without that setting no computer restarts by itself.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/APP-STORE.md#apps-that-need-a-restart))
- **Windows updates are listed** below the apps: those that wait, are being installed or failed, and the
  latest installed ones. The list is for information only.
- **Clearer reasons when an install fails,** in the person's language, also while the next try waits.
- **Choose how apps are shown** on Windows: large icons, tiles, a list or details.
- **Icons for drivers, firmware** and three more kinds of apps, in every icon set.
- **Install starts within seconds** (fix): an app asked for within ten seconds of a refresh or of another
  app could wait up to five minutes.

**Windows**

- **More programs can be removed:** a policy can give the switches for an uninstaller that asks questions.
  Antivirus trials that refuse a silent removal are offered to the person at the PC, with a policy
  template for them and McAfee's own removal tool.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/ANTIVIRUS.md#remove-a-trial-that-came-with-the-pc))
- **Apps installed for one person instead of everyone** are recognized. An app a policy installs for all
  users is then installed for everyone, also with policies you already have.
- **MyDM in the Start menu opens the new window,** as the tray icon does (fix).
- **Windows 7 devices no longer get stuck after enrolling** (fix): on some computers with a real graphics
  driver the agent stopped in its first round until the next restart.

**Linux**

- **Apps for GNOME, KDE and Xfce:** the App Store and the MyDM window are now apps of the desktop. Devices
  with the tray get the one that fits by themselves; KDE needs Plasma 6, and other desktops keep the pages.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/WINDOWS-LINUX.md#apps-for-gnome-kde-and-xfce))

**Server and console**

- **F-Droid and Google Play apps can be added to a policy from the catalog again** (fix). Both were known
  problems of 26.12.27.
- **Installed apps are a view of the catalog:** **Apps → Catalog → On devices** replaces **Apps →
  Installed**. An app's version opens the devices that have it, and **Track** and **Link to package** are
  in a device's software list too.
- **More Linux apps show their icon,** also packages that only bring an old picture format.

## 26.12.27

The web admin no longer stops for up to 30 seconds when you open a policy. The App Store on devices
lists every app of a policy, policies show the apps that still wait for approval, and several apps can
be managed at once. Helm apps on Linux clusters can be updated, and apps show sharper icons.

**If you run 26.12.26:** upgrade soon if you have about nine device groups or more. In that release,
opening a policy or changing its apps could stop the web admin for up to 30 seconds, and a change made
in that moment wasn't saved. Devices weren't affected.

Upgrading from 26.12.26 runs by itself, with two database migrations. Afterwards the server reads the
packages of all apps once more for larger icons, and publishes new versions of assigned policies with
nothing but the icons changed; turn off **Send new icons to devices** under **Settings → App icons** to
keep publishing by hand only. Make new install commands under **Enrollment**: commands copied before
stop working once the server offers the new agent packages, as after every agent update. The details
are in [`docs/UPGRADING.md`](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#261227).

**If you use the host updater** (`mdm-host-update.sh`), put this release's script on the container host
before you approve the update. The old one didn't notice a failed database backup: it went on with the
upgrade and reported "done" with an empty or half-finished file. The upgrade notes show how to check the
backups you have.

**Known problem:** an app tracked from F-Droid can't be added to a policy from the catalog; the console
shows an error. This isn't new in this release. Until it is fixed, add the setting **Managed app
(Android)** to the policy, choose what **Install** should do, and fill in the package name and, under
**Package details**, the version code, the APK SHA-256 and the signer SHA-256. All four are in the
version's policy value on the app's page, once the version is approved (`packageName`, `versionCode`,
`sha256`, `signingCertSha256`). If there is no signer in it, leave that field empty. An app added this
way doesn't move to new versions by itself: when you approve one, change the version code and the
SHA-256 together. With only the SHA-256 changed, phones that have the app keep the old version.

**Known problem:** a Google Play app can't be added to a policy from the catalog either: it is refused with
"the app has no uploaded version". This isn't new in this release. Until it is fixed, add the setting
**App from Google Play (Android)** to the policy, fill in the package name (as in the app's Google Play
address) and choose what **Install** should do.

**Server and console**

- **The web admin no longer stops for up to 30 seconds** with "The server isn't working properly".
  Opening a policy or changing its apps on a server with about nine device groups could use up the
  web admin's database connections. This fault came with 26.12.26; devices were not affected.
- **Several apps at once:** tick apps in the catalog to add them to a policy, remove them, set how new
  versions are approved, or deploy the newest versions urgently. **Catalog** and **Updates** are one
  page now, and an app's page starts with its settings and names the devices of each version.
- **A policy shows its pending apps at once:** an app is listed as soon as you add it, with what it waits
  for and when its quarantine ends. Devices still get only approved versions.
- **Apps follow the server's approval setting** unless they have a rule of their own. Apps you already
  have keep the rule they have; one step under **Settings → App updates** lets them follow the setting.
- **Unpublished removals are shown:** a policy and the catalog say when an app was taken out but the draft
  isn't published yet. A version MyDM publishes by itself no longer makes your draft outdated.
- **Helm apps updated with their settings kept:** Helm chart repositories are a new kind of app feed, and
  Helm apps you installed yourself on a Linux cluster can be updated from a policy.
  ([guide](https://github.com/yplo/mydm/blob/main/docs/CONTAINER-HOSTS.md#updating-helm-apps-you-installed-yourself))
- **Each app once in the catalog:** an app tracked from winget and Chocolatey is one entry, with its
  packages and versions inside, also when the feeds name different makers. Rows are shorter:
  **Add to policy**, and a menu with **Block** and **Untrack**.
- **Sharp app icons:** icons are taken from packages in every size up to 512 pixels, kept in the
  database and refreshed every 30 days, and new ones reach the App Stores by themselves. Packages
  are read in the background; those over 256 MB wait until the server is quiet, and **Apps** shows
  which wait and why. Installers of any size get their name and version read.
- **Deleting a person works again** when they have signed in to web apps, or have or had a second sign-in
  factor or a hardware token. It failed with an internal error. Factors still in use must be reset first.
- **The host updater stops when the database backup fails,** before it changes anything.
- **Pick from a list instead of typing:** fields that take the name of a device group, a device, an
  account, an app or a time zone offer a list with a search box.
- **Fix it opens the right place:** each check under **After the upgrade** that needs attention leads
  to the section that solves it, or shows the steps where only you can do it.
- **Diagrams of how things work:** an info icon beside a page's title shows the page's process, which
  steps you can do and which roles can do the others. Every console account can now read which roles
  exist and what each allows, so keep confidential words out of a custom role's name.
- **Add to policy compares its choices** in a table: what each does when the app is missing, older, newer
  or removed by someone.
- **CA certificates are checked** before a policy makes devices trust them: one that isn't a CA's, or
  that isn't self-signed in the trusted root store, is refused.

**App Store on devices**

- **Every app of a policy is listed,** also those that install by themselves: as **Installed by your
  organization** or **Waiting to be installed**, on Windows, Linux and Android.

**Windows**

- **MSI apps from feeds install for all users.** Some went into the system account's own profile, where
  nobody could open them, or stopped with error 1603. Policies already published stay as they are;
  the upgrade notes say how to repair an app that is affected.
- **Windows Update follows a changed update server** without a restart of the PC.

**Linux**

- **The App Store and the MyDM window open without a web browser** on desktops that have none. This was
  a known issue of 26.12.26.
- **Hyper-V guest services** start in the round that installs them, and on Ubuntu no longer bring a
  second kernel with them.

## 26.12.26

The App Store on Windows is no longer lost when the agent updates. Policies can follow a person to all
their devices, USB devices can be controlled on Windows and Linux, Linux PCs get firmware updates,
installed apps can be removed through a policy, zip files install as apps on Windows, and the MyDM
window and the App Store have a new look.

**If you run 26.12.24 or an earlier release on Windows PCs:** an agent update could delete the App
Store app, and **MyDM App Store** then opened in an older look, made for Windows 7 to 8.1. The
update to this release puts the missing files back by itself, and later updates keep them.

Upgrading from 26.12.24 runs by itself, with five database migrations. Afterwards, make new install
commands under **Enrollment**: commands copied before stop working once the server offers the new
agent packages, as after every agent update. On Linux and FreeBSD, kernel parameters that a policy no
longer names go back to their earlier values once the agent is updated. If a firewall limits the
staging service, let it reach the firmware service's addresses. The details are in
[`docs/UPGRADING.md`](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#261226).

**Server and console**

- **User groups:** policies follow a person to all their devices. Fill a group by hand or from your
  identity provider's groups.
- **USB control** for Windows and Linux: see which USB devices people plug in, allow or block them by
  kind, maker, model or serial number, make storage read-only, and approve requests from people. Start
  with the mode that only records. ([guide](https://github.com/yplo/mydm/blob/main/docs/USB-CONTROL.md))
- **Remove an installed app through a policy:** a new button in the lists of installed apps, and
  `mydmctl apps remove-installed`. MyDM's own agent can't be removed this way.
- **winget goes before Chocolatey** for apps you start to track; change the order under
  **Settings → App feeds**. Apps you track already stay with their feed.
- A device's page links to its device user and its group.
- **MSI or EXE:** choose which installer a winget app uses. The MSI stays the default.
- **A policy's apps in one list,** including those that wait for their first approved version and those
  that couldn't be added, with the reason.
- **CA certificates from a file:** import PEM, CRT, CER, DER, P12 and PFX files, also with a whole
  chain. The file is opened in the browser; its password and private key are never sent.
- **Shorter automatic device names,** such as *asus-z13*, with a text for what is unknown.
- **One DNS name:** install commands, enrollment links and error messages name only an address that is
  in DNS, for servers whose devices use `mydm-device.<console name>`.
- **Apps without an installer:** zip files and single programs from Chocolatey, winget or your own
  upload install on Windows PCs.
- New demo servers make a release key, so agent updates can be tried on them.

**Windows and Linux**

- **Firmware updates on Linux** for docks, disks, mainboards and other parts, approved per group on the
  **Driver updates** page. Tested on an emulated device only so far: try each update on a PC you can
  spare first.
- **Ask before updates and restarts:** people can choose the time, as on Android, where a policy turns
  it on.
- Kernel parameters go back to their earlier values when a policy stops naming them, also on FreeBSD.
- **New look for the MyDM window and the App Store** on Windows 10 (1809 and later) and 11: navigation
  on the left, light, dark and high contrast, and a new icon that follows the light or dark mode. On
  Windows 7 and 8 both windows share one header, with Aero glass on Windows 7.
- **A clearer MyDM window:** it shows the real names of apps and certificates, puts problems first with
  their reason, and lists apps as pending upgrade, required and available. It follows the language
  Windows is shown in.
- **Open App Store** button in the MyDM window, hidden where a policy turns the store off.
- The App Store no longer offers **Update** for an app that updated itself past the policy's version.
  On Windows 7 and 8, opening the store a second time from the tray shows the apps again.
- The Windows agent is smaller: the 64-bit installer went from 51.7 to 47.4 MB.
- **MyDM App Store** is in the applications menu on Linux desktops.
- **App control on Linux** can use eBPF, which checks programs in the kernel. With the automatic
  setting it is used where the kernel runs it, by default on the Red Hat family; elsewhere nothing
  changes.
- Blocking a driver package on Rocky Linux and other systems with dnf 4 says when dnf's versionlock
  plugin is missing, and automatic setup can install it.

**Android**

- The app store has an icon of its own, **MyDM Store**, in the launcher.

**Known issue**

- **Linux without a web browser:** the App Store and the MyDM window open in the web browser there. On a
  desktop that has none, nothing happens when you open them, also from the new applications menu entry.
  Install a browser until a later release fixes this. 26.12.24 has the same fault.

## 26.12.24

Policies can be built on templates and other policies, devices keep their way to MyDM open and
repair a broken connection themselves, people can ask to have a device removed, driver updates
reach Linux and FreeBSD, the audit log can go to a log server, and messages from IT show as normal
notifications.

Upgrading from 26.12.22 runs by itself, with thirteen database migrations. Look at three things before
you start: machines registered for a network install with a **Debian** profile now erase their disk
and install at their next network boot; a branch server that still runs `MDM_ROLE=edge` with a
database address no longer starts; and an approval for an older server version under **Updates**
should be cancelled if you use the host updater. A PostgreSQL server of your own that lists its
users by name must allow the new database logins. After the upgrade, every device group gets the new
built-in policy **MyDM connection**, and the nightly cleanup removes agent packages that newer
versions replaced. The details are in
[`docs/UPGRADING.md`](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#261224).

**Server and console**

- **Stacked policies:** build a policy from templates and other policies, with exceptions on top,
  a preview and a list of what depends on what. New **untrusted device** template for Windows,
  Linux, FreeBSD and Android.
- **MyDM connection**, a built-in policy on every group, keeps MyDM's own addresses open through
  any firewall your other policies set.
- **Removal requests:** where a policy allows it, a person asks to take a device out of
  management, and an admin approves or refuses.
- **Rename devices:** give a device a name of your own in MyDM, and on Windows, Linux and FreeBSD
  change the computer's host name with it.
- **Names by themselves:** new devices are named by the initials of their user and their model, such
  as *ML-Pixel-9*. This is on by default; change the template, turn it off, or name a group's devices
  differently with a policy.
- **Waiting devices:** prepare a device before you hand it out and enroll it with a short one-time
  code.
- **Company administrator and sign-in:** the default policies can carry a local administrator named
  after your organization and sign-in with a MyDM username. New servers are asked in the first-run
  wizard, existing ones in the upgrade wizard.
- **Log forwarding** sends the audit log to a syslog server or SIEM on your network.
- Replacing a device can need a second admin's approval (off by default).
- **CA certificates** are named after their common name: the policy editor shows name, expiry date and
  fingerprint instead of asking for a name. One setting, **Trusted CA certificates**, now covers
  Windows, Linux, FreeBSD and, when you tick it, Android.
- Network boot installs Debian, and machines can be registered from a CSV file.
- The app lists show the icons the installed apps really have, an app's page shows where most
  devices got it from and which differ, and **Apps → Games** lists installed games (off by default).
- Locations are drawn on a map without internet maps, the Storage panel says when the storage
  budget will be reached, a group's sync numbers open the devices they count, and halted rollouts
  are listed under **Apps → Updates**.
- **Searching app feeds** is much faster and shows how far each feed is; a slow feed no longer holds up
  the others. With 700,000 stored packages a search for "firefox" took 5.5 seconds and now takes less
  than a tenth of a second. The same app is recognised across winget, Chocolatey and your devices, by the key its
  installer leaves and its maker; where only name and version agree, MyDM asks you.
- The first-run wizard says whether the server reaches the internet.
- Each service signs in to the database with a login of its own that has only the rights it needs.
- Replaced agent packages are removed by the nightly cleanup, and approvals for a server version you
  have already passed are closed.
- The old branch server that needed the central database is gone.
- **Windows Update reaches MyDM behind a reverse proxy:** PCs that get their updates from MyDM were
  given a name only MyDM's agent can use. They now get the console's address, by themselves after the
  upgrade.
- The tray, the app stores and the Android app show the server name that is in DNS, not the devices'
  own name (`mydm-device.…`), which may have no record.
- Health checks that time out no longer leave zombie processes in the server container.

**Windows, Linux and FreeBSD**

- **Network troubleshooter:** an agent that can't reach MyDM for an hour finds out why, and relaxes
  MyDM's own settings step by step for at most two hours. People can start a check from the tray.
- **Driver updates for Linux and FreeBSD** from your package feeds, approved like Windows drivers.
- Messages from IT appear as normal notifications on Windows and Linux.
- The inventory lists every major container runtime and Kubernetes clusters, not only Docker and
  Podman.
- Agents report in full right after an update, so the console shows the new version at once, and
  reconnect as soon as the network changes.
- Eight policy templates for FreeBSD. FreeBSD 14 and later now enforce the password length and
  switch services that use another variable name.
- The organization's wallpaper also appears on KDE Plasma.

**Android**

- Required apps install in work profiles again, where Android answered "Blocked by work policy", and
  updates of apps MyDM installed no longer ask each time.
- Company-owned phones report their serial number.
- Kiosk home screen: wallpaper, grid, icon size and a bar about installs.
- Signing in to enroll a new work profile works on phones whose profile has no browser yet.
- Messages from IT have their own notification channel and pop up on screen.

**Known issue**

- Blocking a driver on Rocky Linux, and other systems with dnf, fails where dnf's versionlock plugin
  isn't installed. Install it there first: `dnf install python3-dnf-plugin-versionlock`. Installing,
  updating and rolling back drivers work without it.

## 26.12.22

Devices can show a notice, and fully managed phones lock, after a long time without contact;
driver updates follow the driver's date and leave drivers that didn't come from Windows alone; the
number of database connections can be limited; USB can be controlled on Android phones; the
Windows App Store works again for people who aren't administrators; and two app install fixes.

Upgrading from 26.12.21 runs by itself, with no database migration. Before you roll the new agent
out, look through your approved drivers: the date now decides which driver is newer, and drivers
from a maker's installer or the PC's factory image are no longer replaced. A Chocolatey app already
in a policy that keeps reinstalling can be fixed by hand now or waits for its next version; the
details are in
[`docs/UPGRADING.md`](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#261222).

**Server and console**

- New setting **Long time without contact** (`mdm.contact_loss@1`) for Windows, Linux, FreeBSD and
  Android: a notice to the person after a number of days without contact, and on fully managed
  phones a lock if you set one.
- New variable `MDM_DB_CONNECTIONS` limits how many PostgreSQL connections the container opens,
  divided among its services; staging gives way to the other services when the CPU is busy.
- Chocolatey packages that name their app with a wildcard or only by an "(Install)" title are
  now found after they install, instead of being installed again at every check.
- README's current status and TODO.md brought up to date.

**Android**

- New setting **USB** (`android.usb@1`): turn off USB file transfer, or all USB data, where
  Android and the phone allow it, and report USB devices and connections in a new inventory
  section `usb` (left out on personal phones).

**Windows, Linux and FreeBSD**

- Driver updates: the date decides which driver is newer, not the version number, and a working
  driver that came from the maker's installer, another program or the factory image is left alone.
- **Upgrade where installed** counts the newest copy when Windows lists an app twice (after a
  vendor moved from an EXE to an MSI installer), instead of reporting it failed and reinstalling.
- The Windows App Store reaches the agent again for people who don't run it as administrator.

## 26.12.21

Android phones get company Wi-Fi, compliance checks and a question before updates and restarts,
Linux services can be turned on, off or blocked, driver updates can be blocked, and the agent files
on the release page now cover every platform, with clearer names.

Upgrading from 26.12.19 runs by itself, with ten database migrations. Two of them read large
history tables once, so the first start can take longer on a big fleet, and one deletes old
timeline rows that only recorded free disk space or the order of network addresses. Nothing has to
be done by hand unless a PC's antivirus suite brings its own firewall (the firewall setting turns red
there), a script of yours downloads agent files from GitHub by name, or deletes
history rows by `ctid`; the details are in
[`docs/UPGRADING.md`](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#261221).

**Server and console**

- Driver updates can be blocked per device group, which also turns off Windows Update's own
  drivers there; an approved driver older than the one in use is no longer installed.
- **Apps → Updates** moves device groups still on an older app version to the newest approved one,
  all at once or the ticked ones.
- **Apps → Installed** lists Windows and Linux apps again, each with the tracked app or feed
  package it matches and a **Track** button.
- App icons: apps without an icon from their feed show the one inside their package, and small
  icons give way to a sharper one the server already has.
- A device whose certificate ended more than 180 days ago can be let back into its own record from
  **Needs attention**, instead of being enrolled as a new device (permission `device.reconnect`).
- Limits on how many devices download at once, for the server and per device group (off by
  default).
- PCs whose maker left a placeholder such as `Default string` as the serial number show the
  mainboard's serial number or the system UUID, and the device page shows the hardware's name.
- A device's timeline no longer fills with free disk space and reordered network addresses.
- History tables are split by month, so the nightly cleanup is fast on large fleets.
- Security fix: row-level security, the second check that keeps tenants apart, now applies on
  every database connection and is repaired after a restore.
- Unsaved changes are listed in a save bar that stays in sight; home page tiles with nothing to
  review are hidden; compliance by framework loads faster.
- Replace device: reused hardware takes the replaced device's primary user.
- **Certificate authorities** makes the next root CA and signs intermediates in the browser with the
  recovery kit, and shows and accepts CA files as PEM, CER, DER and P12.
- Fix: a PC whose Windows Installer refused a package no longer has every later report refused.

**Android**

- Ask before updates and restarts (`mdm.install_prompts@1`): people can postpone an app update or
  restart within limits you set.
- Company Wi-Fi with a certificate MyDM issues or a user name and password, and time settings
  (`android.time@1`).
- Compliance checks (`android.compliance_profile@1`), also in the CIS, NIST SP 800-53 and PCI DSS
  templates for Android.
- A phone that needs enrolling again says so, and app changes are reported within about two
  minutes.

**Windows, Linux and FreeBSD**

- Linux services, sockets, timers and paths on, off or blocked (`linux.systemd_unit@1`), reported
  in the inventory; new policies from the Linux CIS, NIST SP 800-53 and PCI DSS templates turn
  unneeded services off.
- Antivirus products other than Microsoft Defender are recognised by name, with expired and paused
  protection shown as such. On PCs whose suite brings its own firewall, `desktop.firewall@1` now
  fails and names the product, because Windows doesn't filter by MyDM's rules there.
- Windows, Linux and FreeBSD say **Re-enrollment needed** when the certificate ended more than 180
  days ago, and keep putting their settings back.
- The tray icon is on every device with a desktop; Linux desktops get `mydm-agent-desktop` with
  the update. On Windows 11 it stays in sight, and it comes back after a failed update.
- Safe apply now puts a setting back when the change itself cut the device off.
- The agent shows as "MyDM Device Management Agent".

**Release files**

- Every agent file name carries the platform and the processor
  (`mydm-agent-<version>-windows-x86_64.msi`, `-linux-aarch64.deb`, …). New on the release page:
  the agent for Windows 7 to 8.1, FreeBSD 14 on 32-bit x86 and the Android app. Servers and devices
  find packages by the signed index, so updates need nothing; scripts that download files by name
  need the new names.

## 26.12.19

New Windows computers can be enrolled again while the agent's installers are unsigned, the home
page shows what needs attention, and devices refuse a server authority whose key leaked.

Upgrading from 26.12.18 runs by itself, with one database migration. To enroll Windows computers,
an Owner turns on one setting, described first below; the details are in
[`docs/UPGRADING.md`](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#261219).

**Enrolling Windows computers**

- The Windows install command stopped with `agent MSI signature is not valid (NotSigned)`, because
  the release's MSIs carry no Authenticode signature. This release's MSIs are unsigned too. An
  Owner can now turn on **Allow an unsigned Windows agent** under **Settings → Devices → Enrollment
  and check-in** (off by default), then generate a new Windows command. The command still installs
  only a file whose SHA-256 the server wrote into it, and refuses a signature that is present but
  not valid.
- The console says so beforehand when a Windows command would stop, and the upgrade wizard checks
  it.

**Server and console**

- Needs attention on the home page: certificates and keys that end soon, approvals that wait, and
  commands that failed, with pages for failed commands and for password views to approve.
- Compliance over time: a daily summary per group, platform and profile, as a chart and a table.
  It starts empty after the upgrade.
- Numbers on the home page, the compliance pages and Security tools open the devices they count,
  and names of devices, groups, policies, apps, people and scripts are links where your role may
  open them. The device list can be filtered by group.
- App Store requests and password view requests show only the devices in your device groups.

**Agents**

- Windows, Linux and Android: a server certificate authority revoked because its key leaked is
  refused by its certificate and by its key.
- Linux and FreeBSD: files the agent writes for people can be read by them. GNOME now shows the
  wallpaper and lock screen and enforces the screen lock it already reported; people may have to
  sign out and in again. Scripts the agent runs now use umask 022.
- Windows: people can read the icons of web apps.
- Windows 7, 8 and 8.1: the tray starts again.
- FreeBSD: MyDM's root certificates are installed in the trust store.

## 26.12.18

The release planned as 26.12.17, with a signed Android app added. Of 26.12.17 only the server image
was published, without agents; use 26.12.18 instead.

Upgrading from 26.12.16 needs nothing by hand for most servers; the details are in
[`docs/UPGRADING.md`](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#261218).

**Server and console**

- The console opens on a home page: devices by platform and compliance, devices not seen for a
  while, and compliance profile rates.
- The root certificate authority can be replaced without losing a device, and the console shows
  when each authority and certificate ends and warns in time.
- Certificates MyDM issues carry the addresses of their issuer and revocation list, and the
  organization's name.
- Failing compliance rules across the whole fleet, with the devices behind each rule.
- Storage use per kind of content, and changed pass-through downloads in the console.
- Force an Android app's install now, from the console or `mydmctl`.
- Tracked apps get new versions again. In 26.12.16 they stopped with the error `pool timed out
  while waiting for an open connection`.
- Unsigned EXE and MSI uploads can be signed with a certificate from your own MyDM authority, and
  Windows devices trust it. It starts once you create the code-signing intermediate.
- New certificate authorities use stronger keys (ECDSA P-384), with an optional RSA 4096 chain for
  clients that need it. An authority can be withdrawn, and the server's own certificates last 47
  days and renew by themselves.
- MyDM's root certificates reach every Windows, Linux and Android device, in any group or none.
- An app's malware scan is repeated before automatic approval when the last one is old, and a feed
  that limits requests is checked again after the wait it asks for.
- The one-line enrollment commands install the newest agent right after a server update.
- Default agent policies are made without waiting for the first-run wizard.
- `mydmctl` commands for single sign-on and SAML; TortoiseGit and RabbitVCS in the development
  templates.

**Agents**

- Windows: MyDM and MyDM App Store have their icon in the Start menu again, and an MSI that
  registers no product (such as Firefox's) is no longer installed at every sync.
- Devices drop the policies of a group they are no longer in.
- Windows 7 and 8: the agent starts again. The agents of 26.12.15 and 26.12.16 don't start there.
- Android: the release has the agent app signed with MyDM's release key
  (`mydm-agent-26.12.18-offline-release.apk`).
- Android: kiosks with several apps get a new home screen, Android no longer asks which home app to
  use, location reports no longer come every minute, and downloads can be paused from the App Store,
  with a reminder before the pause ends.

## 26.12.16

The first full release since the baseline: server images, agent packages and the `-agents` image.
26.12.15 was published only as a server image, so this release also brings everything listed
under [26.12.15](https://github.com/yplo/mydm/blob/main/CHANGELOG.md#261215). Servers and devices
on 26.12.2 are reinstalled, not upgraded
([Baseline](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#baseline)).

**Server and console**

- Security fix: a device can download only the files that its own policies, commands and script
  runs name, or a current agent package. Before, a device that knew a file's hash could fetch
  another group's file.
- Serial console as an option in Linux network boot profiles, and guest tools as a way to add an
  app to a policy.
- Docker images carry an SBOM and a signature, and no build provenance.

**Agents**

- Virtual machines: the inventory shows whether a device is a virtual machine and on which host;
  new settings install the guest tools on Linux and Windows and turn on a serial console.
- TPM unlock of encrypted Linux drives: an interrupted rebuild of the start-up image is done
  again, and the packages it needs stay installed while it is in use.
- Windows: apps whose EXE installer only wraps an MSI can be removed again.

## 26.12.15

The **baseline release**. Its database starts from one baseline migration, and its agents and
packages carry only the `mydm-` names (`mydm-agent`, `mydm-tray`, `mydm-sync`, `MyDMAgent`,
`/var/lib/mydm`). Servers and devices on 26.12.2 are reinstalled, not upgraded
([Baseline](docs/UPGRADING.md#baseline)).

**Server and console**

- First-run wizard with a setup code, key setup in the browser (trust root and root CA made in the
  browser, recovery kit) and an upgrade wizard that shows these notes after an upgrade.
- A built-in default group and policy per platform (Windows, Linux, Android, FreeBSD) for
  devices enrolled without a group.
- Demo mode (`MDM_DEMO=1`) with sample users, groups, apps, kiosks and policies per region.
- Devices behind your own reverse proxy on port 443, and device addresses that need no DNS record.
- Remote staging machines (HTTPS or a carried folder for air-gapped sites), branch-site edges.
- Custom roles, an emergency Owner account, signing in as another console account, single sign-on
  with OpenID Connect and SAML 2.0 (Entra ID groups and app roles), and MyDM as an identity
  provider for web apps with silent sign-in on managed devices.
- Policy drafts, effective policy per device and group, compare and merge with "stricter wins",
  readiness checks and automatic setup of what settings need.
- Apps: catalog, feeds (Chocolatey, NuGet, winget, apt, yum/dnf, Alpine, F-Droid, FreeBSD pkg),
  application templates, dependencies and package sets, approval by install origin and install
  traces, apps that update themselves, quarantine and staged rollouts.
- Windows updates: built-in WSUS endpoint, catalog download by staging, shared approvals, driver
  updates from the Microsoft Update Catalog, or your own WSUS server.
- Compliance: CIS, Microsoft security baseline, NIST SP 800-53, PCI DSS and DISA STIG templates,
  compliance by framework and actions (notify, quarantine through RADIUS or NAC, lock, pause work
  apps).
- Inventory history, device locations and lost mode, replace device, storage budget, ingest queue
  and back-pressure for large fleets, encrypted backups with point-in-time restore.
- The console works at phone width, has a navigation tree, numbered pages, an API documentation
  page, and signs out after inactivity; the Enrollment page shows each system's one-liner with its
  own script hash.
- Admin command line `mydmctl` for everything in `/api/v1`.

**Agents**

- Windows and Linux on x86_64, aarch64 and i686, FreeBSD on x86_64 and aarch64, a separate agent
  for Windows 7, 8 and 8.1, and Yocto Project images.
- Full-screen App Store (WinUI 3 on Windows, web store elsewhere, Android), settings sync between
  a person's devices, temporary admin rights, offline unlock, unenroll and break-glass codes that
  don't trust the clock, signed server time.
- Credential vault, BitLocker recovery keys, disk encryption with a startup PIN, remote password
  reset, second factors and security keys at the OS sign-in, work accounts on the sign-in screen,
  Linux sign-in with directory accounts.
- App allow and block lists (App Control for Business, AppLocker, fanotify, Android), ransomware
  protection, service hardening, business hours for updates, install plans, download rules.
- Android work profiles for personal and company-owned phones, kiosk launcher, web app shortcuts,
  branding, location and lost mode.
- Container hosts (k3s, Helm charts, build tools) and runtimes (Visual C++, .NET).
