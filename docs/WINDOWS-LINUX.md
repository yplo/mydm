# Windows and Linux devices

**Status: the one-line install works end to end on Linux and Windows.** Tested on Ubuntu 24.04,
Rocky 9 and Windows 11 25H2: the script's and the package's SHA-256 are checked (and on Windows the
MSI's Authenticode signature), the service starts, the device enrolls with a certificate, policies
apply (password and lockout rules, screen lock, registry values on Windows; kernel parameters on
Linux), hand changes are put back, and enforcement continues offline.

<!-- toc:begin -->
**Contents**

- [Enrolling (one-line install)](#enrolling-one-line-install)
  - [When the Windows agent is not signed](#when-the-windows-agent-is-not-signed)
  - [Enrolling for the person who signs in](#enrolling-for-the-person-who-signs-in)
- [By system release](#by-system-release)
  - [Windows 10 and 11](#windows-10-and-11)
  - [Windows 7, 8 and 8.1](#windows-7-8-and-81)
  - [Ubuntu and Debian](#ubuntu-and-debian)
  - [Rocky, AlmaLinux, Red Hat, Fedora and openSUSE](#rocky-almalinux-red-hat-fedora-and-opensuse)
  - [Linux servers without a desktop](#linux-servers-without-a-desktop)
- [Older Windows versions](#older-windows-versions)
- [What users see: the MyDM tray icon](#what-users-see-the-mydm-tray-icon)
  - [Helpdesk details](#helpdesk-details)
  - [Desktops](#desktops)
  - [App store](#app-store)
  - [Temporary admin rights](#temporary-admin-rights)
- [Signing in with a MyDM account](#signing-in-with-a-mydm-account)
  - [Setting it up](#setting-it-up)
  - [What the person sees (Windows)](#what-the-person-sees-windows)
  - [Signing in with the organisation's account (QR code)](#signing-in-with-the-organisations-account-qr-code)
  - [Linux](#linux)
  - [Android](#android)
- [Second factors at the sign-in](#second-factors-at-the-sign-in)
- [Kiosks](#kiosks)
- [Branding images](#branding-images)
- [Virtual machines](#virtual-machines)
  - [Guest tools on Linux](#guest-tools-on-linux)
  - [Guest tools on Windows](#guest-tools-on-windows)
  - [Serial console](#serial-console)
- [Network drives and shortcuts](#network-drives-and-shortcuts)
- [Time from MyDM](#time-from-mydm)
- [Business hours and update timing](#business-hours-and-update-timing)
  - [Ask before updates and restarts](#ask-before-updates-and-restarts)
- [Managing](#managing)
  - [Messages from IT](#messages-from-it)
<!-- toc:end -->

## Enrolling (one-line install)

To install the OS and the agent together on an empty or broken machine, start it from the network
instead: [Installing and recovering PCs from the network](NETBOOT.md).

In the console open **Enrollment → Windows and Linux: one-line install** and click
**Generate commands**. You get a PowerShell command for Windows and a bash command for Linux, with
the token masked unless you tick **show token**.

![One-line install commands](images/console-enroll-oneliner.png)

Run the matching command as administrator (Windows) or root (Linux). What it does:

1. Downloads the bootstrap script from `/mdm/install.ps1` or `/mdm/install.sh` on your server and
   **checks its SHA-256** before running it (the hash is written into the command), so a changed
   script never runs.
2. The script detects the OS, distribution and architecture, downloads the matching agent package
   (MSI, .deb, .rpm or a static binary), **checks the package's SHA-256** against the list the
   server wrote into the script (and, on Windows, its Authenticode signature: see
   [When the Windows agent is not signed](#when-the-windows-agent-is-not-signed)), installs it and
   enrolls with the token.

Upload the agent packages first, under **Apps → Agent packages → Windows and Linux agent package**.
Uploading a new package changes the scripts, so install commands copied before stop working with a
hash mismatch; generate new ones.
3. The token is passed only as an argument, never in a URL, and only sent over TLS pinned to your
   root CA (`--ca-sha256`).

```mermaid
sequenceDiagram
  autonumber
  participant A as Admin (console)
  participant PC as PC (administrator or root)
  participant S as MyDM server
  A->>S: Generate commands (token, script SHA-256, root CA SHA-256)
  A-->>PC: Paste the command
  PC->>S: GET /mdm/install.ps1 or /mdm/install.sh
  PC->>PC: Check the script's SHA-256, else stop
  PC->>S: Download the agent package for this OS and processor
  PC->>PC: Check the package's SHA-256 (and Authenticode on Windows), install it
  PC->>S: Enroll with the token over TLS pinned to the root CA
  S-->>PC: Device certificate, trust roots, key manifest, offline secret
  PC->>S: First sync: signed policies for the device's group
```

Logs: `%ProgramData%\MyDM\enroll.log` on Windows, `/var/log/mydm/enroll.log` on Linux.

### When the Windows agent is not signed

`mydm: the agent MSI is not signed and this server does not allow that` (servers up to 26.12.18:
`agent MSI signature is not valid (NotSigned)`) means that the Windows agent package on your server
has no Authenticode signature. Releases can come without one. The console says so under
**Generate commands**, in place of the Windows command.

![The console says that the Windows agent is not signed](images/console-enroll-unsigned.png)

Either publish a signed agent package, or let the command install the unsigned one: as Owner, open
**Settings → Devices → Enrollment and check-in**, turn on **Allow an unsigned Windows agent**, save,
and generate a **new** command (older ones stop with `hash mismatch`). The script still checks that
the package is exactly the file your server names (its SHA-256), prints a warning and installs it.
Leave the setting off if your organization only runs software with a publisher's signature; Windows
policies such as App Control or AppLocker may refuse an unsigned package as well.

`signature is not valid` with another word in brackets, such as `HashMismatch` or `NotTrusted`, is
never let through by this setting: the package has a signature, but Windows doesn't accept it. Get
the package again, or make the computer trust its publisher.

### Enrolling for the person who signs in

When single sign-on is set up (**Settings → Single sign-on**, see [the web console guide](WEB-ADMIN.md#setting-up-single-sign-on-owner)),
a device can enroll for the person who signs in instead of for nobody. Run the agent with
`--signin`:

```
mydm-agent enroll --server https://mdm.example --token <token> --ca-sha256 <hash> --signin
```

The agent prints a web address, a code such as `K7QM-XR4D` and a QR code of the address. On a
desktop it also opens the page in the browser; on a server or a console without a browser, scan
the QR code with a phone (`--no-browser` never opens one). On the page:

1. Check that the device's name, system and code match the device in front of you.
2. **Continue with your organisation account** signs you in at your identity provider, with its
   own second factor and rules.
3. **Approve** (or **Deny**). Only the browser that signed in can answer.

The device then enrolls. The person becomes its device user (created on the **Device users** page
the first time, with their groups and app roles from the identity provider), and the device goes
into the token's device group as usual. The code is valid for 10 minutes; the device never gets
anything from the identity provider, only a one-time ticket that works for 2 minutes and only for
that device. The token still decides the organisation and group, and is used up only when the
device enrolls (a token for several devices can be shared, for example on a printed sheet). The
server needs `MDM_CONSOLE_URL` (or `MDM_PUBLIC_URL`) to build the page's address.

```mermaid
sequenceDiagram
  autonumber
  participant D as Device (mydm-agent)
  participant S as MyDM server
  participant P as Person (browser or phone)
  participant I as Identity provider
  D->>S: Sign-in request with the enrollment token
  S-->>D: Code, page address, poll key
  D-->>P: Shows address, code and QR code
  P->>S: Opens the page
  P->>I: Signs in
  I-->>S: ID token (stays on the server)
  P->>S: Approve
  D->>S: Poll
  S-->>D: One-time ticket and who signed in
  D->>S: Enroll with the ticket
  S-->>D: Device certificate and its device user
```

Android devices will get the same page in a browser tab later; until then they enroll with a token
as before.


## By system release

What differs between releases, with the place that explains it. The settings each release can run are in
[Operating systems](../OPERATING-SYSTEMS.md) and [Setting types](../SETTING-TYPES.md).

### Windows 10 and 11

- **Agent:** `mydm-agent-<version>-windows-<arch>.msi`, for x64, x86 and Arm64.
- **App Store:** the WinUI 3 app from Windows 10 1809 on, an older window before that ([App store](#app-store)).
- **Installs** show as notifications with Windows' progress bar ([Install progress](#install-progress)).
- **Only here:** Store app removal, pinned apps, driver updates, kiosk mode, the Ask IT tile in the
  administrator prompt, app allow and block lists, disk encryption with a startup PIN, and the firewall
  setting.
- **Lock screen picture:** set for each person when they sign in; Enterprise and Education also show it
  before anyone signs in ([Branding images](#branding-images)).

### Windows 7, 8 and 8.1

They need an agent build of their own, and some updates before the one-line install:
[Older Windows versions](#older-windows-versions). The App Store is a native window there, and
notifications are balloon tips.

### Ubuntu and Debian

- **Agent:** `.deb`; the tray comes as `mydm-agent-desktop`, which the install script adds on a desktop.
- **Tray:** Ubuntu's GNOME shows it at once. On Debian's GNOME, turn on the AppIndicator extension
  ([Desktops](#desktops)).
- **Apps:** only `.deb` packages are offered.
- **TPM unlock of the disk:** from Ubuntu 26.04 on, which starts with dracut. Ubuntu 24.04's start-up
  image can't do it.

### Rocky, AlmaLinux, Red Hat, Fedora and openSUSE

- **Agent:** `.rpm`; the tray package brings the AppIndicator extension where GNOME is installed.
- **Apps:** only `.rpm` packages are offered.
- **TPM unlock of the disk:** works with the system's own dracut.
- **Image-based systems** such as Bazzite get the static agent instead of a package: see
  [Network boot](NETBOOT.md).

### Linux servers without a desktop

The headless package alone: no tray, no App Store. Messages go to the text consoles.

## Older Windows versions

These older Windows get their own agent build (`mydm-agent-<version>-windows7-<arch>.msi`, 64-bit and
32-bit). Upload it under **Apps → Agent packages** like the other packages; the one-line install
picks it on builds 7601 to 9600. Before running the command, install on each PC:

- Windows 7 Service Pack 1 (Windows 8 needs the 8.1 update for WMF 5.1),
- **KB4474419** (SHA-2 code signing support) and a restart, so the signed MSI checks out,
- **WMF 5.1** (Windows PowerShell 5.1), which needs .NET Framework 4.5.2 or later. PowerShell 2.0,
  which Windows 7 ships with, can't run the one-line command.

The agent then works as on Windows 10 and 11 with these exceptions, which the device reports as
**unsupported** (never as failed, so they don't make it non-compliant): Store app removal, pinned
apps, driver updates, kiosk mode, the Ask IT tile, app allow and block lists, disk encryption with a startup PIN, and the firewall setting. The tray shows balloon tips
instead of toast notifications and can't set the lock screen picture. Admin password rotation uses
ADSI there instead of the LocalAccounts module. The MyDM sign-in tile works there too, and these Windows can be
installed over the network ([guide](NETBOOT.md#windows-7-8-and-81)).

In the policy editor, the **Add a setting** list marks settings some of your devices can't run
("2 devices can't run it"), a setting already in the policy shows which devices would report it
unsupported, and settings none of your reporting devices can run are hidden until you tick **Also
list settings none of my devices can run**. Devices with an agent from before this change don't
report what they can run and are never counted.

## What users see: the MyDM tray icon

Every device with a desktop gets the tray by default; people who are signed in see it a moment after
the install, without signing out ([details](../agent/README.md#tray-icon)). After the install, every user who signs in gets the MyDM icon in the notification area (Windows)
or the system tray (Linux desktops: KDE Plasma, Xfce, Cinnamon, MATE, Budgie, and GNOME with the
AppIndicator extension, which Ubuntu ships). Its colour shows the state at a glance: green with a
check when the device meets your policy, amber with "!" when a setting needs attention, blue while
it syncs, grey when the device isn't enrolled or the agent isn't running.

Windows puts a new notification icon behind the arrow until the person chooses to show it. The
MyDM tray shows its own icon once for each person (Windows 7 to 11); someone who hides it again
keeps that choice. To leave the icon where Windows puts it, turn off **Keep the MyDM icon visible
in the notification area** in `mdm.agent_ui@1`.

On Windows an agent update closes the tray for a moment, because Windows can't replace a running
program. The updated agent starts it again for everyone who is signed in, unless **MyDM Tray** is
switched off under Startup apps. Agents up to 26.12.19 left it closed until the next sign-in.

When Explorer or the Linux panel crashes or restarts, the icon comes back within half a minute. If the
tray itself stops, the agent starts it again after a minute or two, in that person's session and
without administrator rights. A tray that keeps stopping is tried five times, with longer waits, and
then left alone until the next sign-in. It stays closed for someone who chose **Hide until next
sign-in**, or who switched **MyDM Tray** off under Startup apps (on Linux, in the desktop's autostart
settings).

Clicking it opens a menu with the status, the last sync, a **Settings** list with each setting's
state, **Sync now** and **Device status…** (device ID, policy revision, agent version, and the
details of any setting that needs attention, to read out to the help desk). Users get a
notification when the device stops meeting policy.

**Sync now** and **Refresh** in the App Store both ask the device to look for changes. The button is
busy while it does, and a line beside it (from the tray: one notification) says what it is doing and
how it ended: "Checked just now. Nothing new", the number of changes, or why it failed, such as a
server that can't be reached. New apps are in the list at that moment; what is still being installed
shows on the app itself. The device looks at most once every 10 seconds. Where the policy hides
**Sync now**, Refresh only loads the list again and says that your organization turned it off.

A device that was out of contact for so long that its certificate expired more than 180 days ago
can't reconnect by itself. The icon then turns amber and says **Re-enrollment needed**, and a
notification tells the person when it happens and each time they sign in. `mydm-agent status` gives
the reason under `last error`. The agent keeps enforcing the settings it has, and an **Unenroll**
you send still reaches it. To bring the device back, send **Unenroll** and enroll it again, or run
a new install command with `--reenroll` at the end (`-Reenroll` on Windows).

**Device status…** and **About MyDM…** open the MyDM window, with tabs:

- **Status**: whether the device meets policy, the last sync (and its error), the server, device
  ID, policy revision and agent version, the helpdesk details, **Sync now**, and
  **Open App Store** unless the policy hides the store.
- **Settings**: each setting the policy applies and its state (left out when the policy hides
  the settings list). What needs attention comes first, with the reason where the policy shows
  details. Then the apps, each once: **pending upgrade** (with both versions, and whether the app
  is required), **required** and **available** in the App Store. The rest is grouped into updates,
  security, certificates, network, accounts and this device.
- **Settings sync**: shown where settings sync is offered. Whether it is on, locked on this device
  or not set up yet, the last sync, storage used, changes waiting for a decision, how many items
  of each kind are synced (Git logins, app settings, bookmarks…) and which apps the policy
  describes were found on this PC. Only names and counts, never a value.
- **About**: version, copyright, licence and the link to the source code.

On Windows 10 (1809 and later) and 11 the window has its pages on the left, like the App Store, and
follows Windows' light or dark mode. Windows 7 to 8.1 have an older window with the same tabs and
rows in the look of that Windows (Ctrl+Tab switches tabs). On GNOME, KDE Plasma and Xfce it is an
[app of that desktop](#apps-for-gnome-kde-and-xfce). On other Linux desktops the tray opens it as a
page in the browser, like the web App Store, or in a window of its own where no browser is installed
([Desktops](#desktops)).

On Windows 10 and 11 the apps on the **Settings** page have the App Store's **View** button: large
icons, tiles, a list or details. The choice is each person's own, and separate from the store's.

![The Settings sync tab on a Linux desktop without its own MyDM app (sample data)](images/linux-tray-info-sync.png)

![The MyDM tray menu on Windows 11](images/windows-11-tray-menu.png)

![The MyDM window's Status page on Windows 11 (sample data)](images/windows-11-mydm-status.png)

![The Settings page: what needs attention, then the apps (sample data)](images/windows-11-mydm-settings.png)

Where IT turned it on, the menu also shows **Signed in to work apps as …**, with **Open my work apps** and
**Sign out of work apps** ([guide](WEB-ADMIN.md#signing-in-silently-on-managed-devices)).

### Helpdesk details

Add the **Helpdesk details** setting (`mdm.helpdesk@1`) to show users how to reach you: a name,
phone number, email address, website (https only) and opening hours. Each one is off until you
fill it in. They appear under the helpdesk's name in the tray menu and in Device status; choosing
the email address or the website opens the mail app or the browser. Agents older than 0.3.2 report
the setting as unsupported and stay compliant, and keep showing `support_contact` from
`mdm.agent_ui@1`.

### Desktops

The tray menu is the same on every desktop: Windows, KDE Plasma, GNOME, Xfce and the others with a
tray area. On GNOME the icon needs the AppIndicator extension (Ubuntu turns it on; the .rpm installs
it where GNOME is installed, and the .deb suggests it). Without it the tray says once how to turn it
on, **MyDM App Store** in the applications menu (Start menu on Windows) opens the store, and **MyDM** there opens Device status on every
desktop. On GNOME, KDE Plasma and Xfce the MyDM window and the App Store are
[apps of that desktop](#apps-for-gnome-kde-and-xfce); elsewhere they open as pages in an app window of
the browser. On Cinnamon the menu opens with a right-click on the icon.

**Pages without a web browser** (for example Ubuntu with its Firefox snap removed) open in a window of
their own, drawn by the desktop's WebKitGTK. That needs `python3-gi` and `gir1.2-webkit2-4.1` on Debian
and Ubuntu, `python3-gobject` and `webkit2gtk4.1` on Fedora; the Ubuntu 26.04 desktop we checked had
them. Where they are missing too, Device status is a dialog with **Sync now** (kdialog on KDE, zenity on
GNOME and others), and the App Store says that it needs a browser.

![The App Store in its own window on Ubuntu 26.04 without a browser (sample data)](images/linux-store-own-window.png)

#### Apps for GNOME, KDE and Xfce

| Desktop | Package | Runs on |
| --- | --- | --- |
| GNOME | `mydm-agent-gnome` | libadwaita 1.2 or newer: Ubuntu 24.04, Debian 12, RHEL and Rocky Linux 9, openSUSE Tumbleweed and newer |
| KDE Plasma 6 | `mydm-agent-kde` | Kirigami for Qt 6: Ubuntu 26.04, Debian 13, Fedora 40, openSUSE Tumbleweed and newer |
| Xfce | `mydm-agent-xfce` | GTK 4.8 or newer: Ubuntu 24.04, Debian 12, RHEL and Rocky Linux 9, openSUSE Tumbleweed and newer |

Nothing to install by hand: the agent adds the package for each desktop it finds, for x86_64 and
aarch64, within an hour or two of its own installation or update. The distribution's package manager
brings the libraries the app needs from its own repositories. Where it can't, for example KDE on Ubuntu
24.04, the page stays and nothing else changes; the reason is in `/var/lib/mydm/update/update.log`.
`install.sh --desktop no` leaves the apps out together with the tray.

![The MyDM window on GNOME (sample data)](images/linux-gnome-mydm-status.png)

![The MyDM window on KDE Plasma (sample data)](images/linux-kde-mydm-status.png)

![The MyDM window's Settings page on KDE Plasma (sample data)](images/linux-kde-mydm-settings.png)

![The MyDM window on Xfce (sample data)](images/linux-xfce-mydm-status.png)

![The App Store on GNOME (sample data)](images/linux-gnome-app-store.png)

![The App Store on KDE Plasma (sample data)](images/linux-kde-app-store.png)

![The App Store on Xfce (sample data)](images/linux-xfce-app-store.png)

Each has the store's [**History**](APP-STORE.md#history) page and **Restart now** for an app that waits for a restart:

![The History page on GNOME (sample data)](images/linux-gnome-store-history.png)

The green hills in the pictures below are drawn by the console's image
generator; `desktop.branding@1` sets such a wallpaper on GNOME, Cinnamon and MATE, and on KDE Plasma at
the next sign-in. These pictures show sample data. The step-by-step pictures of Rocky Linux and Cinnamon
show the MyDM window as a page, as it opens where the desktop's own app isn't installed.

Ubuntu with GNOME (AppIndicator extension):

![The MyDM tray menu in the GNOME top bar, with helpdesk details](images/linux-gnome-tray-menu.png)

![The tray menu, Device status and Settings on Ubuntu GNOME, step by step](images/linux-gnome-tray.gif)

Rocky Linux with GNOME:

![The tray menu, Device status and Settings on Rocky Linux GNOME, step by step](images/linux-rocky-tray.gif)

KDE Plasma:

![The MyDM tray menu on KDE Plasma, with helpdesk details](images/linux-kde-tray-menu.png)

![The tray menu, Device status and Settings on KDE Plasma, step by step](images/linux-kde-tray.gif)

Xfce:

![The tray menu, Device status and Settings on Xfce, step by step](images/linux-xfce-tray.gif)

Cinnamon:

![The tray menu, Device status and Settings on Cinnamon, step by step](images/linux-cinnamon-tray.gif)

### App store

The tray menu has one entry for the store: **Open App Store** (also **MyDM App Store** in the Start
menu). It opens a full-screen store with every app you offer, installed or not, so the menu stays
short however many apps you offer. Apps reach the store through the **App store app** setting
(`desktop.store_app@1`). The quickest way to that setting is a tracked app from a feed: see
[From a feed to the app store, step by step](WEB-ADMIN.md#from-a-feed-to-the-app-store-step-by-step).

- **Search** finds any word of an app's name, publisher, description or category.
- **All, Installed, Available, Updates** narrow the list, each with how many apps it holds.
  **Available** has only apps the person can install; those the organization installs by itself are
  under **All** until they are there.
- **Categories** come from the setting's `category` (Office, Development, Utilities…). The store
  shows them only when apps have one.
- **View** (Windows) shows the apps as **Large icons**, **Tiles**, a **List** or **Details**, like File
  Explorer. The store remembers what each person picked. Every view says how an app stands
  (installed, update available, failed and why).
- The store shows one page at a time (48 apps) and the agent does the searching, so it stays quick
  with thousands of apps and works without a network connection.
- Icons and descriptions come from the app catalogue: an app tracked from a feed brings its own,
  and the server adds them when you publish the policy.

Nothing is downloaded or installed until a user picks **Install**. Then the agent downloads the
package from the MDM, checks its hash and installs it silently, without admin rights for the user.
A progress bar shows in the store and in the desktop's notifications (see "Install progress"
below). An installed app shows **Installed** with its version; when you offer a newer version it
shows **Update**. If an install fails, the app says why and offers **Try again**. Apps built for
another processor are never listed. Apps you want on every device belong in an **Application**
setting instead. `show_app_store: false` in `mdm.agent_ui@1` hides the store and its menu entry.

![The App Store on Windows 11, with GIMP being installed (sample apps)](images/windows-11-store.png)

![The Installed page of the store](images/windows-11-store-installed.png)

Finding one by category or by what is installed:

![The store's categories and the Installed page, step by step](images/windows-11-store-browse.gif)

Installing one, step by step (sample apps):

![Pick an app, choose Install, and it is installed on Windows 11](images/windows-11-store-install.gif)

The same apps in each view of the **View** button:

![Large icons, tiles, list and details in the App Store on Windows 11](images/windows-11-store-views.gif)

**Which store opens.** On Windows 10 1809 and later the store is a WinUI 3 app installed with the
agent (`store\MyDM.Store.exe`). GNOME, KDE Plasma and Xfce have [an app of their
own](#apps-for-gnome-kde-and-xfce). On older Windows, and when the MSI was built without the WinUI 3
app, the tray opens a store window of its own. On other Linux desktops the tray serves the store as a
web page on a local address and opens it as an app window of Microsoft Edge or Chromium, in the
default browser, or, without a browser, in [a window of its own](#desktops). Only the browser or window the tray opened can use
that page: each opening carries a one-time address, and the page can only ask the agent for what
the store shows.

![The web store served by the tray on Ubuntu 24.04, with sample apps](images/linux-web-store.png)

Installing an app on Linux, step by step (Ubuntu GNOME; the icons follow the desktop in use):

![Open App Store, Install, and the app is installed on Ubuntu GNOME](images/linux-gnome-store-install.gif)

On KDE Plasma the install also shows as a job with a progress bar:

![Open App Store, Install, and the app is installed on KDE Plasma](images/linux-kde-store-install.gif)

On Xfce:

![Open App Store, Install, and the app is installed on Xfce](images/linux-xfce-store-install.gif)

On Cinnamon:

![Open App Store, Install, and the app is installed on Cinnamon](images/linux-cinnamon-store-install.gif)

Rocky Linux is offered only packages it can install (.rpm):

![Open App Store, Install, and the app is installed on Rocky Linux GNOME](images/linux-rocky-store-install.gif)

#### Unapproved apps

By default the store lists only the apps you approved and offered. Turn on **Let people list
unapproved apps** (`store_show_unapproved` in **Agent app on the device**, `mdm.agent_ui@1`) and the
store gets an **Unapproved apps** page (a **Show unapproved apps** switch in the web store, the
older Windows store and on Android). It searches the packages your feeds hold (Chocolatey
and winget for Windows, apt and rpm repositories for Linux, F-Droid for Android), for the device's platform only and
never anything on the blocklist. People can't install these; they pick **Request**, say why, and
the request waits in the console under **Apps → Catalog → App Store requests**.
**Approve** tracks the package, so its newest version goes through the usual quarantine and
approval before you offer it with **Add to a policy**; **Deny** sends a note the store shows. Every
open request for the same app is decided at once. Listing unapproved apps needs the connection to
the server; agents older than this store ignore the setting.

![Unapproved apps from the Chocolatey feed on Windows 7, one requested](images/windows-7-store-requested.png)

![The Unapproved apps page on Windows 11, with Audacity requested (sample apps)](images/windows-11-store-unapproved.png)

![App store requests in the console](images/console-store-requests.png)

#### Install progress

While an app installs, the user sees how far it got in the desktop's own notifications: what is
happening (starting, downloading with sizes such as "30.4 MB of 48.6 MB", checking the download,
installing) and a progress bar, updated about once a second without a sound after the
first alert. The bar fills during the download and only moves while the app installs. When several
apps are asked for, all are downloaded first and then installed one after another; an app that waits
says for what, such as "Downloaded. Waiting for Git to finish". The store says the same and shows the
same progress bar on the app. When the install ends the progress goes away and
a notice says the app is ready (or why it didn't install). An older agent that doesn't report
progress yet is still shown as installing, with a moving bar and no percent.

An app's state in the store follows the agent's install of it (`mdm-agent/src/appstore.rs`; the
phases are `InstallPhase` in `mdm_core::local`):

```mermaid
stateDiagram-v2
  direction LR
  [*] --> available: offered in a policy
  available --> installing: user picks Install
  state installing {
    direction LR
    [*] --> starting
    starting --> queued: something is in the way
    starting --> downloading
    queued --> downloading: its turn
    downloading --> verifying: SHA-256 check
    verifying --> ready
    ready --> running_installer: its turn
  }
  installing --> installed: installer succeeded
  installing --> failed: download, check or installer failed
  failed --> installing: user tries again
  installed --> update_available: policy offers a newer version
  update_available --> installing: user picks Update
```

| Desktop | How progress shows |
| --- | --- |
| Windows 10 and 11 | A notification with Windows' own progress bar, updated in place |
| KDE Plasma | A job in Plasma's progress view in the system tray, with details under the arrow |
| GNOME | A notification updated in place, with the percent in the text (GNOME draws no bar in notifications) |
| Xfce and others | A notification updated in place; servers that draw a bar from the `value` hint (dunst, Mako) show one |

![Windows 11: the install as a notification with Windows' progress bar](images/windows-11-install-progress.png)

![Windows 11: the same notification in the notification centre, updated in place](images/windows-11-install-progress-center.png)

![GNOME: the install starts with a banner](images/linux-gnome-install-progress.png)

![GNOME: the notification list while the app downloads](images/linux-gnome-install-progress-list.png)

![GNOME: the app is installed](images/linux-gnome-install-done.png)

![KDE Plasma: the install as a job with a progress bar](images/linux-kde-install-progress.png)

![KDE Plasma: job details with the download size](images/linux-kde-install-progress-details.png)

![KDE Plasma: the job finished and the app is installed](images/linux-kde-install-done.png)

![Xfce: the progress notification](images/linux-xfce-install-progress.png)

![The notification when an app from the store is installed (Xfce)](images/linux-xfce-install-done.png)

The tray runs as the user and needs no admin rights; it only reads the agent's status over a local
socket and can ask for a sync or for an app you offer (the store too), never change a setting or see a password. Control it with the
`mdm.agent_ui@1` setting: `show_sync_button` hides **Sync now**, `show_settings: off` hides the
settings list, and `support_contact` adds your help desk's phone number or address to the menu.
On a server without a desktop, `mydm-tray --print` (or `mydm-agent status`) shows the same in a
terminal.

### Temporary admin rights

When a policy has the **Temporary admin rights** setting (`desktop.temporary_admin@1`), the tray
menu offers **Request admin rights…**: pick how long and say why. Your IT department approves or
declines it in the console, and you get a notification either way. Accounts and groups your IT
department listed for automatic approval get the rights at once, even offline. A request nobody
answers closes after the time your IT department set (a day unless they changed it); the menu shows
until when it waits. While the rights last
the menu shows until when, with **Give admin rights back now**.

- **Windows:** your account joins the local Administrators group. Choose **Run as administrator**
  and enter your own password in the prompt, or sign out and in again.
- **Linux:** sudo works at once (the agent adds a sudo rule for your account). On desktops without
  zenity or kdialog, ask in a terminal. On Linux the menu lists the
  durations to pick from, then asks why.

```mermaid
sequenceDiagram
  autonumber
  actor U as User
  participant T as Tray
  participant AG as Agent
  participant S as MyDM server
  actor IT as IT (console)
  U->>T: Request admin rights (how long, why)
  T->>AG: Request over the local socket
  alt Account listed for automatic approval
    AG->>AG: Grant at once, even offline
  else Needs a decision
    AG->>S: Report the request (pending)
    IT->>S: Approve (or deny)
    S-->>AG: Signed grant_admin command
    AG->>AG: Add the account to Administrators or the sudo rule
  end
  AG->>S: Report granted
  AG-->>U: Notification, menu shows until when
  Note over AG: When the time is up, the user gives the rights back,<br/>or IT revokes them, the agent removes them
  AG->>S: Report removed
```

![Request admin rights in the GNOME tray menu: pick how long](images/linux-gnome-tray-admin-request.png)

![The KDE Plasma tray menu while admin rights last](images/linux-kde-tray-admin-granted.png)

**Waiting for an answer:** after you ask, MyDM waits up to a minute for your IT department. If
nobody answers in that time your request stays queued, and you get the rights by themselves (with a
notification) as soon as it is approved.

**Windows: Run as administrator (ask IT).** Right-click a program or installer and choose **Run as
administrator (ask IT)**. If you have admin rights already, Windows' own prompt opens it. Otherwise
MyDM asks how long and why, waits up to a minute, and opens it with Windows' prompt if IT approves;
if not, it opens by itself once your request is approved.

**Windows: Ask IT in the administrator prompt.** If your IT department turned it on, the Windows
prompt that asks for an administrator's password shows **Ask IT for admin rights** first. Say why
you need the rights, pick how long, and press Enter. If IT approves within a minute (or your
account is on the automatic list) the prompt closes and MyDM starts the program for you with admin
rights; you type no password. If nobody answers in that time the prompt closes and your request
stays queued: MyDM starts the program as soon as it is approved. While your rights last, the tile
starts any further program at once. To use an administrator's password instead, pick that account
in the prompt.

![The Windows administrator prompt with the Ask IT tile](images/windows-11-uac-ask-it.png)

![While the rights last, the tile starts the program at once](images/windows-11-uac-ask-it-granted.png)

**Linux: sudo on demand.** `mydm-agent admin sudo -- apt install htop` runs the command with sudo
straight away when you have the rights. Otherwise it asks, waits up to a minute, and runs it if IT
approves. If not, the command is queued with your request: IT sees it, and once approved it runs
once as root (its output is kept in `/var/log/mydm/` and shown to IT). Only programs that are part of
the system (owned by root) can be queued this way. If your IT department turned on **plain sudo
asks for rights**, typing `sudo <command>` does the same by itself; `sudo -i` and other options,
and scripts that call `/usr/bin/sudo` directly, behave as usual.

In a terminal: `mydm-agent admin status`, `mydm-agent admin request --minutes 30 --reason "install
the printer driver"`, `mydm-agent admin end`. Administrators see every request on the device with
`mydm-agent admin list`. The rights end by themselves when the time is up; programs you started as
administrator keep running until you close them.

## Signing in with a MyDM account

A device can be handed out without an account on it. The person who gets it signs in on the
sign-in screen with their **MyDM username and password**; the device checks them with MyDM,
**sets itself up completely** (every app installed, every setting applied), creates a local account
for them with the same password, and signs them in. The device is then assigned to that person
under **Device users**.

The MyDM sign-in is offered **only until the first account has been made** on the device. After
that the device shows its normal sign-in screen and the person signs in to their own account, also
with the server out of reach.

### Setting it up

1. On **Device users**, create the person (or import a CSV) and, under **Device sign-in password**,
   choose **Generate password** (shown once) or type one. With **Must change at first sign-in**
   (the default) it is a one-time password: the person picks their own at the first sign-in.

   ![The device user's sign-in password](images/console-device-user-signin-password.png)

2. Add **Sign in with a MyDM account** (`desktop.user_signin@1`) to the device group's policy:
   who may sign in (the assigned person, or anyone for shared PCs), standard or administrator
   account, and an optional prefix for the account name. On Android the setting is
   `android.user_signin@1`.

### What the person sees (Windows)

The sign-in screen shows a **Sign in with your work account** tile. Enter moves from the username to
the password.

![The work-account tile on the Windows sign-in screen](images/windows-11-signin-tile.png)

![Username and one-time password typed](images/windows-11-signin-typed.png)

A one-time password asks for a new password, twice:

![Choosing a new password](images/windows-11-signin-must-change.png)

The PC then installs its apps and applies its settings (this can take several minutes the first
time), creates the account and signs in:

![Windows signs the new account in](images/windows-11-signin-welcome.png)

From then on the tile is gone and the person's own account is on the sign-in screen:

![After the first account: Windows' own sign-in](images/windows-11-signin-after.png)

If the MyDM server can't be reached, the tile says so; the first sign-in needs the network:

![The server out of reach](images/windows-11-signin-offline.png)

Wrong passwords lock the person out for a while (on every device), and a device that tries many
names is slowed down; both limits are under **Settings → Device user sign-in**. Passwords are never
logged or kept by MyDM except as a one-way hash; the local account's password is the person's own.

**Changing the password later.** The person picks **Change password…** in the MyDM tray menu
(Windows: a dialog; Linux: zenity or kdialog) and types the current password and the new one twice.
MyDM checks the current password with the server, applies the password rules and lockout, and only
then gives the local account the new password, so the two never differ; with the server out of
reach nothing changes and the tray says so. On Android the status screen's **MyDM password** row does
the same. For any other account on the PC (one MyDM didn't make) the same menu entry opens the
system's own place to change it: **Settings → Accounts → Sign-in options** on Windows, the desktop's
user settings on Linux (GNOME or KDE), or a note to run `passwd`.

The tray asks the agent over its local socket (`change_password` in `agent/mdm-agent/src/local.rs`),
which names the account from the connection and hands it to `signin.rs` `change_password_of`; the
server's `POST /device/v1/user-password` decides:

```mermaid
sequenceDiagram
    actor U as Person
    participant T as MyDM tray
    participant A as Agent service
    participant S as MyDM server
    participant OS as Local account
    U->>T: Change password with current and new
    T->>A: change_password over the local socket
    A->>A: account from the connection, made by MyDM sign-in?
    alt not a MyDM account
        A-->>T: not_allowed
        T-->>U: opens the system's own settings
    else MyDM account
        A->>S: user-password with username, current, new
        alt wrong current password or locked
            S-->>A: bad_credentials or locked
            A-->>T: error, nothing changed
        else rules not met
            S-->>A: password_rejected with minimum length
            A-->>T: error, nothing changed
        else accepted
            S-->>A: ok, audited without the password
            A->>OS: new password on standard input
            A-->>T: password_changed
        end
    end
```

### Signing in with the organisation's account (QR code)

Where single sign-on is set up on the server (an identity provider under **Settings**, and the
console address in `MDM_CONSOLE_URL`), the Windows tile can also let people sign in with the
account they use everywhere else at work, without a MyDM password:

1. In **Sign in with a MyDM account**, turn on **Sign in with the work account (QR code)**. To
   offer only this, turn off **Sign in with a MyDM password**.
2. On the sign-in screen the tile shows a **QR code** and a short code such as `ABCD-EFGH`. The
   person scans the QR code with their phone (or opens the address under it on any other device),
   signs in at the organisation's identity provider, checks that the page shows the same code, and
   approves.

   ![The tile with its QR code and short code](images/signin-win-workaccount-qr.png)

3. Back at the PC, the tile greets them by name and asks for a password **for this PC** (twice).
   That password is only for the local account: it never goes to MyDM. The PC then sets itself up
   and creates the account as for a MyDM password, and the person becomes the device's user.

   ![Choosing the PC's password after the approval](images/signin-win-workaccount-password.png)

Like the MyDM password sign-in, this needs a device that enrolled with its certificate (the
one-line install does): the server refuses the ticket from a device without one.

**Sign in with a MyDM password instead** switches the tile back, and **Get a new code** starts
again once a code has expired (after a few minutes) or been turned down. From then on the person
signs in to their local account with the password they chose, also offline. The tray's
**Change password…** doesn't apply to these accounts; they change it as any local password.

The phone sees only MyDM's sign-in page and the identity provider. The PC never gets the identity
provider's tokens: the server hands the agent a one-time ticket (valid two minutes), the agent uses
it at once, and the approval waits in the agent's memory for at most ten minutes while the person
chooses the password. `agent/mdm-agent/src/work_account.rs` holds this; the server side is
`POST /device/v1/user-signin/ticket` (`mdm-device/src/user_signin.rs` `signin_with_ticket`).

```mermaid
sequenceDiagram
    participant T as Sign-in tile
    participant A as Agent (SYSTEM)
    participant S as MyDM server
    participant P as Phone
    T->>A: signin_request
    A->>S: POST /signin-requests (bind_user)
    S-->>A: code and address
    A-->>T: QR code and code
    P->>S: open /s/code and sign in at the identity provider
    P->>S: Approve
    T->>A: signin_poll (every few seconds)
    A->>S: GET /signin-requests/id
    S-->>A: approved, one-time ticket
    A->>S: POST /user-signin/ticket
    S-->>A: account name and person
    A-->>T: approved, choose a password
    T->>A: signin_complete with the password
    A->>A: full round, then the local account
    A-->>T: ok, sign in
```

Older agents and servers don't know the QR code sign-in: the tile then shows only the MyDM
password sign-in, and Linux sign-in screens always do.

### Linux

The same sign-in works on the Linux sign-in screen (GDM, LightDM, SDDM) and on the text console:
the setting adds the MyDM PAM module to those sign-ins only (never to SSH). Usernames of accounts
that were on the device already are left to the normal sign-in, and their passwords are never sent
to MyDM.

![Signing in at the Ubuntu console with a one-time password](images/linux-signin-console.png)

### Android

With `android.user_signin@1`, a newly enrolled phone or tablet shows only the sign-in screen
(lock task: no launcher, notifications or Settings) until the person signs in. It sets itself up
before letting them in, and the phone is then assigned to them.

![The Android sign-in screen](images/android-signin-screen.png)

![Choosing a new password on Android](images/android-signin-new-password.png)

## Second factors at the sign-in

With `desktop.signin_factor@1` a device asks for a second factor when people sign in: a code from
an authenticator app (time-based or counter-based), a touch of a security key, or a recovery code. The setting says who is
asked (all accounts, or listed groups), where (the sign-in screen, unlocking, remote desktop,
elevation, `sudo`) and whether it is `optional` or `required` (with a few days' grace to add one).
The device checks codes itself, so it works with the network cut off.

People add and remove their own factors from the tray: **Sign-in security…** appears in the menu
while the setting is on. It shows what the policy asks and the factors they hold, and offers:

- **Add an authenticator app**: they type their password, then scan the QR code (or type the key)
  with an app on their phone and type the code it shows. On Windows the window with the QR code is
  kept out of screenshots and screen sharing. With their first factor they get ten **recovery
  codes**, shown once: each lets them sign in once without the app.
- **Add a hardware token**: for a token IT assigned to them (see below), they type the serial
  number printed on it and their password, then press the token's button and type the code it shows.
- **Add a security key** (when the setting lists security keys): they type their password, plug in
  the key (only that one), and touch it when it blinks. If the setting asks for the key's PIN
  (**Security keys must check their PIN**, the default), the tray asks for it; a key without a PIN must get
  one first with its maker's tool, and a key too old to check a PIN (U2F only) can't be added then.
  Any FIDO2 or U2F key on USB works; one key can be added on every PC the person uses.
- **Remove** a factor: again with their password.

![Sign-in security in the tray on Windows 11: the factors held and what can be added](images/windows-11-factor-tray.png)

![Adding an authenticator app: the QR code, the key to type by hand, and the code field](images/windows-11-factor-qr.png)

Adding and removing need the MyDM server; checking codes at the sign-in doesn't. Five wrong
passwords or codes in a row lock for a minute, then longer, up to an hour.

On Windows the sign-in and unlock screens (and Remote Desktop sign-ins) ask for the code after
the password: the password tiles are Windows' own, shown through MyDM's credential provider,
which adds a **Verification code** field once the password is submitted and a link **I can't use
my authenticator app** for an unlock code from IT. After the password a note asks for the code
(choose **OK**); a wrong code says so and leaves the password in place. Windows Hello (PIN, face, fingerprint) and smart
cards are not asked for a second factor: they are strong sign-ins already, and stay available
while the setting's **Windows Hello and smart cards** option is **Allowed as they are** (the default). Set it to
**Hidden: password and second factor only** and MyDM hides those tiles, so people sign in with their password
and the code; it also turns off Windows' "require Windows Hello sign-in for Microsoft accounts",
which would hide the password tile. Windows can only hide them for everyone on the PC, so exempt
accounts lose them too. Setting it back, or dropping the setting, brings them back
and restores Windows' option as it was. If the agent isn't
running, password sign-ins are refused except for the built-in Administrator.

![Unlocking Windows 11: the Verification code field after the password](images/windows-11-factor-code.png)

![The agent stopped: the sign-in is refused](images/windows-11-factor-agent-down.png)

On Linux the setting adds the MyDM PAM module's factor check after the password to the PAM
services of the places it lists: the sign-in screens (GDM, LightDM, SDDM), the text console, screen
lockers, `sudo` and polkit for elevation, xrdp for remote desktop, and SSH only when listed. If the
agent isn't running, those sign-ins are refused except for `root`, so a recovery shell still
works. Removing the agent package takes the lines out again.

![Signing in on Ubuntu's text console: the password, then the code](images/linux-factor-console.png)

![The agent stopped: the console sign-in is refused](images/linux-factor-agent-down.png)

**Hardware tokens.** For people without a smartphone, IT imports the seed file that came with the
tokens (PSKC or CSV) under **Device users → Hardware tokens** (or `mydmctl signin-tokens import`;
check it first: **Check file**, `--dry-run`), assigns a token to a person by its serial number, and
hands it over. The person adds it in the tray as above. Tokens must make 6-digit HMAC-SHA1 codes
(time-based ones every 30 seconds), which nearly every OATH token does; others are listed with the
reason and left out. A token in use can't be taken back or retired until its factor is reset;
retiring a lost or returned token erases its seed.

**Security keys at the sign-in.** With a key added, people leave the code empty and press Enter
(on Windows after typing the key's PIN in the **Security key PIN** field; on Linux the screen asks
for the PIN first), then touch the key. A code from an app or token still works instead. The PC
checks the key itself, so this works offline too; the key's PIN goes only to the key, never to
MyDM's server or logs.

Someone who has lost their phone and their codes calls the helpdesk: the admin gives them an
offline unlock code for **Skip the sign-in factor** (signs in without the factor for 15 minutes, works offline; see
[Offline codes](OFFLINE-CODES.md)), or resets their factors on the device user's page in the
console ([Device users](WEB-ADMIN.md#device-users)), after which they add a new one.

![I can't use my authenticator app: the device ID and challenge to read to IT, and the unlock code field](images/windows-11-factor-unlock-code.png)

## Kiosks

`windows.kiosk@1` and `linux.kiosk@1` lock a PC to one app or a few, set in the policy with the
package to install first (`android.kiosk@1` does the same on Android). The device switches to kiosk
mode only once every app is installed. Ready-made policies are under **Policies → Start from a
template**: *Hardened kiosk with sign-in* and *Unattended kiosk with automatic sign-in* for Windows
and Linux, and *Hardened kiosk* for Android.

- **Windows** uses Assigned Access: no desktop, Explorer, Task Manager, Run box, command prompt or
  Settings. With automatic sign-in, Windows creates and signs in its own kiosk account, so there is
  no password for anyone to know.
- **Linux** runs the app alone in a full-screen `cage` session; text consoles, USB storage and SysRq
  are off.
- **Leaving the kiosk without a network:** on Windows, the **Admin unlock** tile on the sign-in
  screen (sign out of the kiosk with Ctrl+Alt+Del); on Linux, Ctrl+Alt+F6. Both show the device ID
  and a challenge; read them to IT, who make an **Exit kiosk** code under the device's **Offline
  unlock**. The kiosk pauses for the policy's time (30 minutes by default) and comes back by itself.
- **Leaving it remotely:** **Pause kiosk** on the device page (minutes; 0 ends a pause).

The full guide, with every field, the setup steps and troubleshooting, is [Kiosks](KIOSK.md).

![A Windows kiosk: Edge full screen, signed in by Windows' own kiosk account](images/windows-11-kiosk-edge.png)

![The Linux kiosk's offline unlock console on Ctrl+Alt+F6](images/linux-kiosk-unlock.png)

## Branding images

`desktop.branding@1` puts your organization's images on Windows and Linux PCs. Every part is
optional; leave one out and the PC keeps its own. Make the images in the console (see the web admin
guide, "Branding images") or upload your own.

| Part | Windows | Linux |
| --- | --- | --- |
| Desktop wallpaper | Desktop Wallpaper policy for every user (all editions), at the next sign-in or policy refresh; on Windows 7 a JPEG copy, since its policy shows PNG pictures as a black desktop | GNOME, Cinnamon and MATE (dconf); KDE Plasma at the next sign-in, set again at each sign-in when users can't change it (Plasma 5 always fills the screen; Plasma has no tile or span). When the setting goes, each person picks a wallpaper in Plasma again |
| Lock screen | Windows 10 and 11: each user's lock screen, set by the MyDM tray at sign-in on every edition; Enterprise and Education also show it before anyone signs in after a restart (device policy). Windows 8 and 8.1: Enterprise only (Pro keeps its own lock screen, the setting says so). Windows 7 has no lock screen: the picture becomes the sign-in screen's background (made a JPEG under 256 KB, with copies cut to 4:3, 5:4, 16:10 and upright screens so it isn't stretched there; a PC vendor's own background is left alone) | GNOME, Cinnamon and MATE lock screen, LightDM greeter, KDE lock screen. Recent GNOME blurs the wallpaper instead |
| Screensaver | The MyDM screensaver shows the image full screen after the idle time, optionally asking for the password | Not available: use the lock screen and `desktop.screen_lock@1` |
| Boot logo | Not possible: Windows shows the PC firmware's logo (reported as a note) | Plymouth splash with the logo, a background colour and the disk password prompt; the initramfs is rebuilt |
| About this PC | Logo, organization and support details under Settings → System → About | Not available |

**Users can't change them** (on by default) locks the wallpaper page, and on Enterprise and Education
the lock screen page; on Pro the tray puts the lock screen picture back within two minutes if a user
changes it. The images
are kept in `C:\Windows\Web\MyDM` or `/usr/share/mydm/branding`. Removing the setting puts back
the previous wallpaper policy, lock screen, screensaver, boot theme and OEM details.

The Linux boot logo needs Plymouth's graphical pieces (`plymouth-themes`, which desktop installs
have); where they are missing the agent leaves the boot screen alone and says so, and if the
initramfs ever fails to build with the logo it puts the previous theme back. The logo shows only
where the kernel command line has `splash` and no serial console (desktop installs; cloud images
send the console to `ttyS0`, which makes Plymouth show text);
servers and cloud images boot in text mode and the agent says so in the setting's state. It never
edits the boot loader.

![Windows desktop with a generated wallpaper](images/windows-11-branding-desktop.png)
![Windows lock screen](images/windows-11-branding-lockscreen.png)
![Linux boot logo with the disk password prompt](images/linux-branding-plymouth.png)

## Virtual machines

The device page shows under **Inventory → Virtual machine** whether a device is a physical computer, a virtual machine or a container, on which host it runs, and whether the host's guest tools are there ([design](design/virtual-machine-guests.md)). ESXi and Workstation look the same from inside and both show as VMware. Proxmox VE shows as KVM.

Guest tools let the host shut a machine down cleanly, see its addresses and take consistent backups. LXC and Docker containers need none.

### Guest tools on Linux

Add **Virtual machine guest tools (Linux)** (`linux.vm_guest_tools@1`) to a policy, or start from the template **Linux virtual machines: guest tools and serial console**. The agent installs the package that fits the host from the repositories the device already uses: the QEMU guest agent on Proxmox VE and KVM, Open VM Tools on VMware, the guest services on Hyper-V, the Guest Additions on VirtualBox (not on Red Hat systems, whose repositories don't have them). Physical computers are left alone, so the policy can go to mixed groups.

On Proxmox VE also turn on **Options → QEMU Guest Agent** for the machine, then shut it down and start it again. The setting says so while the option is off.

The guest agent also lets the host's administrators run commands in the machine. If you don't run the host yourself, choose **Report it only**.

### Guest tools on Windows

The tools are apps you track and approve like any other:

1. Under **Apps → Package browser** find **RedHat.VirtIO** on the winget feed for Proxmox VE and KVM (drivers and the QEMU guest agent), or **vmware-tools** on the Chocolatey feed for VMware, and add it. If a package waits for review because MyDM can't convert it, upload the vendor's MSI or EXE instead.
2. Approve a version.
3. Choose **Add to policy** and, under **On devices**, **Virtual machines only**. The policy then holds **Virtual machine guest tools (Windows)** (`windows.vm_guest_app@1`) with the host filled in.

Hyper-V needs nothing: Windows has its guest services built in.

### Serial console

Add **Serial console** (`desktop.serial_console@1`) to see the boot menu, the start messages and a sign-in prompt on a serial port, for example in Proxmox VE's **xterm.js** console or with `qm terminal <id>`.

1. In Proxmox VE choose the machine, then **Hardware → Add → Serial Port** with number 0. Shut the machine down and start it again; a restart from inside isn't enough.
2. Assign a policy with the setting. The sign-in prompt appears in the next round, the boot menu and the start messages from the next restart.
3. Open **Console → xterm.js** and press Enter.

| | What you get |
| --- | --- |
| Debian, Ubuntu, Red Hat, Rocky, Fedora, SUSE with GRUB | Boot menu, kernel messages, sign-in prompt |
| Other boot loaders, Bazzite and other image-based systems | The sign-in prompt only; the setting shows as unsupported |
| Windows | The boot menu and stop errors. A command line only where the optional feature **Windows.Desktop.EMS-SAC.Tools** (on Windows Server: Special Administration Console) is there |
| LXC containers | Nothing to do: Proxmox VE gives them a console |

Where the system drive is encrypted, the question for its passphrase stays on the screen unless you set **Main console** to the serial port. While BitLocker protects the Windows drive the agent leaves the boot configuration alone, since a change could make BitLocker ask for the recovery key. Physical computers are skipped unless you turn **Virtual machines only** off.

## Network drives and shortcuts

Two settings for Windows replace what a domain's Group Policy Preferences do. Add them to a policy like any other setting.

**Network drives** (`windows.mapped_drives@1`) connects shared folders to drive letters for everyone who signs in:

- For each drive give a letter (D to Z), the address (`\\files.example.com\team`, or a folder below the share) and, if you like, the name Explorer shows. Letters late in the alphabet are least likely to be in use.
- The MyDM tray connects the drives a few seconds after the person signs in, with the person's own Windows sign-in. MyDM never stores, asks for or sends a password. If the server needs another account, people save it once themselves under **Control Panel → Credential Manager → Windows Credentials**.
- A letter that a disk or the person's own network drive already uses is left alone; the setting then shows **Pending** and names the letter.
- A server that doesn't answer is tried again, at least every quarter of an hour. One that refuses the sign-in is tried once an hour at first, then less often, so nobody's account gets locked. The device stays compliant in both cases, and the setting's detail names the letters.
- **Keep connected** is on by default: a drive somebody disconnects comes back. Off, it is connected once per sign-in.
- When you remove a drive from the policy it is disconnected as soon as no file on it is open. Windows never remembers the drives, so they are gone at the latest when the person signs out.
- Programs started as administrator don't see the drives: Windows gives them a sign-in of their own.
- Windows signs in to the servers you name by itself, so name only servers you trust.

**Shortcuts** (`windows.shortcuts@1`) puts shortcuts on everyone's desktop, in the Start menu, or both:

| **Opens** | What happens |
| --- | --- |
| A program, file or folder on the PC, such as `C:\Program Files\App\app.exe` | The shortcut appears once it is there, for example when the app has been installed. A program can get arguments; everyone can read them, so never put a password there |
| A file or folder on a share, such as `\\files.example.com\team\Handbook.pdf` | Explorer opens it as the person. Give the share's address also when the share has a drive letter |
| A web address starting with `https://` | The default browser opens it. To give a web site its own window and taskbar icon, use a [web app](WEB-APPS.md) instead |

A shortcut that was changed or deleted is put back. One of the same name that MyDM didn't make is never replaced: the setting then shows **Failed**, and you choose another name. Removing the setting deletes only the shortcuts MyDM made.

Unenrolling a PC removes both. Older agents report the settings as unsupported, which counts as compliant.

## Time from MyDM

MyDM can be your network's time server, also where public time servers can't be reached. Turn it on
with `MDM_NTP_LISTEN` (for example `0.0.0.0:1123`, published as `123:1123/udp`; [ports](PORTS.md)). It
answers NTP from the server's own clock, so keep the host's clock in sync with a source you trust.

Then point devices at it, in one of two ways:

- **Time and time zone** (`desktop.time@1`): put MyDM's address in **Time servers**. Windows Time,
  chrony or systemd-timesyncd then ask MyDM.
- **Names that lead to MyDM** (`desktop.hosts_entries@1`): add the names the devices ask by
  themselves, such as `time.windows.com` (Windows) and `pool.ntp.org` or `ntp.ubuntu.com` (Linux), with
  **Leads to** left at `mydm`. The agent writes them into the hosts file with MyDM's current address,
  looks the address up every round and changes the entries only when it moves, so they behave like an
  alias. Hosts files can hold only addresses, not aliases (CNAME). While MyDM can't be looked up, the
  entries stay as they were; removing the setting takes them out, and nothing else in the file changes.

**Machines without the agent** (printers, cameras, door controllers) ask the network's DNS. Point the
same names at MyDM there: in your router's or DNS server's local records, add `time.windows.com`,
`pool.ntp.org` and the names your devices use, with MyDM's address. MyDM doesn't run a DNS server of its
own.

Android keeps its own network time; a badly wrong clock is corrected from MyDM's signed time
([wrong device clocks](../FEATURES.md#wrong-device-clocks)).

**Which clocks are wrong:** each Windows, Linux and FreeBSD agent reports how far its clock was from
MyDM's signed time and which time source it uses (a device's **Operating system** part). The home
page shows **Clock off by more than 5 minutes** when any are, and its number opens the device list
with exactly those devices (`#/devices?clock=off`). The 5 minutes are the setting **Clock off by more
than** (`devices.clock_off_secs`, Settings → Enrollment). An agent that doesn't report its clock, or
hasn't checked a signed time yet, counts as **Clock not reported**, never as wrong.

## Business hours and update timing

Add **Update schedule** (`mdm.update_schedule@1`) to a policy to choose when devices may install app, Windows, driver and agent updates and restart ([design](design/business-hours-and-activity-aware-updates.md)):

- **Business hours** (the MDM's quiet hours): days and times (device local time) when nothing selected installs or restarts. A window whose end is before its start runs past midnight.
- **Maintenance windows** (optional): updates install only inside them.
- **Hold while the user is busy**: keyboard or mouse used in the last minutes (10 by default), a full-screen app or presentation, the microphone or camera in use, running on battery. On Windows the tray reports what the signed-in user is doing; on Linux the agent reads the login sessions (idle time, and apps that keep the screen from blanking, such as video players and presentations).
- **Deferral limits**: an update held for 72 hours (24 hours for security updates and updates approved with no deferral) installs at the next round whatever the schedule says, so updates always land.
- **Restarts**: with **Restart when allowed** chosen, the agent restarts when updates need it, inside the schedule, with a warning (15 minutes by default), at most once a day. The device page's **Restart when allowed** action (`mydmctl devices reboot <id> --when-allowed`) does the same for one restart; plain **Restart** still restarts in a minute.

App installs a person asks for in the App Store and first installs are never held. Held items show as pending with the reason and when they go ahead at the latest, for example "held: business hours (ends in 2 h; goes ahead by … at the latest)". Agents older than this release report the setting unsupported and install as before.

### Ask before updates and restarts

With **Ask before updates and restarts** (`mdm.install_prompts@1`) for Windows or Linux, the MyDM tray icon asks before an update closes an app somebody may be using, and before a restart sent with **Restart when allowed** or started by the schedule above:

- **While the computer is in use**, a notification says which apps are ready to update, with **Install now** (or **Restart now**) and times to put it off: 1 hour, 4 hours, or tomorrow at 08:00. Windows 7, 8 and 8.1 show a window instead. As long as something waits, the MyDM menu has the same question with the same answers.
  ![The question on Windows 11: Install now, or Later with a time](images/windows-11-update-question.png)
- **When nobody has used the computer for 10 minutes**, app updates install quietly. A restart doesn't, because open work would be lost: it waits for an answer or the deadline as long as anybody is signed in, also behind a locked screen. With nobody signed in, it restarts when the schedule allows.
- **At the deadline** (default 72 hours after the first question) a countdown of 15 minutes shows the time left, then it happens.
- **When somebody else is signed in too**, **Restart now** says so and asks once more.
- **A laptop with a low battery** restarts once it is charging or has the level you set (default 30%).

Closing the notification is no answer: it comes back after 4 hours and when the countdown begins. Nothing new is asked during a presentation, a full-screen program or a call. Any signed-in person may answer for the computer, and the device's timeline shows who did.

First installs, apps installed from the App Store, apps marked **Critical**, **Force now**, Windows updates, drivers and the agent itself never ask; the restart they need does. What an app needs and shared runtimes follow the schedule only. Kiosks, servers without a desktop and FreeBSD never ask. Where the tray isn't running, updates install when the computer isn't in use, and the restart at the deadline comes with the system's own warning.

Apps from the App Store that need a restart have a setting of their own: [Apps that need a restart](APP-STORE.md#apps-that-need-a-restart).

A policy that already has this setting for Android isn't sent to computers by itself: add Windows and Linux to the setting's platforms and publish. Agents that don't know it report it as not supported, which counts as compliant, and install as before.

## Managing

Add these settings to a policy (Policies page) and assign it to the device's group:

| Setting | Windows | Linux |
| --- | --- | --- |
| `desktop.password@1` | Length, complexity, history, age, lockout (local security policy) | Same, through pwquality, pwhistory, faillock and login.defs; shown as failed if the PAM module isn't enabled |
| `desktop.screen_lock@1` | Lock after idle seconds | GNOME lock after idle seconds, locked for users |
| `linux.sysctl@1` | - | Kernel parameters, put back if changed by hand |
| `windows.group_policy@1` | Local group policy (Administrative Template values) for the computer or all users, no domain needed; shows in gpedit.msc and gpresult | - |
| `windows.admin_templates@1` | Any Administrative Template policy by name (Windows, Edge, Office, Chrome or any ADMX you import under Admin Templates), Enabled or Disabled with its options, for the computer or every user; written into local group policy like `windows.group_policy@1` | - |
| `windows.security_policy@1` | Security Settings: password and lockout policy, Administrator and Guest accounts, user rights, advanced audit policy, registry security options | - |
| `windows.updates@1` | Offline scan against Microsoft's update catalog (wsusscn2.cab from the content store): reports missing (security) updates without contacting Microsoft, and installs approved ones through Windows Update itself (they show in Windows Update history); the client that installed them is recorded as "MyDM agent", and they install with the PC cut off from the internet, since the files come from the MDM. Approved updates install after a deferral (**Defer installs**, 3 days by default, or per update) | - |
| `windows.update_source@1` | Points Windows Update at MyDM's built-in WSUS endpoint: Windows Update then installs only the updates approved in **Windows updates**, downloading them from MyDM, and optionally never contacts Microsoft. When the address changes, the agent restarts the Windows Update service so that it is used at once, but never while Windows installs updates. The previous Windows Update settings come back when the setting is dropped | - |
| `windows.driver_updates@1` | Driver updates approved on the **Driver updates** page, installed from MyDM only where the PC has hardware the driver fits and an older driver (by the drivers' dates, not their version numbers), never over a driver from the maker's own installer ([how it decides](DRIVER-UPDATES.md#which-drivers-get-replaced)); rolled back from the same page. Drivers you **Offer** instead show in the tray's **App store** on those PCs, as an update of the driver in use, and install when the user picks them. Kept by the server in a policy per group (`Drivers: <group>`): you don't add it yourself. Windows Update stops installing drivers on its own | - |
| `windows.remove_apps@1` | Removes preinstalled or unwanted apps: Store apps for every user and for new users, and desktop programs (OneDrive, Microsoft 365 / Office) through their silent uninstallers; removes them again if they come back | Removed apps are not reinstalled |
| `windows.pinned_apps@1` | Sets the apps pinned to the taskbar for every user at their next sign-in, so removed apps don't stay pinned (Windows unpins removed apps from Start by itself), and with **Unpin everything from Start** empties Start once for every existing user and for new users, including the LinkedIn, WhatsApp and Get Started placeholders; users can still pin and unpin afterwards | - |
| `windows.mapped_drives@1` | Shared folders on drive letters for everyone who signs in ([more](#network-drives-and-shortcuts)) | - |
| `windows.shortcuts@1` | Shortcuts on everyone's desktop and in the Start menu ([more](#network-drives-and-shortcuts)) | - |
| `windows.registry@1` | Any HKLM value; restored when dropped | - |
| `mdm.agent_config@1` | How often the agent syncs | Same |
| `desktop.credential_rotation@1` | Rotating password for the built-in Administrator or a named local admin; can disable the built-in Administrator once the named one works | Same for root or a named sudo account |
| `windows.bitlocker@1` | BitLocker recovery keys stored in the vault and replaced after use | - |
| `mdm.disk_encryption@1` | BitLocker turned on, TPM or TPM + startup PIN | LUKS2 root: recovery key escrowed, TPM or TPM + PIN enrolled |
| `desktop.temporary_admin@1` | Users ask for local admin rights for a while; approved in the console or automatically for listed accounts and groups; removed when the time is up | Same, as a sudo rule |
| `desktop.firewall@1` | Windows Defender Firewall on, incoming connections blocked by default, allow and block rules | Same, in an nftables table of its own |
| `desktop.ca_certificates@1` | Company CA certificates in the machine's trusted root or intermediate store. **Import from file** takes PEM, CRT, CER, DER, P12 and PFX files, also with several certificates: it shows what the file holds and adds its CA certificates as root or intermediate. A P12 file's password and private key never leave your browser. You can also paste a certificate. Its name is its common name (CN). A trusted root must be self-signed: tick **Trust it anyway** to trust another CA certificate as a root on purpose. Tick **Android** to put the trusted roots on phones too | Same, in the system trust store |
| `desktop.network@1` | Wi-Fi profile for all users (open, WPA2, WPA3 personal); enterprise and wired 802.1X planned | Wi-Fi (open, WPA2/WPA3 personal and enterprise) and wired 802.1X (PEAP, EAP-TTLS) as NetworkManager connections |
| `desktop.time@1` | Time servers (Windows Time service) and time zone | Time servers (chrony or systemd-timesyncd) and time zone |
| `desktop.applications@1` | Install, update or remove an application from an MSI or a silent EXE | Same from a .deb or .rpm |

**Local admin passwords (credential vault).** With `desktop.credential_rotation@1` in a policy, the
agent gives the account a new random password (24 characters by default), stores it encrypted in
the vault first and only then changes the account. It rotates again every 30 days, a few hours
after someone views it, when you click **Rotate now**, when someone changes it on the device by hand, and whenever the device turns out to have
been restored from a VM snapshot or backup. On the device page, **Local admin passwords** shows
each account; **Show password** asks for a reason and a fresh code from your authenticator app (or
your security key), and every view is in the audit log. The history keeps every version, so a
machine restored to an earlier state can still be signed in to: the page says "Restored from an
earlier state" and **Show password** offers the version that machine has. To keep a password for a job, choose **check out for** 1 to 24 hours under **Show password**: the
device keeps it until you click **Check in** or the time is up, then gets a new one. Viewing needs the helpdesk role or
higher and a fresh second factor: a code from your authenticator app or your security key for a local
console account, or, if you signed in with single sign-on, a new sign-in at your identity provider
(it opens in a small window; then click **I've confirmed it: show password**). API tokens and the
bootstrap token can't view passwords. If the server runs with `MDM_VAULT_APPROVAL=required`, **Show password** first
asks a second admin: click **Ask a second admin to approve**; the request appears on the same device
page for other admins, who approve it with their own authenticator code; then **Show password**
works once within an hour.

**An administrator named after your organization.** The default policies can make the same local
administrator on every Windows, Linux and FreeBSD device, for example `example-pte-lt-admin`, with a
password of its own on each. You choose it in the [first-run wizard](FIRST-RUN.md#the-first-run-wizard);
a server that was already running offers it in the upgrade wizard and under **Settings → Company
administrator and sign-in**, where nothing changes on devices until you publish. Two options of the
setting matter here:

- **Account already there** (`existing`): what happens when the device has an account of this name
  that MyDM didn't make. `take_over` gives it a new password and is what a policy without the option
  does. `refuse` leaves it alone and reports the setting as failed; the default policies use it. To
  let MyDM have such an account, set `take_over`, or rename or delete the account.
- **Disable the built-in Administrator** (`disable_builtin`, Windows): the agent disables it only
  when the named administrator's password is in the vault, the account is enabled and an
  administrator, nobody is signed in as the built-in one, no other setting wants it, and the PC is
  not a domain controller. Until then the setting is **pending** and says why. It is enabled again
  when the setting is dropped, when the device is unenrolled, or when the named administrator stops
  working; an account that was disabled before MyDM came stays disabled.

Renaming the organization later doesn't rename the account. If you change the name in the policy,
devices make a new account and keep the old one, whose password MyDM no longer changes. The
administrator's name can't be used by a device user, who would otherwise be unable to sign in.

```mermaid
sequenceDiagram
  autonumber
  participant AG as Agent
  participant S as MyDM server (vault)
  actor IT as IT (console)
  AG->>S: Every round: version and epoch each account holds
  S-->>AG: Rotate now? (first time, schedule, viewed, requested,<br/>rolled back, unknown to the vault)
  AG->>AG: Make a new password on the device
  AG->>S: Escrow it, sealed to the vault key
  S-->>AG: Stored as the next version (pending)
  AG->>AG: Set it on the account
  AG->>S: Applied (or failed: the old one stays current)
  IT->>S: Show password (reason, fresh second factor)
  Note over S,AG: A view starts the grace period (8 hours by default),<br/>then the next round rotates again
```

**BitLocker recovery keys.** With `windows.bitlocker@1` (*BitLocker recovery keys* in the policy
editor) in a policy, the agent stores the recovery key of every BitLocker-encrypted drive in the
vault: the key a drive already has, as it is, or a new one if it has none (or if you choose
**Replace the existing key the first time**). The setting does not turn BitLocker on. When a PC
stops at the blue BitLocker recovery screen, type the **key ID** it shows (the first 8 characters
are enough) into **Find a BitLocker recovery key** on the Devices page, open the device, and click
**Show recovery key** under **BitLocker recovery keys**: like a password, it needs a reason and a
fresh second factor and is audited (and, with `MDM_VAULT_APPROVAL=required`, a second admin's
approval). An hour after a view (by default) the PC gets a new key, so each key you read out works
once; **Rotate now** does it at once. New keys are always stored in the vault before Windows uses
them, and recovery keys added on the PC outside the MDM are removed unless you turn off
**Remove recovery keys the MDM doesn't hold**; TPM and PIN unlock are never changed. A PC restored
from a VM snapshot is spotted like for passwords, and **Show recovery key** then offers the key that
snapshot has.

```mermaid
sequenceDiagram
  autonumber
  actor IT as IT (console)
  participant S as MyDM server (vault)
  participant AG as Agent (SYSTEM)
  participant BL as BitLocker volume
  IT->>S: Show recovery key (key ID from the blue screen)
  Note over S: After the view's grace period (an hour by default),<br/>or Rotate now
  S-->>AG: Rotate the volume's key
  AG->>AG: Make a new 48-digit recovery password
  AG->>S: Escrow it, sealed to the vault key
  S-->>AG: Stored
  AG->>BL: Add it as a new recovery protector
  AG->>S: Applied, with the protector ID Windows gave it
  AG->>BL: Remove recovery passwords the vault doesn't hold
```

![BitLocker recovery keys on a Windows device page](images/console-bitlocker-device.png)

**Disk encryption and the startup PIN.** With `mdm.disk_encryption@1` (*Disk encryption and startup
PIN* in the policy editor), Windows PCs turn BitLocker on by themselves: the agent first stores a
recovery key in the vault and puts it on the drive, then adds the TPM unlock and starts encrypting
in the background (used space only by default, XTS-AES 256). A PC without a ready TPM is reported
not compliant and is never encrypted with a password instead (turn off **Require a TPM** to leave
such PCs alone). With **Startup unlock: TPM and a PIN**, users get a notification and a **Set
startup PIN…** entry in the MyDM tray menu; they choose a PIN of the length you set and type it
every time the PC starts. The PIN never leaves the PC. A user who forgets it starts the PC with
the recovery key, which you read out on the device page and which is then replaced. While
**Users may change the startup PIN** is on (the default), the tray also has **Change startup PIN…**
once a PIN is set: Windows replaces the PIN in place (it has no way to check the old PIN, so the
right to change it is the signed-in user's, as in Windows' own BitLocker panel); on Linux the user
types the drive's passphrase, which authorises the change, then the new PIN twice. Three more
options apply to TPM + PIN on Windows: **Users may change the startup PIN** (on by default; off
means only an administrator can change it, and the tray entry is gone), **Allow a startup PIN on PCs without a keyboard at
start-up** (off by default; tablets and some Modern Standby laptops refuse a PIN without it) and
**Let Windows ask for the PIN too**: Windows 11 builds that have it (Insider build 28120.3722 and
later) then show their own notification and PIN window to standard users as well. The agent
turns on the BitLocker policies behind that only once every fixed drive is encrypted, so Windows
never encrypts a drive before MyDM has stored its recovery key; until then the setting's detail
says which drive it waits for. The tray keeps asking either way. Dropping the
setting puts the BitLocker policy values back; encryption stays on. On Linux the system drive must
already be LUKS2-encrypted (the agent never encrypts a running system). On distributions with
`systemd-cryptenroll`, dracut and `tpm2-tools` (Fedora, RHEL, Rocky, AlmaLinux; Ubuntu 26.04 after
installing the packages `systemd-cryptsetup` and `tpm2-tools`, by hand or through **Automatic setup
of what settings need**, `mdm.device_setup@1`) the tray asks the user once for
the drive's passphrase (and the new PIN); the agent then stores a recovery key in the vault, adds
it to the drive and enrolls the TPM, so the next start asks only for the PIN (or nothing). The
user's own passphrase keeps working. Until dracut has rebuilt the start-up image with the TPM
unlock the setting stays pending; a rebuild that fails or is cut short (the agent stopped, the
device shut down) is done again in a later round, without asking the user again. Once the drive
opens with the TPM, `tpm2-tools` and `systemd-cryptsetup` stay installed even when the setting is
dropped, because dracut can't build a start-up image for the TPM unlock without them (the TPM
unlock itself stays too). When you view the recovery key, the tray asks for the
passphrase once more so the agent can replace it. Ubuntu 24.04's initramfs-tools can't unlock with the
TPM and is reported not compliant with the reason. On Android it checks that storage is encrypted and a
screen lock is set.

The startup PIN of the Windows drive moves through these states. The tray's status shows
`startup_pin` while a PIN is needed and `startup_pin_change` once one is set and **Users may change
the startup PIN** is on; `disk_encryption.rs` `set_pin` and `change_pin` move it, and both refuse a
PIN that breaks the policy's length rules:

```mermaid
stateDiagram-v2
    [*] --> RecoveryKeyEscrowed: policy asks for TPM and PIN
    RecoveryKeyEscrowed --> TpmOnly: TPM unlock added, encryption starts
    TpmOnly --> TpmAndPin: set_startup_pin from the tray
    TpmAndPin --> TpmAndPin: change_startup_pin, if users may change it
    TpmAndPin --> TpmAndPin: recovery key used, then replaced
    TpmAndPin --> [*]: setting dropped, protectors kept
```

![The BitLocker startup PIN prompt on a Windows 11 lab VM](images/windows-11-bitlocker-preboot-pin.png)

**Applications.** Upload the package (MSI, EXE, .deb or .rpm) under Apps, **Desktop applications**: the
console shows a ready `desktop.applications@1` value with the hash, the MSI product code or package name and
the version read from the package. Add it to a policy, one setting per application: the product code or the
package name tells the agent whether it is installed, and a version makes devices with another version
update. **Install for all users** (the default) installs an MSI per machine (`ALLUSERS=1`), also one built
per user, and adds `/ALLUSERS` for Inno Setup EXEs; the agent runs as the system account, so a per-user
install would land in that account's profile. **Remove desktop shortcuts** deletes the shortcuts an install
or update adds to the shared desktop (ones already there stay). EXEs from NSIS, Inno Setup and WiX bundles
are recognised on upload: their silent switches are filled in and the app is found by the start of its
installed name (`display_name_match: prefix`), as installers add the version or architecture to it
("Notepad++ (64-bit x64)", "WinMerge 2.16.60.2 x64"). Some MSIs register no product and only run an EXE
installer (Mozilla's Firefox MSI), so their product code never shows up: the agent then remembers the entry
the install added under Apps and features ("Mozilla Firefox (x64 en-US)") and finds the app by that name
from then on. When it can't tell which entry is the app's, it reports that the MSI registered no product,
doesn't run that package again, and waits for the **Installed name** (`display_name`) in the setting. The agent downloads the package once, checks the hash, keeps a copy so it can reinstall it with the
server unreachable, and installs it silently. For an EXE the agent also compares Apps and features before
and after the install, and keeps the name and version of the entry the app added: that is what it looks for
from then on, what counts as the package's version, and what a removal takes. When it can't tell the entry,
the report names what the installer added, so you can set the **Installed name**; the same installer runs
again after a day, or at once when you change the setting. If someone uninstalls it, the next sync puts it back. With
**Uninstall when this setting is removed**, dropping the setting (or unenrolling) removes what the agent
installed. Finding an app is more generous than removing one: "Mozilla Firefox (en-US)" also finds
"Mozilla Firefox (x64 en-US)", and "Python 3.14" finds "Python 3.14.11 (64-bit)", but neither is removed
under the shorter name, since it could be another version or edition. A setting that should remove the app
then reports "found under a similar name, not removed" with the name Windows shows: set **Installed name**
to that to remove it. A .deb or .rpm gets its dependencies from the device's own repositories: the agent
installs a .deb with `apt-get` and an .rpm with `dnf`, `yum` (RHEL and CentOS 7, Amazon Linux 2)
or `zypper` (openSUSE, SLES), and falls back to `dpkg` or `rpm` only where there is no package
manager.

Remote actions on the device page: sync, message ([how it shows](#messages-from-it)), lock,
restart (after one minute), unlock account (clears a lockout after too many failed sign-ins) and
unenroll. Wipe isn't available on desktops: [how to reset a PC](REPLACE-AND-RESET.md#before-you-reset-a-computer),
or [give someone a new one](REPLACE-AND-RESET.md#replace-a-device). A forgotten password of a local account is reset under
**Local accounts** on the same page: a temporary password, changed by the person at the next sign-in
([how it works](WEB-ADMIN.md#devices)).
`mydm-agent status` and `mydm-agent sync` on the device show what the agent holds and did.

### Messages from IT

A **Message** from the device page shows as the system's own notification, sent by the MyDM tray of
each person signed in:

- **Windows 10 and 11:** a toast from "MyDM" with your title and text, and a line naming your
  helpdesk (from `mdm.helpdesk@1`) or "From your IT department". It stays on screen until the
  person clicks **Dismiss**, and stays in the notification centre after that.
- **Windows 7 to 8.1:** a balloon from the MyDM icon in the notification area.
- **Linux desktops:** a desktop notification that stays until it is closed (GNOME, Plasma, Xfce and
  others). Text in a message never becomes a link or formatting.
- **No tray running, or no tray showed it within a minute:** the agent delivers it itself, once: on
  Linux as a desktop notification on each signed-in desktop, then `wall` for terminals and the
  system console; on Windows through `msg.exe` as before.

A tray that starts later the same day still shows a message its person hasn't seen; messages are
kept for 24 hours. The device page's command result says how the message went out. The notice a
person gets after a [password reset](WEB-ADMIN.md#devices) arrives the same way, only for that account.

**Unenroll** opens a panel with two choices. By default it undoes every setting, putting back the
values the PC had before, and then uninstalls the agent. **Keep the security hardening** is for a
machine set up through the MDM that will then run offline. Password and lockout rules, screen lock,
firewall, registry, group policy, security policy, kernel parameters and compliance fixes stay. The
MDM's update server, certificates, Wi-Fi profiles and admin rights grants are still removed. Untick
**Also remove the agent** to leave it installed. The values from before the MDM's changes are kept in
`kept-settings.json` in the agent's folder. While the agent is installed, `mydm-agent
restore-settings` (as administrator or root, no network needed) puts them back. `--list` shows what
it would undo. Nothing corrects changes after unenrollment. The vault-managed admin password and the
BitLocker recovery keys stay as they are, so view them in the console first. Agents older than this
feature don't offer the option.

People can also ask for it themselves where a policy has the setting **Removal requests**: the tray menu
then offers **Request removal from management…**, and `mydm-agent request-removal --reason "…"` does the
same without a tray (`--withdraw` takes the request back). An admin decides under
[Removal requests](WEB-ADMIN.md#removal-requests). After an approval the device says when it leaves, so
there is time to save your work.

```mermaid
sequenceDiagram
  autonumber
  actor IT as IT (console)
  participant S as MyDM server
  participant AG as Agent
  IT->>S: Unenroll (keep the hardening? remove the agent?)
  S-->>AG: Signed unenroll command in the next sync
  AG->>AG: Undo settings, or keep the hardening in kept-settings.json
  AG->>S: Acknowledge done (failed if the undo records can't be saved)
  S->>S: Retire the device, revoke its certificates
  AG->>AG: End temporary admin rights, forget the enrollment
  AG->>AG: Remove its own package (unless kept)
```

Still planned: enrolling a PC by signing in with your organization's account, group policy templates
taken from your own PCs, user profiles with network home folders, Linux packages and updates from a
local mirror, and per-app network rules on Linux.

Enrolled Windows and Linux devices show up in **Devices** with their inventory (hardware, OS,
installed packages or programs, network) and a per-setting compliance report.

