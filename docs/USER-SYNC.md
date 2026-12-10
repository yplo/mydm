# Settings sync

How to let people keep their own settings and developer logins in step across the devices they
use, without the server or its admins being able to read them. The design, with every decision and
the cryptography, is in [`docs/design/user-settings-sync.md`](design/user-settings-sync.md); the
wire contract is [`docs/contracts/v1.md` §36](contracts/v1.md).

> **Built on branch `feature/user-sync` (5 Dec 2026), waiting for the owner's security review.**
> Lab runs: the Android emulator (11/11), a Windows 11 PC (22/22) and GNOME on Ubuntu 24.04 (17/17),
> 6 Dec 2026. The Windows window and the console page were taken in those runs; the Linux page shows
> sample data. The Android **My settings** screen keeps itself out of screenshots.

<!-- toc:begin -->
**Contents**

- [What it is](#what-it-is)
- [Turning it on](#turning-it-on)
- [What can be synced](#what-can-be-synced)
- [Apps and developer tools](#apps-and-developer-tools)
- [On the device](#on-the-device)
- [Linking a person's account on a device](#linking-a-persons-account-on-a-device)
- [Storage limits](#storage-limits)
- [Conflicts](#conflicts)
- [Choosing what syncs](#choosing-what-syncs)
- [Bookmarks across browsers](#bookmarks-across-browsers)
- [Browser profiles](#browser-profiles)
- [Firefox saved logins](#firefox-saved-logins)
- [KeePass databases](#keepass-databases)
- [A forgotten sync password](#a-forgotten-sync-password)
- [Adding apps](#adding-apps)
- [From the command line](#from-the-command-line)
- [What admins can and cannot see](#what-admins-can-and-cannot-see)
- [Older agents and upgrading](#older-agents-and-upgrading)
<!-- toc:end -->

## What it is

Settings sync is **opt-in for each person**. When a policy allows it, the person chooses a **sync
password** on one of their devices. Everything they sync is encrypted on the device with a key made
from that password before it leaves, and opened again only on their other devices. The server keeps
only encrypted items, their sizes and when they changed.

It is for a person's own things: git logins and tokens, bookmarks and browser settings, Windows
settings, the taskbar and Start pins, the wallpaper, and the settings of apps such as WinMerge,
VS Code, PuTTY or WinSCP. Nothing machine-wide is ever synced, and nothing is read that isn't on a
fixed list.

## Turning it on

1. Make sure each person who will sync is a **device user** and is assigned to their devices
   (**Device users**, or **Devices**, owner), since sync is tied to the device user, not the OS
   account name.
2. Add the setting **Settings sync** (`desktop.user_sync@1` for Windows and Linux,
   `android.user_sync@1` for Android) to a policy of their devices' group and publish it.
3. Choose at least:
   - **What may be synced**: leave it empty for everything, or pick the kinds of data.
   - **Who can sync**: the device's primary user (default) or anyone signed in with a linked
     account.
   - **Recovery code**: offered (default), required, or never.
   - **Remember the unlocked data**: whether a device may keep the opened key (in Windows
     Credential Manager or the desktop keyring) so the person types the password only once.

Nothing syncs until the person turns it on with their own sync password.

## What can be synced

| Kind | What | Platforms |
| --- | --- | --- |
| git logins (`git.credentials@1`) | HTTPS host, user name and token, through `mydm-sync` as git's credential helper | Windows, Linux |
| Command-line tokens (`cli.tokens@1`) | `gh` and `glab` logins | Windows, Linux |
| Environment tokens (`env.tokens@1`) | Variables on the policy's list (`GITLAB_TOKEN`, `GITHUB_TOKEN`, ...), given to shells on demand or written to the user environment | Windows, Linux |
| Bookmarks (`browser.bookmarks@1`) | Edge, Chrome, Chromium and Firefox. By default each browser syncs with the same browser, each profile with itself (see [Browser profiles](#browser-profiles)); with the policy's **Bookmarks** set to one set for all browsers, the default profiles of every browser share one set (see [Bookmarks across browsers](#bookmarks-across-browsers)) | Windows, Linux |
| Browser settings (`chromium.prefs@1`, `firefox.prefs@1`) | Home page, start-up, downloads, fonts, languages, tabs, toolbar layout, search suggestions; never security, proxy, extensions or update settings | Windows, Linux |
| Thunderbird (`thunderbird.prefs@1`) | Message list and reading layout, composing, fonts, tabs, start page, new-mail alerts; never accounts or servers | Windows, Linux |
| Firefox saved logins (`firefox.logins@1`) | Website logins saved in Firefox (user name and password), per profile. **Off unless the policy's provider list names it.** A profile with a Firefox primary password needs it once per run (`--firefox-password`); it is kept in memory only | Windows, Linux |
| KeePass databases (`keepass.databases@1`) | `.kdbx` files the person picks (`mydm-sync keepass add`) or the policy's **KeePass databases** patterns name, synced as they are: still locked with their own master password, which MyDM never asks for. Key files only when the policy lets the person tick them | Windows, Linux |
| Windows Credential Manager (`windows.credentials@1`) | Entries the person picks (`mydm-sync credentials pick`), never Microsoft account, Office, Teams or MyDM entries | Windows |
| Windows settings (`windows.settings@1`) | Light or dark mode, accent colour, mouse, keyboard, display and input languages with keyboard layouts, formats, accessibility, File Explorer and taskbar options, text and cursor size | Windows |
| Taskbar and Start pins (`windows.shell_layout@1`) | The taskbar's pins; Windows 11 Start pins between PCs of the same release family | Windows |
| Pictures (`personal.pictures@1`) | The wallpaper, the lock screen picture and your account picture (Windows 8 and later, GNOME; the wallpaper also on Windows 7). The account picture is synced as a square: the middle of the picture at 448 × 448. A picture the organisation sets is left alone, and so is the account picture where the policy "Apply the default account picture to all users" is on | Windows, Linux |
| App settings (`app.settings@1`) | Apps described by an app definition: git settings, VS Code, JetBrains IDEs, Notepad++, Sublime Text, WinMerge, 7-Zip, Paint.NET, PuTTY, WinSCP, Tera Term, DBeaver, Windows Terminal, OpenSSH config, GNOME, KDE Plasma, Outlook signatures and dictionaries | Windows, Linux |
| Developer logins (`app.settings@1`) | npm, pip, Maven and NuGet registries with their tokens, Docker and Podman registry logins, AWS, Azure and Google Cloud CLI profiles, Kubernetes contexts. AWS keys and Kubernetes credentials only when the policy's **Apps whose settings may sync** names `aws-cli-keys` or `kubernetes-credentials` | Windows, Linux |

Settings that a policy enforces always win: a branded wallpaper is never replaced by the person's
unless the branding setting's **The person may change it** allows it.

## Apps and developer tools

Each app below has a built-in app definition (its ID in brackets). With **Apps whose settings may
sync** left empty, every one of them syncs except the two marked *opt-in*, which sync only when the
list names them. Values marked *secret* are tokens or passwords: when two devices change one
differently, the person is asked which to keep.

| App | What syncs | What never syncs |
| --- | --- | --- |
| Git (`git-config`) | Name, email, aliases, default branch, pull, push, fetch, merge, rebase, diff and colour options | Credential helpers, includes, editors, hooks, signing keys, proxies |
| Notepad++ (`notepad-plus-plus`) | Preferences, styles and themes, user-defined languages | Recent files, search history, folder paths, the Run menu |
| Sublime Text (`sublime-text`) | Settings, key bindings, snippets, colour schemes, themes | Build systems, macros, projects, the package list |
| 7-Zip (`7-zip`) | File Manager, context menu, compression and extraction options | Histories, paths, editor and diff programs |
| Paint.NET (`paint-net`) | Theme, language, units, tool defaults | Recent files, folders, updates, plugins |
| GNOME (`gnome`) | Style and accent colour, themes, fonts, clock, keyboard shortcuts, dash favourites, workspaces, mouse, touchpad, keyboard layouts | Wallpaper (synced as a picture), lock screen, proxy, extensions, shortcuts that start commands |
| KDE Plasma (`kde-plasma`) | Global shortcuts, colours, global theme, icons, fonts, keyboard layouts, mouse (applied at the next sign-in) | Everything else |
| Outlook and Office (`office`) | Classic Outlook signatures (HTML, text, RTF) and custom dictionaries | Pictures in signatures, AutoCorrect lists |
| Thunderbird (`thunderbird.prefs@1`) | Message list and reading layout, composing, fonts, tabs, alerts | Accounts, servers, address books, OpenPGP |
| npm (`npm`) | Registries and scopes from `.npmrc`, with their tokens (secret) | Scripts, proxies, certificates, folders |
| pip (`pip`) | Index and extra index addresses (secret: they may carry a login) | Trusted hosts, certificates, proxies |
| Maven (`maven`) | `~/.m2/settings.xml` as a whole (secret) | `settings-security.xml` |
| NuGet (`nuget`) | The user `NuGet.Config` as a whole (secret) | Nothing else; passwords NuGet encrypted for Windows work only on the PC that saved them, so use tokens stored as clear text in the file |
| Docker, Podman (`docker`, `podman`) | Registry logins (secret) | Credential store and helper settings, proxies, plugins |
| AWS CLI (`aws-cli`) | Profiles, regions, output, SSO sessions, roles, MFA devices | Keys, `credential_process` |
| AWS CLI keys (`aws-cli-keys`, *opt-in*) | Access keys in `~/.aws/credentials` (secret) | |
| Azure CLI (`azure-cli`) | Default resource group and location, output, cloud | Sign-ins (sign in once on each PC), extensions |
| Google Cloud CLI (`gcloud`) | Named configurations and the active one | Sign-ins (sign in once on each PC) |
| Kubernetes (`kubernetes`) | Clusters, contexts, the current context | Users and their keys |
| Kubernetes credentials (`kubernetes-credentials`, *opt-in*) | The kubeconfig's users with client keys and tokens (secret) | |
| Others | WinMerge, VS Code, VS Code Insiders, VSCodium, JetBrains IDEs, Windows Terminal, PuTTY, WinSCP, Tera Term, MobaXterm, DBeaver, Termix, KeePass settings, OpenSSH `config` and `known_hosts` | Private keys, history, recent files |

On Windows, **Windows settings** also carries the display and input languages with their keyboard
layouts (set the way Settings does), accessibility options (scroll bars, Sticky, Toggle, Filter and
Mouse keys, text cursor, colour filters) and more mouse, region and File Explorer view options.

To keep an app out, list the apps that may sync instead of leaving the list empty. SSH private
keys, shell, PowerShell and Vim profiles and Wi-Fi passwords are never synced.

## On the device

Windows and Linux: the tray's **Device status...** window has a **Settings sync** tab. It shows
whether sync is on, when it last synced, storage used, conflicts, how many items of each kind are
synced and which described apps were found, each with a switch (see
[Choosing what syncs](#choosing-what-syncs)). While sync is on, the tray keeps `mydm-sync watch`
running, which syncs after each change on another device and compares everything every
**interval_minutes**.

On Windows 10 1809 and later the window is a WinUI 3 app (`MyDM.Store.exe --info`); on Linux the
tray opens the same tabs as a page in the browser.

![The Settings sync tab of the MyDM window on Windows 11, with taskbar pins waiting for Apply now](images/windows-info-sync.png)

![The Settings sync tab of the MyDM window (Linux page, sample data)](images/linux-tray-info-sync.png)

The person turns sync on and manages it with `mydm-sync`:

```sh
mydm-sync status          # what is synced, storage, conflicts
mydm-sync setup           # choose a sync password; shows a recovery code once
mydm-sync unlock          # open sync on another device
mydm-sync conflicts       # changes made on two devices that need a decision
mydm-sync resolve <id> mine|theirs
```

Data of an app is written only while the app is closed: a bookmark arriving while Edge runs waits
and is written when Edge is closed.

Taskbar pins are merged one pin at a time: a pin added on one PC and another added on a second PC
both end up on both, a pin removed on one is removed on the other, and the order follows the PC
that changed it last. Windows shows pins that arrive at the next sign-in. Until then the
**Settings sync** tab lists **Taskbar pins** as changed with an **Apply now** button (or
`mydm-sync apply-now`), which restarts File Explorer so the pins show at once; open File Explorer
windows close, so MyDM never does that by itself.

Android: where a policy of the phone has `android.user_sync@1`, the MyDM app's status screen has
a **My settings** button. The screen lists the person's synced git logins, `gh` and `glab` tokens
and environment variables, each with a **Copy** button.

![The MyDM app's status screen on Android with its My settings button](images/android-status-my-settings.png)

On the My settings screen:

1. The first time, the person signs in with their MyDM user name and password to link the phone
   (the same check as `mydm-sync link`; the password goes only to the MyDM server).
2. Each time, they type their sync password. The items are fetched encrypted and opened on the
   phone; nothing opened is stored, and the screen is kept out of screenshots and the recent apps
   list.
3. A copied secret is marked sensitive (the keyboard's clipboard preview hides it) and cleared
   from the clipboard after 60 seconds.

The phone only reads: sync has to be set up on a computer first, and nothing changes from the
phone. The policy's **What may be synced** limits what is listed.

Bookmarks on Android: Android lets no app read or change another browser's own bookmarks, so the
phone gets the person's synced bookmarks as a read-only folder in Chrome, named **My bookmarks**.
Each time the person opens My settings and types their sync password, the folder is filled again
from the bookmarks synced on their computers: with one set of bookmarks for all browsers the
folder holds that set, otherwise one subfolder per browser. Bookmarks added on the phone stay on
the phone, and the folder can't be changed there. On a phone with a work profile only the work
profile's Chrome gets the folder. Managed bookmarks an admin already gives Chrome stay, with
**My bookmarks** added at their end. The folder goes away when the policy no longer allows
bookmarks or the person switches bookmarks off on a computer.

![Chrome on Android with the read-only folder My bookmarks filled from the person's computers](images/android-chrome-my-bookmarks.png)

## Linking a person's account on a device

A device knows whose data to sync from the account that is signed in:

- An account made by MyDM's user sign-in is linked to its person automatically.
- Otherwise, the device's primary user is matched when **Who can sync** is the primary user.
- Or give the person a **link code** (console: the device user's **Settings sync** section, or
  `mydmctl user-sync link-code <user>`), which they type with `mydm-sync link --code`. Codes are
  shown once and expire after a day.
- Or link the account on the device page (`mydmctl user-sync link <device> --account <name> --user <user>`).

## Storage limits

Each person has 10 MB by default (server setting `user_sync.max_mb_per_user`). An admin can give a
device group or a person their own limit (0 to 1024 MB); the person's own value wins, then the
group's, then the server's. The server refuses an upload that would go past the limit and the
device says so in the tray window. The policy's **Storage per kind of data** limits single kinds
(for example pictures) on the device.

## Conflicts

Changes made on two devices are merged item by item and field by field. When both devices changed
the same secret (a token or a password) differently, nothing is overwritten: the person decides
with `mydm-sync resolve` (or in the tray window), and the value they didn't keep stays in the
item's history.

## Choosing what syncs

Within what the policy allows, each person decides what syncs. The **Settings sync** tab of the
MyDM window lists every kind of data (git logins, bookmarks, browser settings, Windows settings,
the taskbar and Start, pictures, ...), every app the policy describes and every browser, each
with a switch. The person can only switch off what the policy turns on; what the policy leaves
out isn't listed.

![The Settings sync tab with a switch for each kind of data and each browser](images/windows-info-sync-choices.png)

- A switch applies to **all the person's devices**: the choice itself syncs (encrypted like
  everything else).
- With **Only on this PC** ticked, the next switch applies to this device only, for example to
  keep a work laptop's taskbar apart. The row then says "only on this PC", and switching it again
  without the box makes it follow the other devices again.
- Switched off, that part is neither read nor written on the device. Nothing is deleted: what is
  already synced stays on the server and on the other devices, and switching it on again merges
  what changed meanwhile.

From the command line:

```sh
mydm-sync choices                          # every part with on or off
mydm-sync choose kind:windows.shell_layout off --here
mydm-sync choose app:winmerge off          # on all your devices
mydm-sync choose browser:chrome off
```

## Bookmarks across browsers

With the policy's **Bookmarks** set to **One set of bookmarks for all of the person's browsers**,
the default profiles of Firefox, Edge, Chrome and Chromium share one set of bookmarks, on
Windows and Linux alike: a bookmark added in Edge on one PC appears in Firefox on another, and in
Firefox on the same PC too.

- The top-level folders line up: Firefox's bookmarks toolbar with the favourites or bookmarks
  bar, Firefox's Other Bookmarks with Other bookmarks, and Firefox's Bookmarks Menu with a folder
  **Bookmarks menu** at the end of Other bookmarks in Edge, Chrome and Chromium.
- A bookmark already in several browsers (same address, same folder) is matched, so turning
  this on doesn't double anything.
- Firefox separators, tags and keywords stay in Firefox; Edge's collections stay in Edge.
- Other profiles (work, project) keep syncing with the same browser's profile of that name.
- Changes for a browser that is open are written when it closes, as always.
- Switching the policy between the two choices deletes nothing: the bookmarks synced under the
  other choice wait on the server and come back if it is switched back.

## Browser profiles

Firefox, Edge, Chrome and Chromium can each have several profiles, such as work and personal.
Bookmarks, browser settings and Firefox logins sync per profile and never mix: the work
profile's bookmarks reach only the work profile on your other devices.

- Each browser's **default profile** always syncs (with the default profile of the same browser
  on your other devices).
- Other profiles follow the policy's **Browser profiles**: only the default ones, the ones you
  tick (the default), or all of them. Tick or untick one with
  `mydm-sync profiles add|remove <browser> <name>`; `mydm-sync profiles` lists them.
- On another device a profile is matched by browser and name, case ignored ("Work" and "work").
  One with no match there, or several, waits as "not on this PC" until you run
  `mydm-sync profiles use <ID> <name>` to pick a profile, or `profiles skip <ID>`. MyDM never
  creates or deletes a browser profile.
- `profiles remove <browser> <name>` stops syncing that profile on this device only; add
  `--everywhere` to take it out of sync on all your devices (its synced bookmarks, settings and
  logins are deleted from sync, the profiles themselves stay).
- Bookmarks or settings for a browser or profile a device doesn't have wait there and are
  written once it appears; they are never taken for deleted. The same goes for a browser the
  policy's **Browsers** list or the person's choices leave out.

## Firefox saved logins

When the policy names `firefox.logins@1`, the website logins saved in each synced Firefox profile
sync between your devices, end-to-end encrypted like everything else. On each device they are
stored the way Firefox stores them, encrypted under that profile's own key, so the file on one
PC can't be copied to another and read there.

- Logins are written only while Firefox is closed; the previous `logins.json` is kept as
  `logins.json.mydm-bak` in the profile folder.
- A login is matched by its website, the form's address or the site's sign-in realm, and the
  user name. A password changed on two devices is a conflict you decide (`mydm-sync conflicts`).
- If you set a **primary password** in Firefox, give it for the run:
  `mydm-sync sync --firefox-password` (or `watch --firefox-password`). MyDM keeps it in memory
  only and never sends it. Without it, the status says the logins are locked and nothing else
  stops syncing.
- A profile that has never saved a login has no key yet: save one login in Firefox first.
- Firefox's breach alerts, the sites you told it never to save and the primary password itself
  are not synced.

## KeePass databases

A KeePass database is synced as the file it is. MyDM never opens it, never asks for its master
password and can't read an entry; the server holds the database wrapped in a second layer of
encryption it can't open either. The file name is what matches databases across devices, so
`Passwords.kdbx` in Documents on Windows is the same database as `~/Documents/Passwords.kdbx` on
Linux. On a device that doesn't have it yet it lands where a policy pattern points, else in
Documents.

```sh
mydm-sync keepass                                   # the databases you picked
mydm-sync keepass add ~/Documents/Passwords.kdbx    # add --key-file <file> where the policy allows
mydm-sync keepass remove Passwords.kdbx             # stops syncing everywhere; the files stay
mydm-sync keepass merge Passwords.kdbx              # merges the copies of your changes (KeePassXC)
```

- A database is written only when every part has arrived and the whole file checks out, by
  replacing the file in one step; the previous file is kept as `<name>.kdbx.mydm-bak`, and
  nothing is written while KeePass 2 is saving it. KeePassXC reloads a changed database by itself;
  KeePass 2 offers to.
- When the database was changed on two devices, the newer one wins and this device's own version
  is kept beside it as `<name> (this device, <date>).kdbx`. Where KeePassXC is installed,
  `mydm-sync keepass merge <name>` merges each copy into the database entry by entry with
  `keepassxc-cli merge` (the newer version of an entry wins, the older one goes into its history)
  and deletes the copy; KeePassXC asks for the master password itself, so MyDM still never sees
  it. Without KeePassXC, open the database in KeePass and use **File → Synchronize** with the
  copy, then delete the copy. Either way the merged database syncs at the next round.
- Databases up to 32 MB sync; remember each person's storage limit (10 MB by default) counts the
  whole file.
- Key files never sync unless the policy's **KeePass key files** lets the person choose them:
  a key file next to its database removes one of the two factors.

## A forgotten sync password

| The person has | What to do |
| --- | --- |
| A device that remembers the key | On that device, set a new sync password; nothing is lost |
| The recovery code | `mydm-sync unlock --recovery`, then set a new password |
| Neither | **Reset** (console, or `mydmctl user-sync reset <user>`): the encrypted data on the server is deleted. The person sets a new password on a device, and what is still on their devices is uploaded again |

There is no admin recovery: MyDM keeps no copy of the key.

## Adding apps

An app definition says where an app keeps its settings and which of them may sync. The built-in
ones are listed by `mydmctl user-sync apps`; upload your own as JSON (`mydmctl user-sync app-upload
<file>`, format in the [design](design/user-settings-sync.md#adding-apps-definitions-uploaded-by-admins)),
then add its ID to the policy's **Apps whose settings may sync**. Policies get the definitions when
they are next published.

## From the command line

```sh
mydmctl user-sync list                                   # who syncs, sizes, devices
mydmctl user-sync get alice                              # one person: limit, links, last 30 days
mydmctl user-sync limit alice --mb 50                    # or --clear
mydmctl user-sync group-limit Laptops --mb 20            # or --clear
mydmctl user-sync link-code alice
mydmctl user-sync links <device>
mydmctl user-sync link <device> --account alice --user alice
mydmctl user-sync unlink <device> --account alice
mydmctl user-sync reset alice --yes
mydmctl user-sync apps | app <id> | app-upload <file> | app-remove <id>
```

Permissions: `user_sync.view` (every built-in role), `user_sync.manage` (Owner, Admin, Helpdesk)
for limits, link codes, links and resets, and `user_sync.manage_apps` (Owner, Admin) for app
definitions. Every change is in the audit log.

## What admins can and cannot see

In the console, **Settings sync** (under Fleet) lists everyone who syncs with their storage, item
count, devices and last sync, the space used on the server, the limits per device group and the app
definitions (with **Upload a definition**). A device user's page has a **Settings sync** section
with their own limit, the accounts linked to them, **New link code**, the last 30 days and
**Reset**; a device's page lists the accounts linked on it, with **Link to a person** and
**Unlink**.

![The console's Settings sync page with three people syncing and a limit on one device group (sample data)](images/console-user-sync.png)


Admins see who syncs, on which devices, how much storage each person uses, item counts and daily
totals. They never see an item's content, its name (a bookmark's address, a token's host) or the
kind of data beyond what the person's devices report as counts. A reset deletes data without
reading it.

## Older agents and upgrading

Devices whose agent doesn't know the setting report it `unsupported`, which counts as compliant, and
simply don't sync. Upgrading the server adds the tables on start; devices get `mydm-sync` with the
agent update (MSI and `mydm-agent-desktop`), nothing to do by hand. Details in
[`docs/UPGRADING.md`](UPGRADING.md).
