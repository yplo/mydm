# Console look and feel: icons and layout

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The console should be quick to scan: icons where they carry meaning, plain language everywhere, and
no dependency on anything outside the MDM (offline sites get the same console).

**Icons:**

- **Navigation and actions:** one bundled SVG icon set (an open-source line-icon set such as Lucide,
  shipped inside the console build, never loaded from a CDN), used for the side navigation (devices,
  groups, policies, enrollment, apps, keys, access, audit), command buttons (lock, sync, restart,
  message, wipe, unenroll) and status (compliant, failed, pending, offline, retired).
- **Platforms:** Android, Windows and Linux badges on devices, settings, policies and app rows,
  with a distribution mark for Linux devices (Ubuntu, Rocky, Debian…) from the inventory.
- **App icons:** taken from the package when it is uploaded or first reported, stored in the content
  store by SHA-256 and served from `/api/v1/app-icons/{sha256}`: Android from the APK's launcher icon
  (adaptive icons rendered to PNG), Windows from the MSI's or EXE's icon resource, Linux from the
  package's desktop file icon or a generic package icon. The agents report an icon hash with each
  app in the inventory and upload the icon once on request, so the server never fetches icons from
  the internet. Apps without one get a coloured letter tile.
- **Device models:** a small device-type icon (phone, tablet, laptop, desktop, server, VM) from the
  inventory's form factor and hypervisor detection.

**Layout:**

- Dashboard home: device counts by platform and compliance, devices not seen for a while,
  certificates and keys expiring, pending approvals, recent failed commands. Built 16 Dec 2026
  (`feature/fleet-dashboard`): `#/dashboard` is the home page (`console/src/dashboard.tsx`), from one
  read-only call `GET /api/v1/dashboard` (`mdm-api/src/dashboard.rs`, `device.view`, the caller's
  device groups only) with the device counts and the compliance profile rates; devices not seen for
  the setting `devices.not_seen_days`. **Needs attention** holds certificates and keys,
  approvals and failed commands. Tiles at 0 are hidden, there and among the device tiles (the total
  stays); with nothing left the section says so (owner, 20 Dec 2026).
- Lists with filters as chips, saved views, column chooser, CSV export, and bulk actions with a
  confirmation that names the count.
- Device page in tabs (overview, settings and compliance, apps, inventory, commands, history) with
  the identity block (serial, asset tag, IMEIs, model) at the top.
- Dark mode following the browser setting, with QR codes always on white (AGENTS.md rule).
- Keyboard shortcuts for search and navigation; accessible colours and labels (WCAG 2.1 AA).

<!-- toc:begin -->
**Contents**

- [Build spec: app icons from packages](#build-spec-app-icons-from-packages)
- [Build spec: sharper icons](#build-spec-sharper-icons)
- [Build spec: substitute icons](#build-spec-substitute-icons)
- [Build spec: icon queue, sizes and refresh](#build-spec-icon-queue-sizes-and-refresh)
- [Build spec: icons of installed apps](#build-spec-icons-of-installed-apps)
<!-- toc:end -->

## Build spec: app icons from packages

*19 Dec 2026, branch `feature/package-icons`; carries out "App icons" above for packages the server holds. Icons that agents report from installed apps are not part of it. When packages are read, the sizes and the refresh changed with ["Build spec: icon queue, sizes and refresh"](#build-spec-icon-queue-sizes-and-refresh).*

**What it does.** An app without an icon from its feed gets the one inside its package, in the console and in every App Store. It also works for packages that were on the server before the upgrade.

| Package | Where the icon comes from |
| --- | --- |
| APK | The manifest's `android:icon`: the sharpest ready-made picture, else the adaptive icon (background and foreground, also vector drawings) drawn by the server on a rounded square |
| EXE | An installer gives the icon of the app in it ("Inside installers" below); any other program, or an installer whose files can't be read, the first icon group of its own resources |
| MSI | That of the program with the most different icons it installs, read out of the cabinets inside the MSI; without one, the icon Windows lists the app with (`ARPPRODUCTICON`), else the first of the package's `Icon` table. The listed icon comes second because it can be a picture of the installer (PuTTY, Notepad++). Between programs with as many icons, the one behind a shortcut, then one named like the product, then the largest. At most 60 programs |
| .deb, .rpm | The icon named by the package's first visible desktop file, from the `hicolor` theme or `/usr/share/pixmaps` |

**Reading** (`server/crates/mdm-pkgicon`). Packages come from outside, so nothing in them is trusted: every size is checked before it is used, archives are read as a stream that stops at a limit, a drawing passes a gate before it is drawn (below), and the picture is always drawn again as a PNG of at most 512 pixels. No file from a package is ever served as it is. Whatever can't be read gives no icon, never an error for the upload.

**A process of its own** (review, 20 Dec 2026). Running out of memory or stack, or a decoder that never ends, can't be caught inside a process, so `mdm-api` starts itself again for each package (`mdm-api read-package-icon <file>`, `package_icons::read_apart`, `mdm_pkgicon::limits`). That process gets an empty environment (no database address, no key), 768 MB of memory, 60 seconds of work without the waits for storage, and 15 minutes in all; it writes the pictures to its standard output and ends. However it ends, the package has no icon and the server goes on; only when storage failed is the package tried again. The limits inside stay, so that an icon is found in most packages that are damaged or odd: all decoders and archives inside archives share 320 MB, an archive has at most 200,000 files, and zip archives are read by a small reader of our own (`zipped.rs`), since the library makes room for as many files as an archive claims to have.

**Inside installers** (`mdm_pkgicon::inside`; owner, 19 Dec 2026). An installer's own icon is often that of the tool it was made with, so every program in it is looked at and **the one with the most different icons** gives the app's: the app itself has more (its toolbar, its file types) than the tools beside it. DLLs never count. The archives in an EXE are found by their first bytes, not by the installer's name:

| Made with | How its files are read |
| --- | --- |
| NSIS | The stream after its first header, packed as a whole or file by file, with LZMA or Deflate. Not read: its bzip2, which is a form of its own |
| Inno Setup | The stream behind the mark `zlb`, packed with LZMA, LZMA2 or zlib. The list of files has another form in every version, so programs are found by their headers; the call addresses Inno Setup rewrites are put back first. Not read: bzip2, and installers with files beside the EXE |
| WiX bundles, IExpress | The cabinets in them, and the MSIs and programs in those |
| 7-Zip (Firefox, Thunderbird) | LZMA, LZMA2 and Deflate with the filters for x86, Arm64 and BCJ2. Not read: PPMd, bzip2, encrypted archives |
| Zip (Squirrel), an MSI behind a program | As such |

An archive in an archive is read up to three deep and 128 MB. The search of one package ends after 15 seconds of work or 4 GB unpacked, with the best icon so far. Waiting for the disk is not counted (up to 10 minutes), or an app would get another icon on slow storage. Nothing unpacked is kept or run, only a program's resources are held in memory, and a decoder may ask for 130 MB at most.

**Drawings** (`mdm_pkgicon::svg`, also for web app icons). A few hundred bytes of SVG can ask for gigabytes, or for nesting deep enough to end the server (found in review, 19 Dec 2026), so its nesting is counted in the text before any library sees it (the XML parser overflows too), then it is read as plain XML and refused unless every element is on a list, with at most 4,000 elements, 24 inside each other, 6 layers (opacity, clipping) inside each other and no references outside the file. From packages and sites only plain shapes, gradients and clip paths are allowed; what an admin uploads may also have copies, masks, patterns and shadows, counted as if they were written out. Markers and dashed lines are refused everywhere. An ID may be used once, only elements of SVG count for it, and a style with a comment or an escape is refused: each could make a clip path pass for a gradient.

**Storing.** Table `package_icons` (migration `20261219000400`): one row per package looked at, with the icon's SHA-256 or empty when there is none. The row is written before the package is read and gets its `checked_at` afterwards, so a package that ended the server is not read forever (three attempts since the queue). The row goes away with its package. The package's hash is in the column `package`, not `…sha256`, because the nightly cleanup takes every column with such a name for a file in use. `apps.icon_sha256` stays the feed's: a remote staging machine writes it.

**Which icon an app shows:** its feed's; else that of its newest package that has one (uploaded versions by version code, then feed versions by when they were first seen).

**An app without any icon** (owner, 19 Dec 2026) gets the icon for its category from the App Store's sets (`mdm_core::store_icons`, [styles](icon-styles.md)). Without a category that says a kind, a bundled list of well-known apps decides by the name (`schema/app-icons`: about 1,200 names sorted by hand, about 8,000 from the winget, Chocolatey and Linux package lists; [rules](../../schema/app-icons/README.md)); the pictures are MyDM's own drawings, never a maker's logo. (The well-known apps of the [substitute icons](#build-spec-substitute-icons) are the exception, owner, 26 Dec 2026.) Server, desktop stores and Android use the same list. `GET /api/v1/apps/{id}/icon` answers with it, from the set for the app's platform (Windows 11, Material, GNOME); `icon_sha256` stays empty, so a caller can tell. The App Stores on devices use the set their policy names, now also the WinUI 3 store, which showed the first letter before.

**When.** In the background, through the [queue](#build-spec-icon-queue-sizes-and-refresh). Packages that aren't kept on the server (pass-through) are left out.

**In policies.** Publishing writes `mdm.icon` as before (contract §25). An app offered without a catalogue entry (an uploaded desktop package) now gets its own package's icon. Policies already published get a changed icon in a new version ([below](#build-spec-icon-queue-sizes-and-refresh)).

**Older agents** already show `mdm.icon` or ignore it. Nothing changes on devices.

## Build spec: sharper icons

*20 Dec 2026, branch `feature/sharper-icons`; asked for by the owner ("is it possible to replace low resolution icons with existing present icons?"). Migration `20261220000200`.*

**What it does.** Some feeds give an icon of 16 to 48 pixels, which looks blurred in the console and the App Stores. Such an app shows the largest real icon the server already has for the same app. Nothing is downloaded for it.

| The app's own icon (feed, else newest package) | It shows |
| --- | --- |
| 128 pixels or more on its shorter side, or a size its header doesn't say | Its own icon |
| Under 128 pixels | The largest of: the icons in any of its packages, then, under 64 pixels, the icons of the same app on another platform. Only one with more pixels than its own, and at least 32 |
| 32 to 127 pixels, nothing larger | Its own icon |
| Under 32 pixels, nothing larger | MyDM's drawing for its category or name, as for an app without any icon |

**The same app** means the group the catalog shows ([One app, several platforms](app-lifecycle-and-internal-app-store.md)), but only where the app is a known one (`schema/app-families/known.json`, application templates) or an admin chose the group. Two apps that merely have the same name may be different, and a wrong icon is worse than a small one.

**How.** `mdm-api/src/sharper_icons.rs` runs once a minute after the look at packages. It reads the size of each new icon from its header without decoding the picture (`mdm_feeds::matching::icon_px`) into `icon_sizes`, and writes the choice to the app: `apps.better_icon_sha256`, or `icon_too_small`. The app's own icon stays stored, so the choice is made again when the feed brings a better one, a package arrives or the group changes. The package of an app whose feed icon is small is now looked at too, as for an app without one. Every reader gets the choice through `app_icon_sql!`, so console, App Stores and publishing agree.

**In policies.** Publishing writes the icon the app shows at that moment; published versions keep theirs until the next one, as before.

**Older agents** show the icon they are given. Nothing changes on devices.

**Left out.** Enlarging a small icon by calculation (it stays blurred), and looking for larger icons on the internet.

## Build spec: substitute icons

*26 Dec 2026, branch `feature/substitute-icons`; asked for by the owner: sharp icons that come with MyDM for the 100 most used apps that have a small icon or none, "real logo if allowed, else a drawing", then "follow the original icons but rerender". Migrations `20261230001300` and `20261230001400`. No agent change, secret or port.*

**What it does.** 167 well-known apps are in [`schema/app-logos`](../../schema/app-logos/README.md): the 100 most used across Windows, Linux and Android whose own icon is missing, under 128 pixels or on a solid background, and 67 more. The owner decided on 26 Dec 2026 that they follow the original icons, drawn new, and that an app whose maker's rules don't allow that gets a general icon. So each is one of three kinds:

| Kind | Shows | Apps |
| --- | --- | --- |
| `logo` | The project's own file, unchanged, where its licence and rules let MyDM pass it on | 52 |
| `redrawn` | MyDM's drawing after the app's icon, where no rule speaks against it | 42 |
| `generic` | The icon for the kind of app in the style of its platform, where the rules allow neither | 73 |

The entry holds the sentence that decides, its page and the day it was read. [How they were chosen, and each maker's rule](../../schema/app-logos/SURVEY.md), and [where the logos come from](../../schema/app-logos/THIRD-PARTY.md).

**Solid backgrounds** (`mdm_pkgicon::raster::solid`). A picture without any transparent part counts, and one whose four corners and nine tenths of the edge are opaque and nearly of one colour. A JPEG always does. An icon that fills the picture with rounded corners doesn't, nor does an Android icon in layers, which MyDM draws with rounded corners. The answer is measured once with the size and kept in `icon_sizes.solid`; icons measured before the upgrade are looked at once more.

**Which icon an app shows**, the first that applies:

1. Its own icon of 128 pixels or more without a solid background, from the feed or the package.
2. The largest such icon from its packages, or from the same app elsewhere ([sharper icons](#build-spec-sharper-icons)). An app without any icon asks elsewhere too, and so does one with 64 to 127 pixels before it gets a drawing. So VLC from Ubuntu shows the real cone when the catalogue also has VLC for Windows. An app whose feed icon has a solid background, as F-Droid's often have, takes the one from its own package this way, whatever app it is.
3. The bundled one.
4. Its own sharp one on a solid background. A real icon goes before the one for its kind, so Microsoft Teams from a Windows feed keeps its own, while from Google Play, which gives MyDM no icon, it shows the one for its kind.
5. For `generic`, the icon for its kind.
6. A larger real one, or its own small one.
7. MyDM's icon for its category.

Places 3 and 5 are only for the apps in the list. An entry with `over_small: false` leaves it out while the app has anything of its own to show.

The choice is made again every minute with the others, so a sharp icon of the app's own takes over by itself as soon as a feed or package brings one.

**Which app is meant** is decided by the package it is tracked from: the ID on winget, Chocolatey, F-Droid or in a Linux repository, and only where the feed's address is one of the presets (`schema/feeds/presets.json`). A name never counts, so a program that only calls itself 7-Zip doesn't get 7-Zip's icon, and neither does the same ID on a feed an admin added. An uploaded package gets none: nothing in it proves whose it is before it is installed. An app from Google Play is known by its package name there (`play:<package>`), and one added by that name alone also gets its usual name from the list.

**The same app elsewhere** also means two packages of one entry in the bundled list, whatever the setting says. For an app without an icon, and before a drawing, both apps must be known by their package on a public feed; for one with a small icon a known name is enough, as before.

**Known limit.** Some installers carry only the icon of the tool that made them, such as a disc or a box. Under 128 pixels it gives way like any small icon. From 128 pixels on it counts as the app's own: MyDM can't safely tell it from a real one, and a wrong guess would hide a real logo. An icon in the feed goes first in that case.

**How.** `mdm-api/src/substitute_icons.rs` reads the list at start (crate `mdm-app-logos`) from `MDM_APP_LOGOS_DIR` (in the image `/usr/share/mdm/app-logos`; without the folder there are none). A picture is drawn when an app first needs it, only if its SHA-256 is the one in the list, and stored in every size like an icon from a package. `apps.better_icon_sha256` then names it and `apps.substitute_icon` its key, which the console shows as a hint on the app's page. App Stores and policies get it like any other icon.

**Unapproved apps** (27 Dec 2026). The list a device asks for (`GET /device/v1/store/catalog`, contract §25) carries the bundled icon of each package it sends, as one PNG of 128 pixels, or the name of the picture for its kind. `mdm-device/src/catalog_icons.rs` draws an icon when it is needed first and keeps it in memory; it reads nothing from the database or the picture store, so a device learns nothing about an app that the list didn't say before. A page has 200 items at most, and with every bundled icon on it stays under 2 MB (test `unapproved_apps_show_a_bundled_icon`). The setting **Sharp icons from MyDM** turns these pictures off too. The real icon of an app that is tracked already is a later step (TODO.md).

**Licences.** The pictures are separate files in the image, never part of a program, with the licence texts, the source of each logo, and the project's own file where MyDM converted it.

**Off** with the setting **Sharp icons from MyDM** (`app_icons.substitutes`, on by default).

**Left out.** Fetching logos from the internet, pictures from icon collections, and drawings after a logo whose rules forbid it. Google Play apps have no icon of their own on the server, which doesn't contact Google; Google's Android Management API would give one (TODO.md).

## Build spec: icon queue, sizes and refresh

*25 Dec 2026, branch `feature/app-store-icons`; asked for by the owner: icons for the App Store, cached and refreshed, as queued background work, large apps when the server is idle and has memory, the highest resolution there is, kept in the database. Migration `20261230000200`. Security path: MyDM signs policy versions by itself (below), owner approved 26 Dec 2026, on by default.*

**What changes.**

| | Before | Now |
| --- | --- | --- |
| When a package is read | While the upload or the publishing waited, up to 20 seconds | In the background; nothing waits for it |
| Large packages | Not over 512 MB | Any size, when the server has little else to do |
| Size of an icon | One picture of at most 256 pixels | Every size in the package up to 512 pixels, the largest shown |
| Where it is kept | A file in the content store | Also in the database, in every size |
| Refresh | Only when a new version came | New versions, a better reader, and the feeds' pictures every 30 days |
| App Stores on devices | With the next version of the policy that an admin publishes | By themselves within minutes |

**The queue** (table `package_jobs`, `mdm_db::package_jobs`, `mdm-api/src/package_icons.rs`). A package is queued when it is uploaded, offered by a policy that is published, or found by the look once a minute (apps without an icon, or with a small one). Its row says why it still waits and goes away once it was read. It is in the database, so it survives a restart. Two run side by side, one for small packages and one for large, each reading one package at a time. A server that takes a package holds it for a time longer than its reader may live; if that server ends, the package is taken again, at most three times.

| State | Meaning |
| --- | --- |
| `queued` | Next in line |
| `busy` | Large, and the processors are used by half or more |
| `memory` | Too little memory is free |
| `reading` | Being read |
| `retry` | Storage failed; tried again after ten minutes, without end |

**Large packages** (`app_icons.large_mb`, 256 MB) are read only while the processors are used by less than half and 1 GB of memory is free: 768 MB for the reader, as before, and 256 MB left alone. In a container with a memory limit, free means free below that limit (`server_load.rs`). A server that is never quiet must not keep them forever, so after `app_icons.large_wait_hours` (24) a large package is read with whatever memory is free, from 128 MB on; the reader can't take more than it is given. When that wasn't enough, the refresh tries again. A large package gets eight times the usual work time. Small packages only need the memory. **Read now** in the console (`POST /api/v1/package-jobs/{package}/run`, audited) skips the wait for a quiet server.

**Other work on whole installers.** Reading an installer's name, version and product code happens at upload and in staging, and it used to load .deb, .rpm and EXE files into memory (up to 512 MB, without a limit at upload). `mdm_pkginfo::inspect_path` now reads what it needs from the file: at most 64 MB of an EXE or .rpm, the version resource of a larger EXE where it lies, and the control file of a .deb. This needs no queue, and packages over 512 MB get their details too. Staging reads an APK from its file as well.

**Sizes** (`mdm-pkgicon`, `READER` 3). An `.ico` or program gives each of its sizes, an APK those of each screen density or its adaptive icon drawn at 512, Linux packages each size of their theme icon (PNG, SVG or XPM), an SVG drawn at 512. All are drawn again as square PNGs, at most twelve and 512 pixels, and none is enlarged. An icon without a size up to 128 gets one of 128, so lists don't load large pictures. Agents take icons up to 512 KB; a larger picture falls back to 256 pixels. The reader hands them all over in one answer. An icon's identity stays the SHA-256 of its largest picture. The others are in `icon_pictures`, and `GET /api/v1/apps/{id}/icon?px=N` answers the smallest with at least N pixels. The largest is also a file in the content store, where devices fetch it; once a day a missing file is written again from the database. Icons from feeds are copied into the table as well.

**Refresh.**

- A package never changes, so its icon is read again only by a newer reader (`package_icons.reader`; raise `READER` when icons get better) or when its reading was cut short (`again`).
- Staging fetches a feed's icon again after `app_icons.refresh_days` (30; 0 never): the address stays the same when the maker changes the picture. When that fails the icon stays, and it is tried again a day later (`apps.icon_checked_at`).
- The icon an app has is shown until there is another. A package that can't be read never takes one away.

**In policies** (`app_icon_publish.rs`; since 26 Dec 2026 also for apps a policy installs or upgrades by itself, `store_requests.rs` `WITH_ICON`). A policy may be published before its app's icon was read, and icons change. Every five minutes the assigned policies are compared with the icons; one that offers an app with another icon gets a new signed version in which **only `mdm.icon` differs**, and its groups move to it. As with [web app icons](../WEB-APPS.md), policies with a draft, or with a newer version that isn't assigned, are left alone. While small packages wait, up to three rounds are skipped, so that icons that arrive together make one version. The actor in the audit log is `system:app-icons`. The setting `app_icons.publish` turns it off. An icon can only come from a package on this server or a feed it follows, drawn again or checked as before, never from a device.

**The sharper icon.** An own icon under 128 pixels (was 64) gives way to a larger one from the app's own packages. One of the same app on another platform still replaces only icons under 64: a wrong icon is worse than a small one.

**Older agents** on Windows and Linux already show `mdm.icon` of any size up to 512 KB; nothing changes there.

**Android** (26 Dec 2026, branch `feature/android-store-icons`; no server or contract change). The phone's App Store used the icon Android has for an installed app and the category's drawing for every other one: it never read `mdm.icon`. Now an app that isn't installed shows the policy's icon (`backend/StoreAppIcons`, decisions in `core/AppIcons`).

- The icons of the offered apps (`AVAILABLE`, built for the phone's processor) are downloaded at the end of each sync, after every setting, and when the store is opened while some are missing. They come from the content store with the phone's own credential, like packages.
- An icon is kept under its SHA-256 in the agent's private files. It is taken only up to 512 KB and with that hash, which is checked again each time it is read from there. All of them together take at most 64 MB.
- It is decoded no larger than the list needs, and a picture with an edge over 4,096 pixels not at all.
- The store list and the **History** page take the icon the same way. The phone notes which app has which icon, so the history keeps the picture of an app that no policy offers any more; that note and the files stay on the phone.
- Icons of apps that are neither offered nor in the history are removed at the next sync, and all of them when the phone leaves management.
- While an icon is missing or can't be used the category's drawing stays. An icon never changes the state of a setting.
- Apps from Google Play have no icon in the policy and keep the category's drawing. Older agents show the drawing for every app that isn't installed.

**Upgrade.** All packages with an icon are read again once, for the larger sizes. This happens in the queue, behind apps that have no icon yet. Policies that offer apps get one or more new versions while it runs.

## Build spec: icons of installed apps

*22 Dec 2026, built on branch `feature/installed-app-icons` (migration `20261223000600`, contract §62); not merged before the owner approves it. The "first reported" half of "App icons" above.*

**What it does.** Apps the server has no package for (installed by hand, by the PC's maker or by the system) show their own icon in a device's app list and on the Installed apps page, instead of MyDM's drawing for their name.

**How it runs.**

1. The agent gives each app in the inventory section `apps` an optional field `icon`: the SHA-256 of its icon as a PNG of at most 128 pixels. It works an icon out once per app version and remembers the hash, so an unchanged app costs nothing.
2. The server answers the inventory with `icons_wanted`: the hashes it doesn't have, at most 20 per report.
3. The agent sends those to a new route, `PUT /device/v1/app-icons/{sha256}`, at most 64 KB each. The server takes only a hash it asked this device for.
4. The server checks the hash, reads the picture in the same separate, limited process as icons from packages, draws it again and stores its own copy. A picture it can't read is remembered as such and never asked for again.

| System | Where the icon comes from |
| --- | --- |
| Windows | The first icon of the program or `.ico` file Windows lists the app with (`DisplayIcon`), below `Program Files` or `Windows\Installer`. Store apps aren't in the inventory's app list, so they have none |
| Linux, FreeBSD | The PNG in the `hicolor` theme or `/usr/share/pixmaps` that the app's desktop file names; SVGs are left out |
| Android | The launcher icon, drawn by Android |

**Security.** The agent runs as SYSTEM or root, so it reads only files that ordinary users can't change (`Program Files`, `/usr`), with fixed limits; an app installed in a person's own folder keeps the drawing. A device can send a misleading picture, so a reported icon is shown **only in lists of installed apps**, never in the catalog, an App Store or a policy. A device's own list shows what that device reported; the Installed apps page shows the icon most devices report for the app.

**Privacy.** Nothing new is learnt: only apps the inventory already names get an icon. On personal phones that is the work profile alone, on the device and again on the server.

**Settings.** `inventory.app_icons` (Admin, on) turns it off for everyone. At most 5,000 reported icons are kept; the nightly cleanup removes those no app has named for 30 days.

**Compatibility.** `icon` and `icons_wanted` are optional. An older agent sends no hash and its apps keep the drawing; an older server never asks. A changed icon alone is no line in the device's timeline. One new table, no new port, variable or secret.

**Tests.** Unwanted, too large, damaged and mislabelled uploads refused; an agent without the field; a personal phone; lab runs on Windows 11, Ubuntu and the emulator.

**As built.** The pictures are kept in the table `reported_icons`, not in the content store, so no policy or catalog app can name one. `mdm-device` checks a picture only from outside (hash, size, PNG header); `mdm-api` reads it in the process icons from packages use (`app_icons.rs`, `package_icons::read_picture`). An app without a reported icon shows MyDM's drawing for its name in the same lists (`GET /api/v1/installed-apps/icon`).

```mermaid
stateDiagram-v2
  [*] --> wanted: a device's app list names an icon the server lacks
  wanted --> wanted: no picture for a day, another device is asked
  wanted --> uploaded: PUT with the right hash and a small PNG
  wanted --> unreadable: the right hash, but no such PNG
  uploaded --> ready: drawn again by mdm-api
  uploaded --> unreadable: it can't be read
  ready --> [*]: no device has named it for 30 days
  unreadable --> [*]: no device has named it for 30 days
```

**Decision for the owner:** build it as above (recommended), or keep MyDM's drawings for apps without a package.
