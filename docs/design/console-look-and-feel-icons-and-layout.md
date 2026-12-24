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
- [Build spec: icons of installed apps](#build-spec-icons-of-installed-apps)
<!-- toc:end -->

## Build spec: app icons from packages

*19 Dec 2026, branch `feature/package-icons`; carries out "App icons" above for packages the server holds. Icons that agents report from installed apps are not part of it.*

**What it does.** An app without an icon from its feed gets the one inside its package, in the console and in every App Store. It also works for packages that were on the server before the upgrade.

| Package | Where the icon comes from |
| --- | --- |
| APK | The manifest's `android:icon`: the sharpest ready-made picture, else the adaptive icon (background and foreground, also vector drawings) drawn by the server on a rounded square |
| EXE | An installer gives the icon of the app in it ("Inside installers" below); any other program, or an installer whose files can't be read, the first icon group of its own resources |
| MSI | That of the program with the most different icons it installs, read out of the cabinets inside the MSI; without one, the icon Windows lists the app with (`ARPPRODUCTICON`), else the first of the package's `Icon` table. The listed icon comes second because it can be a picture of the installer (PuTTY, Notepad++). Between programs with as many icons, the one behind a shortcut, then one named like the product, then the largest. At most 60 programs |
| .deb, .rpm | The icon named by the package's first visible desktop file, from the `hicolor` theme or `/usr/share/pixmaps` |

**Reading** (`server/crates/mdm-pkgicon`). Packages come from outside, so nothing in them is trusted: every size is checked before it is used, archives are read as a stream that stops at a limit, a drawing passes a gate before it is drawn (below), and the picture is always drawn again as a PNG of at most 256 pixels. No file from a package is ever served as it is. Whatever can't be read gives no icon, never an error for the upload.

**A process of its own** (review, 20 Dec 2026). Running out of memory or stack, or a decoder that never ends, can't be caught inside a process, so `mdm-api` starts itself again for each package (`mdm-api read-package-icon <file>`, `package_icons::read_apart`, `mdm_pkgicon::limits`). That process gets an empty environment (no database address, no key), 768 MB of memory, 60 seconds of work without the waits for storage, and 15 minutes in all; it writes the picture to its standard output and ends. However it ends, the package has no icon and the server goes on; only when storage failed is the package tried again. The limits inside stay, so that an icon is found in most packages that are damaged or odd: all decoders and archives inside archives share 320 MB, an archive has at most 200,000 files, and zip archives are read by a small reader of our own (`zipped.rs`), since the library makes room for as many files as an archive claims to have.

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

**Storing.** Table `package_icons` (migration `20261219000400`): one row per package looked at, with the icon's SHA-256 or empty when there is none. The row is written before the package is read and gets its `checked_at` afterwards, so a package that ended the server is never read again. The row goes away with its package. The package's hash is in the column `package`, not `…sha256`, because the nightly cleanup takes every column with such a name for a file in use. `apps.icon_sha256` stays the feed's: a remote staging machine writes it.

**Which icon an app shows:** its feed's; else that of its newest package that has one (uploaded versions by version code, then feed versions by when they were first seen).

**An app without any icon** (owner, 19 Dec 2026) gets the icon for its category from the App Store's sets (`mdm_core::store_icons`, [styles](icon-styles.md)). Without a category that says a kind, a bundled list of well-known apps decides by the name (`schema/app-icons`: about 1,200 names sorted by hand, about 8,000 from the winget, Chocolatey and Linux package lists; [rules](../../schema/app-icons/README.md)); the pictures are MyDM's own drawings, never a maker's logo. Server, desktop stores and Android use the same list. `GET /api/v1/apps/{id}/icon` answers with it, from the set for the app's platform (Windows 11, Material, GNOME); `icon_sha256` stays empty, so a caller can tell. The App Stores on devices use the set their policy names, now also the WinUI 3 store, which showed the first letter before.

**When.** An upload is looked at before it is answered (`icon_sha256` in the answer), and a package a policy offers when the policy is published. Both wait 20 seconds at most; a slower package is finished in the background. `mdm-api/src/package_icons.rs` looks once a minute for apps without an icon whose newest package wasn't looked at yet, one package at a time. Packages that aren't kept on the server (pass-through) and files over 512 MB are left out.

**In policies.** Publishing writes `mdm.icon` as before (contract §25). An app offered without a catalogue entry (an uploaded desktop package) now gets its own package's icon. Policies already published keep what they have until their next version.

**Older agents** already show `mdm.icon` or ignore it. Nothing changes on devices.

## Build spec: sharper icons

*20 Dec 2026, branch `feature/sharper-icons`; asked for by the owner ("is it possible to replace low resolution icons with existing present icons?"). Migration `20261220000200`.*

**What it does.** Some feeds give an icon of 16 to 48 pixels, which looks blurred in the console and the App Stores. Such an app shows the largest real icon the server already has for the same app. Nothing is downloaded for it.

| The app's own icon (feed, else newest package) | It shows |
| --- | --- |
| 64 pixels or more on its shorter side, or a size its header doesn't say | Its own icon |
| Under 64 pixels | The largest of: the icons in any of its packages, then the icons of the same app on another platform. Only one with more pixels than its own, and at least 32 |
| 32 to 63 pixels, nothing larger | Its own icon |
| Under 32 pixels, nothing larger | MyDM's drawing for its category or name, as for an app without any icon |

**The same app** means the group the catalog shows ([One app, several platforms](app-lifecycle-and-internal-app-store.md)), but only where the app is a known one (`schema/app-families/known.json`, application templates) or an admin chose the group. Two apps that merely have the same name may be different, and a wrong icon is worse than a small one.

**How.** `mdm-api/src/sharper_icons.rs` runs once a minute after the look at packages. It reads the size of each new icon from its header without decoding the picture (`mdm_feeds::matching::icon_px`) into `icon_sizes`, and writes the choice to the app: `apps.better_icon_sha256`, or `icon_too_small`. The app's own icon stays stored, so the choice is made again when the feed brings a better one, a package arrives or the group changes. The package of an app whose feed icon is small is now looked at too, as for an app without one. Every reader gets the choice through `app_icon_sql!`, so console, App Stores and publishing agree.

**In policies.** Publishing writes the icon the app shows at that moment; published versions keep theirs until the next one, as before.

**Older agents** show the icon they are given. Nothing changes on devices.

**Left out.** Enlarging a small icon by calculation (it stays blurred), and looking for larger icons on the internet.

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
