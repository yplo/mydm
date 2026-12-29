# Application templates (pre-approved app bundles)

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


**Asked for by the owner** (3 Dec 2026): ready-made sets of free applications an admin applies to a device group in one step, with the apps pre-approved. Owner's choices (3 Dec 2026): separate templates for **open-source** and **free-of-charge** software; applying a template **offers** the apps in the group's App Store (users install what they need) rather than installing them everywhere; the sets include the **ArtCraft** apps from <https://getartcraft.com/> where they fit (office: WordCraft, GridCraft, DeckCraft, PdfCraft; graphics: PhotoCraft, LightCraft, VectorCraft, DesignCraft, TextureCraft, MaterialCraft; media: SoundCraft, FilmCraft, EffectCraft; engineering: CADCraft; open source, MIT OR Apache-2.0, still alpha; AniCraft and FigCraft are not in winget yet, ArtCraft Studio is left out because it renders with generative models); a **games** category with the stores' launchers (Steam, Epic Games, Ubisoft Connect, EA app, GOG GALAXY, Battle.net) and the open-source ones; an **entertainment** category for watching, listening and reading (MPC-HC by clsid2, VLC and others; streaming services' apps left out, their terms usually allow personal use only); and every app **linked** to its official page. **Status: spec approved by the owner 3 Dec 2026 with all four decisions as recommended; built on branch `feature/app-templates`** (migration `20261203000160`; `mdm-api/src/app_templates.rs`, console `appTemplates.tsx`, `mydmctl app-templates`; tests `app_templates` unit tests and `mdm-staging/tests/app_templates.rs`).

**Templates shipped** (`schema/app-templates/<id>.json`, `app_template_format` 1; embedded by `mdm-api` like the policy templates):

| Template | Apps | Notes |
| --- | --- | --- |
| `development-oss` | VSCodium, IntelliJ IDEA Community, Eclipse (Java, C/C++), Notepad++ (Linux: Geany), LLVM/Clang, build essentials (Windows: MSYS2), CMake, Ninja, Git, TortoiseGit (Linux: RabbitVCS), Python, Java 21, Node.js, Go, Rust, WinMerge (Linux: Meld), ImHex (Debian/Ubuntu: Okteta), DBeaver, Podman, Wireshark | asked for: VS Code, IntelliJ, Eclipse, LLVM, build essentials, WinMerge and the Linux equivalents, a hex editor, Notepad++, TortoiseGit and RabbitVCS (15 Dec 2026) |
| `development-free` | the above with Visual Studio Code instead of VSCodium, plus HxD and Android Studio | |
| `office-oss` | LibreOffice, WordCraft, GridCraft, DeckCraft, PdfCraft, ONLYOFFICE, SumatraPDF (Linux: Okular), PDFsam (Linux: PDF Arranger), Thunderbird, Firefox, KeePassXC, 7-Zip, Joplin | asked for: ArtCraft, LibreOffice |
| `office-free` | the above plus Adobe Acrobat Reader and Google Chrome | |
| `graphics-oss` | PhotoCraft, LightCraft, VectorCraft, DesignCraft, TextureCraft, MaterialCraft, GIMP, Krita, darktable, Inkscape, Scribus, Blender | asked for: ArtCraft |
| `graphics-free` | the above plus Affinity and Paint.NET | |
| `media-oss` | VLC, HandBrake, Audacity, SoundCraft, OBS Studio, Shotcut, Kdenlive, FilmCraft, EffectCraft | suggested category |
| `engineering-oss` | FreeCAD, LibreCAD, OpenSCAD, CADCraft, KiCad | suggested category |
| `it-admin-oss` | PuTTY, WinSCP (Linux: FileZilla), Remmina, Wireshark, KeePassXC, 7-Zip, PowerToys | suggested category |
| `it-admin-free` | the above plus the Sysinternals Suite | suggested category |
| `science-oss` | Python, R, RStudio, GNU Octave, Jupyter, QGIS | suggested category |
| `games-oss` | Heroic Games Launcher (Epic, GOG and Amazon libraries), Playnite, itch, Lutris (Linux), SuperTuxKart, 0 A.D., Luanti | asked for: Heroic |
| `games-free` | Steam, Epic Games Launcher, Ubisoft Connect, EA app, GOG GALAXY, Battle.net, plus the open-source launchers and games | asked for: Steam, Epic, Ubisoft, EA |
| `entertainment-oss` | MPC-HC by clsid2 (Linux: mpv), VLC, SMPlayer, Kodi, Jellyfin Media Player, Audacious, Strawberry (Linux), gPodder, calibre | asked for: MPC-HC, VLC |
| `entertainment-free` | the above plus foobar2000 | |

Media, engineering and science have no free-of-charge variant: nothing free of charge but closed source adds to them. Game launchers download games from the internet and update themselves outside MyDM: the template installs and updates the launcher only, so sites that want them use it with the network and app control rules they choose (games themselves are not tracked). `schema/app-templates/README.md` lists all 98 apps with their links, licences, packages and templates. Not included on purpose: apps whose free licence excludes business use (IrfanView, XnView, Visual Studio Community beyond small teams), apps with no package in winget or the distributions, and Android apps (a later template type through F-Droid and Google Play feeds).

**Template format.** `id` (= file name), `name`, `category`, `licensing` (`open_source`: every app has an OSI licence, checked by a test; `freeware`: free of charge, some apps not open source), `description`, and `apps`, each with a stable `key`, `name`, `homepage` (the official page, opened by the checks; `homepage_linux` when Linux gets a different app, e.g. Meld for WinMerge), `licence` (SPDX expression, or `LicenseRef-…` for freeware), `licence_kind` (`open_source` or `freeware`), `group` (heading in the console), optional `maturity` (`alpha`, `beta`), optional `note`, and where it comes from: `windows.winget` (package ID) and `linux.apt` / `linux.dnf` (package names; several mean "all of these", e.g. `clang`, `lld`, `llvm`). An app may be Windows only or Linux only. Windows uses winget IDs only (one source keeps templates checkable; Chocolatey-only apps can be added later as `windows.chocolatey`). IDs and names were checked on 3 Dec 2026 against winget's source index, Debian 13 and Ubuntu 24.04 (madison) and Fedora 45 / EPEL 9 and 10 (mdapi).

**Applying a template** (`POST /api/v1/app-templates/{id}/apply`, `app.feed.manage` + `policy.publish`, unscoped caller): body `group_id`, `policy_id` (an existing policy assigned to the group, or none to create `Apps: <template name>` and assign it to the group), `feeds` (which of the site's feeds to use: `winget`, `apt`, `dnf` feed IDs; defaults to the only feed of that kind), `apps` (the keys to take; default every app whose `maturity` is unset, so alpha apps are opt-in), and `dry_run`. It then, per app and platform:
1. looks the package up in the chosen feed (staging's search, as the Package browser does; nothing new reaches the internet);
2. tracks it (`app_sources`) with **automatic approval**: new versions still wait out the quarantine and, where turned on, the malware scan, then are approved without an admin; an app already tracked keeps its own approval mode;
3. links copies already installed on the group's devices to the tracked package ("Installed apps linked to feed packages": by winget ID or package name, falling back to the display name), so devices that already have the app show it as installed in the App Store and get its updates instead of a second copy;
4. adds it to the policy as `desktop.store_app@1` (the existing `add-to-policy` with `mode` store) once its first version is approved, so the policy changes only through signed versions and the rollout rules.

The answer lists every app as `added`, `already_tracked`, `not_in_feed` (e.g. LibreOffice on Rocky 10, Firefox on Ubuntu, ArtCraft on Linux), `blocked` (blocklist match) or `skipped`, so the admin sees what the site's feeds can't supply. Applying is idempotent; applying again after adding a feed picks up what was missing. Removing a template's apps is the usual per-app removal: nothing is tied to the template after it is applied. Audited as `app_template.applied` with the template id, group and per-app outcome.

**Console:** App updates page, **Start from a template**: tiles by category with an "Open source" or "Free of charge" badge, then the app list grouped by `group` with each name linked to its `homepage`, licence, platforms, maturity badge (alpha apps unticked) and note; tracked apps from a template keep the link (shown on the app's page and in the App Store detail), a group and policy picker, a dry run showing what each feed has, and Apply. **mydmctl:** `app-templates list`, `app-templates show <id>`, `app-templates apply <id> --group … [--policy …] [--app key …] [--with-alpha] [--dry-run]`. `GET /api/v1/app-templates` (summary) and `/app-templates/{id}` (`app.view`).

**Older agents and offline sites.** Nothing new reaches devices: they get ordinary `desktop.store_app@1` settings, which every agent since the app store knows. An air-gapped site applies templates the same way against the feeds its bundles carry.

**Tests:** every template validates (format, unique keys, `open_source` templates hold only OSI licences, at least one platform per app, an `https://` homepage per app, `id` = file name); an `--ignored` test opens every link; an apply test against mock winget and apt feeds (found, not found, already tracked, blocked, dry run, idempotent); a staging test that a tracked template app passes quarantine and lands in the store setting; `mydmctl` tests. A CI job does not reach winget: an `--ignored` test re-checks the IDs against the live index.

**Decisions for the owner** (recommended first):
1. Quarantine on template apps: keep it (recommended: a fresh upstream release still waits its watch time and scan), or approve the current version at once.
2. ArtCraft and other alpha apps: listed but unticked (recommended), or ticked like the rest.
3. Policy: one new policy per applied template (recommended: easy to see and remove), or add to a policy the admin picks.
4. Admin-made templates (save a group's apps as a template, import and export): later (recommended), or in this change. Built later: "Build spec: own templates" below.

## Build spec: own templates

Templates an admin makes (branch `feature/own-app-templates`, 27 Dec 2026; migration `20270101000500`; `mdm-api/src/own_app_templates.rs`, `mdm_db::own_app_templates`, console `ownTemplatesView.tsx`, `mydmctl app-templates`). They have the format above, are listed after the built-in ones with `own: true`, and `app_templates::apply` applies them: the same tracking, automatic approval, links, policy per template and group, and `app_template_items`.

**Making one.** `POST /api/v1/app-templates` stores a template. `POST /api/v1/app-templates/draft` makes one to look over first, from exactly one of `template` (a copy), `sources` (tracked apps) or `group_id` (what the group's merged policy offers as `desktop.store_app@1`), and stores nothing. A draft takes the name, licence and link of a package from the built-in templates where they have it, and puts an app's Windows and Linux packages together only where they say so. Apps that can't be in a template are listed in `skipped`: uploads, F-Droid and other feed kinds, and single lines of a package. How an app is tracked (approval rule, processor, installer kind) isn't part of a template.

**IDs** are `own-` and the name's letters and digits. No built-in template may start with `own-` (a test checks), so a later release can't collide with one. An ID that was ever stored or applied isn't given again, so a new template never takes over the groups of a deleted one. Names differ from every other template's, since the policy is named after the template.

**Fields own templates add to format 1** (older servers have no import, so nothing reads them wrongly): `windows.chocolatey` instead of `windows.winget`; `feeds` on an app, IDs of feed presets or names of this server's feeds, which limit the packages of their kind to those feeds; the value `other` for `category`, `licensing` and `licence_kind`; `homepage`, `licence` and `group` may be empty.

**Import** (`POST /api/v1/app-templates/import`) takes what `GET /api/v1/app-templates/{id}` answers and always adds a new template. It is checked like every other write: format, lengths, package names, `https` links without a user name, runtimes as in the built-in ones. **A template names feeds and never carries an address:** a feed that is neither a preset nor a feed of this server is refused by name, so a file can't bring in a new source of software. A feed of the same name may be another feed on another server, which is why presets go by ID. Fields this server doesn't know are left out and listed in `ignored`.

**Changing or deleting one changes nothing on any device.** Applying keeps a copy of the apps the group got and of the keys the template had (`own_app_template_groups`). Apps still waiting for their first approved version are offered by that copy, also after the template was changed or deleted. `GET /api/v1/app-templates/{id}/groups` shows what is new, changed, gone and left out since; the admin applies again to add what is new. Apps no longer in the template stay in the group's policy until they are removed there. When applying again brings another package under the same key, a package still waiting for that key ends as `failed` with the reason. Deleting is final, so an export is the backup. `PUT` takes `If-Match` with the `revision`.

**Settings** in the policy are `tpl-<template id>-<key>`; built-in ones stay `tpl-<key>`. An app with several packages (Windows and Linux, or `clang`, `lld`, `llvm`) gets `-2`, `-3` for the further ones, for built-in templates too: before, they asked for one ID.

**Rights.** Making, changing, deleting, importing and drafting need `app.feed.manage` and a caller that isn't limited to some groups, as tracking does; a draft from a group also `policy.view`. Applying still needs `policy.publish` and `group.assign`. The groups list needs `group.view` and leaves out groups outside the caller's scope. Audited as `app_template.created`, `.imported`, `.updated` and `.deleted`. Both tables have forced row-level security, and `mdm-device` has no right to them. At most 200 own templates.

**Older agents** see ordinary app settings, as from built-in templates.

**Not built:** Android apps in templates, runtimes in the console's editor (they are kept when a template with them is copied), removing a template's apps from a group in one step.

**Tests:** `own_app_templates` unit tests (every built-in template passes the checks as a copy; what a file must not bring; differences; drafts), `mdm-staging/tests/app_templates.rs` `own_templates_apply_and_groups_keep_what_they_got`, `mdmctl` `manages_app_feeds`, console `ownTemplates.test.ts`.
