# User settings sync (end-to-end encrypted)

Design of one part of MyDM. **Status: approved by the owner on 5 Dec 2026 with all 17 decisions as recommended ("approve and make it extensible"); being built on `feature/user-sync`** (security path: client-side encryption, a new device API, a new local-socket area, linking OS accounts to device users). Branch `feature/user-sync`. The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items are in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [What it is](#what-it-is)
- [Lifecycle](#lifecycle)
- [What the server can and cannot see](#what-the-server-can-and-cannot-see)
- [Providers: what is synced](#providers-what-is-synced)
  - [Only essential files, on an allow-list](#only-essential-files-on-an-allow-list)
  - [Developer credentials](#developer-credentials)
  - [Browser bookmarks](#browser-bookmarks)
  - [Items with no place on a device](#items-with-no-place-on-a-device)
  - [Browser profiles](#browser-profiles)
  - [Browser settings](#browser-settings)
  - [Firefox saved logins](#firefox-saved-logins)
  - [KeePass](#keepass)
  - [Windows Credential Manager](#windows-credential-manager)
  - [Other apps' settings (WinMerge first)](#other-apps-settings-winmerge-first)
  - [Terminal and connection tools](#terminal-and-connection-tools)
  - [Adding apps: definitions uploaded by admins](#adding-apps-definitions-uploaded-by-admins)
  - [Recommended apps and developer logins](#recommended-apps-and-developer-logins)
  - [Code editors and IDEs](#code-editors-and-ides)
  - [Windows settings](#windows-settings)
  - [Pictures: wallpaper, lock screen, account picture](#pictures-wallpaper-lock-screen-account-picture)
  - [Android](#android)
  - [Not in the first step](#not-in-the-first-step)
- [The person's own choices](#the-persons-own-choices)
- [Across platforms](#across-platforms)
- [Cryptography](#cryptography)
  - [The sync password and the KDF](#the-sync-password-and-the-kdf)
  - [Keys and wrapping](#keys-and-wrapping)
  - [Items](#items)
  - [Remembering the key on a device](#remembering-the-key-on-a-device)
  - [Protection against a malicious server](#protection-against-a-malicious-server)
- [Password change, reset and a forgotten password](#password-change-reset-and-a-forgotten-password)
- [Conflicts and merging](#conflicts-and-merging)
  - [Merging KeePass databases](#merging-keepass-databases)
- [Who is the user on a device](#who-is-the-user-on-a-device)
- [Where the code runs](#where-the-code-runs)
- [Size limits](#size-limits)
- [Policy, server, API and RBAC](#policy-server-api-and-rbac)
- [Older agents and older servers (rule 5)](#older-agents-and-older-servers-rule-5)
- [Key rotation (rule 2)](#key-rotation-rule-2)
- [Build steps and exit tests](#build-steps-and-exit-tests)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## What it is

An opt-in feature that keeps a person's own settings in step across the devices they use: developer credentials (GitLab and GitHub tokens, git credential-helper logins, tokens kept as environment variables), browser bookmarks, settings and Firefox logins, KeePass databases, Windows Credential Manager entries, and Windows settings including the taskbar and Start pins. Each kind of data is a **provider**, so more can be added later without changing the server or the encryption.

- The admin turns it on per device group and chooses which providers are allowed. The person still opts in on each device; nothing is synced before they do.
- Everything is encrypted on the device with a key derived from the person's **sync password**. The server stores only ciphertext and cannot decrypt it, and neither can an admin.
- Each person may store at most **10 MB** of synced data (server setting, per-user override).
- It works offline: a device keeps its local copy, and changes are exchanged at the next sync.

Owner's asks (5 Dec 2026; also Windows Credential Manager, merging, Windows settings, browser profiles, WinMerge, terminal tools, VS Code and IntelliJ, below): sync developer credentials between a user's enrolled devices, end-to-end encrypted with a key derived from the user's personal password, 10 MB cap configurable by the admin; then "make the solution more generic, such as firefox settings or edge settings", "and bookmarks"; then "add firefox, keepass" (Firefox: bookmarks, settings and saved logins; KeePass: password databases and settings).

## Lifecycle

How settings sync goes from off to on for a person on a device, and what moves it between states (the tray's **Settings sync** tab shows the state).

```mermaid
stateDiagram-v2
    [*] --> Off: policy without desktop.user_sync@1, or an older agent or server
    Off --> NotLinked: policy turns sync on
    NotLinked --> NotSetUp: account linked to a MyDM user (mydm-sync link, or matched by sign-in)
    NotSetUp --> On: first device: person chooses a sync password (vault made, recovery key shown)
    NotSetUp --> Locked: vault exists already (another device set it up)
    Locked --> On: sync password typed (key opened, optionally remembered)
    On --> Locked: key forgotten (mydm-sync forget, password changed elsewhere)
    On --> On: round: read providers, merge with base, push compare-and-set, write when the app is closed
    On --> Conflict: both devices changed a secret field
    Conflict --> On: person resolves (keep mine, take theirs)
    On --> NotSetUp: mydm-sync reset (all items deleted on the server)
    On --> Off: policy drops the setting (local data and kept key removed)
    Locked --> Off: policy drops the setting
```

## What the server can and cannot see

| The server sees | The server never sees |
| --- | --- |
| That a person has turned sync on, on which devices, when each device synced | The sync password, the data key, any plaintext |
| How many items there are, their sizes, version numbers, which device wrote each, tombstones | Which provider an item belongs to, host names, user names, URLs, bookmark titles, setting names (item IDs are keyed hashes) |
| The KDF parameters and salt, the wrapped key blobs | Anything that would let it test a password guess cheaply (each guess costs one full Argon2id run) |

Admins can see usage, reset a person's data (delete it all) and change the size limit. They cannot read or restore it.

## Providers: what is synced

A provider is identified as `name@major` (rule 1: a new major for a breaking change of its item format). It knows how to read items from the local application, write them back, and what an item's natural key is. The provider name and natural key travel **inside** the ciphertext. A device that meets an item of a provider it doesn't know (an older version) leaves it alone and never deletes it.

| Provider | Windows | Linux | Android | Item = |
| --- | --- | --- | --- | --- |
| `git.credentials@1` | Yes | Yes | View and copy | one login (protocol, host, path if `useHttpPath`, username, secret) |
| `cli.tokens@1` | Yes | Yes | View and copy | one token of `gh` (github.com and GitHub Enterprise hosts) or `glab` (GitLab hosts) |
| `env.tokens@1` | Yes | Yes | View and copy | one environment variable (name and value) |
| `browser.bookmarks@1` | Firefox, Edge, Chrome, Chromium | Firefox, Chrome, Chromium, Edge | No | one bookmark or folder |
| `firefox.prefs@1` | Yes | Yes | No | one preference |
| `chromium.prefs@1` | Edge, Chrome, Chromium | Same | No | one preference |
| `firefox.logins@1` | Yes | Yes | No | one saved Firefox login (origin, form or HTTP realm, user name, password) |
| `keepass.databases@1` | KeePass 2, KeePassXC | KeePassXC, KeePass 2 (Mono) | View the file is there (opening it is KeePassDX's job) | one `.kdbx` file, stored in 160 KiB parts |
| `keepass.settings@1` | Yes | Yes | No | the KeePass or KeePassXC settings on the allow-list |
| `windows.credentials@1` | Yes | No | No | one Credential Manager entry (type, target, user name, secret) |
| `app.settings@1` | Yes | Yes | No | one allow-listed setting of an app described in `schema/user-sync/apps/` (first: WinMerge) |
| `personal.pictures@1` | wallpaper, lock screen, account picture | wallpaper, lock screen, account picture (GNOME, KDE, Xfce) | wallpaper, lock screen | one picture |
| `windows.settings@1` | Yes | No | No | one allow-listed per-user setting (theme, wallpaper, mouse, keyboard, region, Explorer, taskbar options) |
| `windows.shell_layout@1` | Windows 11 (Start and taskbar), Windows 10 and 7 (taskbar) | No | No | the taskbar pin list; the Start pin layout |

### Only essential files, on an allow-list

Owner, 5 Dec 2026: "whitelist and sync only essential files". No provider ever syncs a whole profile, folder or file it hasn't been told about. Each provider has a fixed list of the files (or keyring entries) it may read or write, and within them only the keys on its allow-list; everything else in a profile is never read for sync. The lists ship as data in `schema/user-sync/providers.json` (versioned with the provider's major, embedded in `mydm-sync`, shown read-only in the console), so a review can see exactly what is touched.

| Provider | The only files or stores it touches | What it takes from them |
| --- | --- | --- |
| `git.credentials@1` | the git credential helper protocol; Credential Manager targets `git:http(s)://…`; libsecret items with git's attributes; `~/.gitconfig` (one `credential.helper` line added) | logins only |
| `cli.tokens@1` | keyring entries `gh:<host>`; `glab` keyring entries, or `~/.config/glab-cli/config.yml` (Windows `%APPDATA%\glab-cli\config.yml`) | the `token` of each host, nothing else in the file |
| `env.tokens@1` | none read; writes only `HKCU\Environment` values or `~/.config/environment.d/mydm-sync.conf` in `persist` mode | variables on `env_allow` |
| `browser.bookmarks@1` | Chromium family: `<profile>/Bookmarks`; Firefox: `<profile>/places.sqlite` (tables `moz_bookmarks`, `moz_places` rows that bookmarks point to) | bookmarks and folders; never history, visits, favicons or other tables |
| `firefox.prefs@1` | `<profile>/prefs.js` | preferences on the allow-list |
| `chromium.prefs@1` | `<profile>/Preferences` | untracked preferences on the allow-list |
| `firefox.logins@1` | `<profile>/logins.json`, `<profile>/key4.db` (read the key only) | saved logins |
| `keepass.databases@1` | the `.kdbx` files the person picked or the policy names; key files only when ticked | the file |
| `keepass.settings@1` | `KeePass.config.xml` (user copy), `keepassxc.ini` | keys on the allow-list |
| `app.settings@1` | per app, the registry keys, INI or JSON files and folders its definition lists (WinMerge below) | values and files on that app's allow-list |
| `personal.pictures@1` | the desktop's and lock screen's own API (no picture folder is read except the file the API names, or a slideshow folder the person ticked) | the pictures |
| `windows.settings@1` | the HKCU values in the table under [Windows settings](#windows-settings) | those values |
| `windows.shell_layout@1` | `%APPDATA%\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar\*.lnk`, `HKCU\…\Explorer\Taskband`; `%LOCALAPPDATA%\Packages\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\LocalState\start2.bin` | the pins |
| `windows.credentials@1` | the person's Credential Manager through `CredEnumerateW`/`CredReadW`/`CredWriteW`/`CredDeleteW`, and Web Credentials through `PasswordVault` | entries whose target matches `windows_credential_targets` and not the fixed exclusions |

Profile discovery reads only `profiles.ini` (Firefox) and `Local State` (Chromium, the profile list). Admins can **narrow** any list (turn a provider off, drop preference names, fewer browsers) and may add preference names only where the table says so (`firefox_prefs_extra`, `chromium_prefs_extra`, never names on the always-excluded list); they can't add files. A new file means a new provider version, reviewed like code.

### Developer credentials

- **git:** the person's git gets a credential helper `mydm-sync git-credential` (git's helper protocol: `get`, `store`, `erase`), added to the person's global git config **after** any helper already there, so Git Credential Manager or `libsecret` keep working. `get` answers from the synced items; `store` adds or updates an item; `erase` deletes it (a tombstone). On opt-in, the person can import existing logins from the OS store (Windows Credential Manager entries `git:https://…` written by Git Credential Manager; libsecret items with the `protocol`/`server`/`user` attributes used by `git-credential-libsecret`); each is shown and ticked before it is imported. Synced logins are also written back into the OS store, so tools that read it directly see them.
- **gh and glab:** `gh` keeps its token in the OS keyring (service `gh:<host>`, account the user name) and `glab` in its config file or, with `--use-keyring`, the keyring. The provider reads and writes those entries; it never writes a token into a plain config file that wasn't already the tool's own choice.
- **Environment tokens:** names match an allow-list in the policy (default `GITLAB_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`, `GL_TOKEN`, plus names and patterns the admin adds such as `NPM_TOKEN` or `*_API_TOKEN`). Two ways to deliver them (policy `env_mode`):
  - `on_demand` (default): nothing is written to disk in plain text. A shell snippet installed for bash, zsh, fish and PowerShell (`/etc/profile.d/mydm-sync.sh`, PowerShell profile line) runs `mydm-sync env` at shell start, which prints the variables from the person's unlocked store; `mydm-sync exec -- <command>` runs one program with them.
  - `persist`: written into the user environment (`HKCU\Environment` on Windows, `~/.config/environment.d/mydm-sync.conf` on Linux) so GUI programs see them too. That is plain text on the disk (as tools that set these variables do today); the policy must allow it and the person must tick it.
- **OS credential stores used:** Windows Credential Manager (generic credentials, the user's DPAPI-protected vault) through `CredReadW`/`CredWriteW`; on Linux the Secret Service (`libsecret`, GNOME Keyring or KWallet) over D-Bus; headless Linux without a Secret Service uses the provider's own encrypted local cache only. Android: the agent's own store protected by the Android Keystore.

### Browser bookmarks

- **Granularity:** one item per bookmark or folder, keyed by the browser's own GUID (Chromium `guid`, Firefox `guid`), carrying title, URL, parent GUID, position and dates. Separators are items too.
- **Scope** (policy `bookmarks_scope`): `per_browser` (default: Firefox bookmarks sync with Firefox on the other devices, Edge with Edge) or `shared` (one tree for all browsers of the person: Firefox's toolbar, menu and other folders map to Chromium's bookmark bar and other bookmarks; a bookmark first seen in one browser gets a MyDM GUID used everywhere).
- **Writing:** browsers own their files while they run, and Chromium overwrites edits made while it is open. The provider writes only while the profile is **closed** (Chromium: profile lock `lockfile` on Windows, `SingletonLock` on Linux; Firefox: `parent.lock`/`.parentlock`). Reading is done from a copy at any time. Pending changes are applied the next time the browser is closed, and the tray shows "Bookmarks will update when Edge is closed".
  - Chromium-family: the profile's `Bookmarks` JSON, written atomically (temporary file, rename) with the checksum recomputed as Chromium computes it, and the previous file kept as `Bookmarks.mydm-bak`.
  - Firefox: `places.sqlite` (tables `moz_bookmarks`, `moz_places`) changed in one SQLite transaction while Firefox is closed, after Firefox's own backup is copied to `places.sqlite.mydm-bak`. Built with `rusqlite` and bundled SQLite (decision 5, `ui/mdm-user-sync/src/providers/places.rs`): since Firefox's own triggers exist only while it runs, the transaction does their work (contiguous positions, page rows found by `url_hash` and address or added with their origin and reversed host, `foreign_count`, `lastModified`, `syncChangeCounter`, tombstones in `moz_bookmarks_deleted` for bookmarks Firefox Sync knows); `moz_origins`, `moz_places` and frecency are left for Firefox to recalculate (`recalc_frecency`). Read from a copy while Firefox runs; written only while it is closed.
- Managed bookmarks set by browser policy (Admin Templates) are never synced and never changed.

#### One set of bookmarks for all browsers (`bookmarks_scope: shared`)

Owner, 6 Dec 2026: "Can the bookmark sync be cross browser and cross platform?". With `per_browser`, Firefox on Windows already syncs with Firefox on Linux; `shared` makes the default profiles of every browser the policy's `browsers` lists (and the person hasn't switched off) one bookmark tree (`ui/mdm-user-sync/src/providers/shared_bookmarks.rs`):

- **Items** are keyed `shared|default|<id>`, `<id>` being 32 hex digits. A bookmark or folder first seen gets an id derived from its place: SHA-256 over its folder's id, its kind and its address (a folder: its title), and a counter for identical siblings. So the same bookmark already in Edge and Firefox, or on two PCs before sync was turned on, gets the same id and is merged rather than doubled. Each device keeps the map between ids and each browser's own GUIDs (sealed in the sync store, never uploaded); after the first sight a bookmark keeps its id when renamed or moved.
- **Top-level folders:** Firefox's toolbar and Edge's or Chrome's favourites bar are `root:toolbar`; Firefox's Other Bookmarks and the Chromium browsers' Other bookmarks are `root:other`; the mobile folders are `root:mobile`; Firefox's Bookmarks Menu is `root:menu`, which the Chromium browsers show as a folder **Bookmarks menu** kept last in Other bookmarks (made when first needed, never an item of its own).
- **Not shared:** Firefox separators stay in Firefox (positions are counted without them), tags and keywords stay in Firefox, Edge's collections and workspaces stay in Edge. Dates are carried as Unix microseconds and converted to each browser's own epoch.
- **Several browsers on one device:** the provider reports one entry per id. It remembers, per browser, the value it last saw or wrote; a browser whose bookmark differs from that changed it, and its value is the device's. Other browsers on the same device get that value (or the delete) the next time they are closed, so a bookmark added in Edge reaches Firefox on the same PC too. A browser installed later receives the whole tree. A change waiting for a running browser is never read back from it as a change.
- **Other profiles** (work, project) keep syncing per browser, as in [Browser profiles](#browser-profiles).
- **Switching scope:** items of the other scope wait unchanged on the server (never deleted); switching back picks them up again. Switching to `shared` merges the browsers' existing trees by the derived ids.
- **Older `mydm-sync`:** it reads only `per_browser` keys and treats the shared items as having no place (they wait).

### Items with no place on a device

An item can arrive for something this device doesn't have: Chrome bookmarks on a PC without Chrome, a Firefox profile not matched here, settings of an app definition for a store this platform lacks. A provider says so through `Provider::holds` (false: no place for the key). The engine then never writes the item and never takes its absence for a delete: it keeps the newest version waiting with no base, so it is written as a new item once the browser, profile or app appears, and a browser uninstalled later deletes nothing on the person's other devices (`Report::elsewhere` counts them; `tests/engine.rs` `items_with_no_place_here_wait_and_are_never_deleted`).

### Browser profiles

Owner, 5 Dec 2026: "what if there are multiple firefox profiles?". Firefox, Edge, Chrome and Chromium can each have several profiles (work and personal, or one per project). Bookmarks, settings and Firefox logins are synced **per profile**, never mixed:

- **Which profiles:** policy `browser_profiles`: `default` (only each browser's default profile: Firefox's from `installs.ini` for that installation, else `profiles.ini`'s `Default=1`; Chromium's `Default` folder), `person_chooses` (default: the default profile is on, and the person ticks others in the Settings sync window), or `all`. Profiles are found only through `profiles.ini`/`installs.ini` (Firefox) and `Local State` (`profile.info_cache`, Chromium), never by scanning folders.
- **A synced profile has its own ID:** when a profile is first synced, it gets a random **sync profile ID**, stored with its name and browser in a small encrypted item (`browser.profile`), and every bookmark, setting and login item carries that ID inside its natural key. So the same bookmark in two profiles is two items, and a change in the work profile never reaches the personal one.
- **Matching on another device:**
  1. Each browser's default profile matches the default profile of the same browser (or of the shared tree when `bookmarks_scope` is `shared`).
  2. Others match a local profile of the same browser with the **same name** (Firefox's profile `Name=`, Chromium's display name), case ignored.
  3. A synced profile that matches nothing, or matches more than one, waits in the window as **"Work (from LAPTOP-01): not on this PC"** with **Use one of my profiles** (pick from a list), **Create it** (Firefox: a new profile through `firefox -CreateProfile "<name>"`, which writes `profiles.ini` itself; Edge and Chrome: the window asks the person to add a profile in the browser with that name, then matches it, because Chromium has no supported way for another program to create one), or **Don't sync it here**.
  - The choice is remembered on the device by sync profile ID, so renaming a profile later doesn't break the match; a rename is synced as a change to the `browser.profile` item, and other devices show the new name.
- **Several Firefox installations** (release and ESR, or a portable copy) each have their own default profile in `installs.ini`; each counts as a separate default, labelled with its installation ("Firefox ESR").
- **Removing a profile** on one device stops syncing it there and asks "Remove 'Work' from sync on all devices, or only here?"; removing it from sync deletes its items (tombstones), never the profile on any device.
- **Size:** every profile's data counts against the same per-person limit; the window shows the size per profile.
- **Built** (`ui/mdm-user-sync/src/providers/profiles.rs`): discovery from `profiles.ini` and `Local State`, `browser.profile@1` items (`{browser, name}` keyed by the 32-hex sync profile ID), item keys `<browser>|<default or ID>|…` in `browser.bookmarks@1`, `chromium.prefs@1`, `firefox.prefs@1` and `firefox.logins@1` (`thunderbird.prefs@1` stays on the default profile), matching by browser and name, `mydm-sync profiles` (`add`, `remove [--everywhere]`, `use`, `skip`). A rename syncs from the device where it happened (each device remembers the local name it last saw, so two devices with different names don't overwrite each other). A profile removed everywhere is listed in `browser.profile@1#removed`, so the browser providers' `holds` lets its items' absence become deletes. Still to do: the window's version of these choices with sizes per profile, **Create it** through `firefox -CreateProfile`, several Firefox installations (only the first `installs.ini` default counts now), and the "only here or everywhere" question in the window.

### Browser settings

Only preferences on an allow-list are synced, and never anything that weakens security or that an admin manages.

- **Firefox** (`firefox.prefs@1`): user-set preferences from `prefs.js`, written back into `prefs.js` while Firefox is closed (never `user.js`, which would stop the person from changing them). Default allow-list: home page and new-tab page, startup behaviour, downloads behaviour (not the folder path), zoom, fonts and languages, tab behaviour, toolbar layout (`browser.uiCustomization.state`), search suggestions on or off. Always excluded: `security.*`, `network.proxy.*`, `network.trr.*`, `extensions.*` (extension trust), `services.sync.*`, `app.update.*`, anything locked by an enterprise policy or `mozilla.cfg`, and any preference with a path or account in it.
- **Chromium-family** (`chromium.prefs@1`): Chromium protects a set of preferences with a MAC (the "tracked" preferences in `Secure Preferences`, such as the home page, startup URLs and default search) and resets them when another program changes them. MyDM does **not** forge those MACs. It syncs only untracked preferences on its allow-list from the profile's `Preferences` (e.g. zoom, fonts, languages and spell-check languages, download prompts, bookmark bar shown, tab and appearance options) and skips tracked ones, reporting them as "managed by the browser". Admins who need the home page or search engine on every device set it by browser policy (Admin Templates), which is the supported way.
- Edge's and Chrome's own account sync, and Firefox Sync, keep working beside this if the person uses them; admins who want only MyDM can turn those off by browser policy (Edge `SyncDisabled`, Chrome `SyncDisabled`, Firefox `DisableFirefoxAccounts`). The console says so on the policy page.

### Firefox saved logins

`firefox.logins@1`, off unless the policy lists it (it is the one provider that handles website passwords).

- Firefox keeps saved logins in `logins.json`, each field encrypted under a key held in `key4.db` (NSS). When the profile has no Firefox **primary password**, that key opens without one; when it has one, the person types it in the Settings sync window once per sync session (kept in memory only, never stored or sent). The provider decrypts the logins it reads, and re-encrypts the ones it writes under the target profile's own key, in Rust (the PBKDF2 and AES-256-CBC or 3DES-CBC that NSS uses), without the NSS libraries.
- Written while Firefox is closed, like bookmarks, with `logins.json` kept as `logins.json.mydm-bak`. Item key: origin, form action or HTTP realm, user name; Firefox's own `guid` is kept per profile.
- Built (`ui/mdm-user-sync/src/providers/firefox_logins.rs`): `key4.db` is opened read-only; PBES2 (PBKDF2 with HMAC-SHA-256 or SHA-1, AES-256-CBC, NSS's 14-byte IV) and the older SHA-1 / 3DES scheme; login fields in 3DES-CBC or AES-256-CBC, new values written with the key ID and cipher the profile's logins already use. Only `http://` and `https://` origins are synced. The primary password comes from `mydm-sync --firefox-password` for one run (the tray's Settings sync window asking for it is still to do). The provider is added only when the policy's `providers` list names it. Tests build their own `key4.db`; a lab run with profiles saved by Firefox (with and without a primary password, an old 3DES profile) is still to do.
- Firefox's breach alerts, "never save" exceptions (`moz_perms`) and the primary password itself are not synced. A profile whose `key4.db` uses a key format the provider doesn't know is reported "can't read Firefox's saved logins" and left alone.

### KeePass

- **Databases** (`keepass.databases@1`): the person picks one or more `.kdbx` files in the Settings sync window (the policy can also name a path such as `%USERPROFILE%\Documents\*.kdbx`). The file is synced **as it is**: still encrypted under its own KeePass master key, and then encrypted again by MyDM, so the server holds a KeePass database it can't open, wrapped in ciphertext it can't open either. MyDM never asks for or sees the KeePass master password.
- **Key files** (`.keyx`, `.key`) are not synced unless the person ticks "sync my key file too" (and the policy allows it), because keeping the database and its key file in the same place removes one of the two factors.
- **Size:** a database is stored as parts of at most 160 KiB (an encrypted item is at most 256 KiB, and base64 adds a third), each keyed by the database's hash so two versions' parts never mix, up to 32 MiB, so a database of a few MB fits in the per-user limit; the tray warns when one database would use more than half of it. Only parts that changed are uploaded (a kdbx changes as a whole after every save, being encrypted, so in practice the whole file goes; that is why the size limit matters here).
- **Writing:** KeePass 2 and KeePassXC both notice when their open database changes on disk (KeePassXC reloads, KeePass 2 offers to synchronize). MyDM replaces the file atomically (temporary file, rename) and keeps the previous one as `<name>.kdbx.mydm-bak`; it waits while KeePass 2's save lock (`<name>.kdbx.lock`) is there (KeePassXC's `.lock` file only says the database is open, so it doesn't hold writes back). When the file here changed since it was last synced and the other version wins, this device's copy is kept beside it as `<stem> (this device, <date>).kdbx` (built: `ui/mdm-user-sync/src/providers/keepass.rs`; the KeePassXC merge of step 1 below as `mydm-sync keepass merge`). The item key is the file name, so the same database matches across devices and platforms. A database removed from sync on one device stops syncing on the others; the files stay.
- **Conflicts:** merged entry by entry by KeePassXC when it is installed and the person types the master password, otherwise kept as a second copy for KeePass's own Synchronize; see [Merging KeePass databases](#merging-keepass-databases). Nothing is lost.
- **Settings** (`keepass.settings@1`): KeePass 2's `KeePass.config.xml` (user copy) and KeePassXC's `keepassxc.ini`, allow-listed keys only (interface, auto-type, clipboard clear time, password generator profiles, lock on minimise and idle). Never synced: recently used files and paths, the key provider and hardware key (YubiKey) settings, plugin lists (a plugin is a program).
- **Android:** the agent can keep a synced database in a folder the person chooses through the system file picker, for KeePassDX or another KeePass app to open; MyDM itself never opens it.

### Windows Credential Manager

Owner, 5 Dec 2026: "see also whether the windows credential vault can be synced". Partly, through Windows' own API, never by copying the vault files.

- **Why not the files:** Credential Manager keeps its entries under `%LOCALAPPDATA%\Microsoft\Credentials` and `Vault`, encrypted with DPAPI under the person's own master key on that PC. Copied to another PC they don't open. So `windows.credentials@1` reads and writes entries through the API, as the signed-in person, the way Credential Manager itself does.
- **What can be synced both ways** (read on one PC, written on the others):
  - **Generic credentials** (`CRED_TYPE_GENERIC`; "Generic credentials" in Credential Manager): `CredReadW` returns their secret to the person's own programs. This is where most apps and CLIs keep tokens.
  - **Visible-password Windows credentials** (`CRED_TYPE_DOMAIN_VISIBLE_PASSWORD`).
  - **Web Credentials** (Windows 8 and later; `Windows.Security.Credentials.PasswordVault`: Internet Explorer, the old Edge and some Store apps; not Edge or Chrome today). Read with `RetrieveAll` and `RetrievePassword`, written with `Add`. Left out of the Windows 7 build.
- **What can be added but not picked up:** **Windows credentials** (`CRED_TYPE_DOMAIN_PASSWORD`: saved Remote Desktop logins `TERMSRV/<host>`, network shares, `net use` and `cmdkey` entries). Windows lets only its authentication packages read their password back, so no program, MyDM included, can read an existing one, and MyDM won't try to get round that. The person can instead add such a login in the Settings sync window (target, user name, password typed once); MyDM keeps it in the sync and writes it on each PC with `CredWriteW` (or `CredWriteDomainCredentialsW` where Windows needs it). Existing ones are listed by target and user name with "add the password to sync it".
- **Never synced:** certificate credentials (`CRED_TYPE_DOMAIN_CERTIFICATE`, `GENERIC_CERTIFICATE`: the private key stays on the PC), and entries that are tied to the PC or owned by another provider: MyDM's own (`MyDM/*`), `git:*` (git provider), `gh:*` (gh provider), Microsoft account, Office, Teams, OneDrive and Windows sign-in tokens (`MicrosoftAccount:*`, `MicrosoftOffice*`, `msteams*`, `OneDrive Cached Credential*`, `virtualapp/didlogical`, `WindowsLive:*`, `SSO_POP_*`, `XboxLive*`, `AzureAD*`, `*:target=WindowsLive*`). Copying those breaks the sign-in on the target PC and is refused even if an admin pattern would match.
- **Allow-list:** only targets matching the policy's `windows_credential_targets` (default empty: the person ticks entries one by one in the window; admins can add patterns such as `TERMSRV/*` or `LegacyGeneric:target=MyApp/*`). Entries keep their persistence (`LOCAL_MACHINE` or `ENTERPRISE`); one written by MyDM gets `LOCAL_MACHINE`, so a domain's roaming profiles don't copy it a second way.
- **Conflicts:** merged like the other credentials: attributes field by field, a differing password asked of the person ([Conflicts and merging](#conflicts-and-merging)).

### Other apps' settings (WinMerge first)

Owner, 5 Dec 2026: "also sync winmerge settings". Rather than a provider per program, `app.settings@1` reads **app definitions**: one JSON file per app in `schema/user-sync/apps/<app>.json` (shipped with `mydm-sync`, reviewed like code), each listing where the app keeps its settings (registry keys, INI, JSON or XML files, a folder of small files) and the allow-list of values and files to sync. Adding another app (Notepad++, PuTTY, VS Code settings, ...) is a new definition file, not new code, as long as its settings are in one of those forms. KeePass settings use the same mechanism (`keepass.settings@1` becomes the definition `keepass.json`).

**WinMerge** (`winmerge.json`; Windows only, as WinMerge is):

- **Where:** `HKCU\Software\Thingamahoochie\WinMerge` for an installed WinMerge, or `WinMerge.ini` beside `WinMergeU.exe` for a portable copy (found only at a path the person picks or the policy names). Applied while WinMerge isn't running (it writes its settings back on exit).
- **Synced:** compare options (whitespace, case, line endings, blank lines, code page, moved blocks, compare method and folder compare options), editor and view options (tab size and tabs or spaces, line numbers, word wrap, syntax highlighting, show whitespace), colours (`Custom Colors`, `DefaultSyntaxColors`, difference colours), fonts (`Font`), the **line filters** and **substitution filters** (the regular expressions, in `Settings`), and the person's own **file filters**: `*.flt` text files in the user filter folder (`Documents\WinMerge\Filters` by default), each at most 64 KiB.
- **Never synced:** recent files and folders (`Files\Left`, `Files\Right` and other MRU lists), any value holding a path (backup folder, external editor, filter folder, temp folder, the last directory), window positions and sizes, the `Plugins` folder and plugin settings (a plugin is a program), shell-integration and update-check settings (machine-level or admin choices), and the "don't show again" dialog answers.
- **Merge:** each value is its own item (newer wins, the other kept in history); a `.flt` file is merged as text line by line against the base, and when both sides changed the same line the newer wins and the other version is kept in history.

### Terminal and connection tools

Owner, 5 Dec 2026: "and any terminal app such as termix, teraterm, winscp, dbeaver, etc". These are app definitions too. What makes them different is that **saved sessions often hold passwords**. A definition therefore marks each such value as a **secret field**: it never travels as a setting; MyDM decodes it on the device, syncs it as a credential item (the same path, merge prompt and history as other credentials, so a differing password is asked about) and encodes it again in the app's own form on the other device. The decoders are a short fixed list in code (`mydm-sync`), reviewed like any security code; a definition can only name one of them.

| App | Where it keeps sessions and settings | Synced | Passwords |
| --- | --- | --- | --- |
| **PuTTY** (and KiTTY's registry mode) | `HKCU\Software\SimonTatham\PuTTY\Sessions\<name>`, `SshHostKeys` | saved sessions (host, port, protocol, user name, terminal, colours, fonts, tunnels, proxy), the known host keys | PuTTY stores none |
| **Tera Term** 5 | `%APPDATA%\teraterm5\TERATERM.INI`, `ssh_known_hosts`, `KEYMAP.CNF` (older versions: beside the program) | allow-listed `TERATERM.INI` sections (terminal, window, fonts, colours, SSH options), the key map, known hosts | Tera Term stores none |
| **WinSCP** | `HKCU\Software\Martin Prikryl\WinSCP 2\Sessions` and `Configuration`, or `WinSCP.ini` (portable) | sites and folders (host, port, protocol, user name, remote directory, editor and transfer settings), preferences | Saved passwords are **obfuscated, not encrypted** (WinSCP's reversible scheme, keyed only by host and user name): decoder `winscp_obfuscated`. With a WinSCP **master password** they are AES-encrypted under it: MyDM syncs those only after the person types the master password in the Settings sync window (held in memory for that sync), otherwise leaves them out |
| **DBeaver** | `…\DBeaverData\workspace6\General\.dbeaver\data-sources.json`, `credentials-config.json`; preferences in `.metadata\.plugins\…\*.prefs` | connections (driver, host, port, database, user name, connection settings, folders, network handlers), allow-listed preferences | `credentials-config.json` is AES-encrypted with a key **built into DBeaver**, the same on every install (so it is obfuscation, not protection): decoder `dbeaver_default_key`. Connections kept in Eclipse secure storage (DBeaver's "use secure storage" option, or the enterprise editions) are left out |
| **MobaXterm** | `MobaXterm.ini` (portable) or `HKCU\Software\Mobatek\MobaXterm` | sessions and folders (the `[Bookmarks*]` sections), terminal and colour settings | Kept in the `P` and `C` keys, encrypted under the MobaXterm master password or a key tied to the PC and user: **not synced** (no reliable decoder); the person re-enters them, or keeps them in KeePass |
| **Windows Terminal** | `%LOCALAPPDATA%\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState\settings.json` | profiles the person made, colour schemes, key bindings, defaults (merged as JSON field by field); generated profiles (WSL distributions, PowerShell, Azure) are kept as they are on each PC | none |
| **OpenSSH** (`ssh`, Windows and Linux) | `~/.ssh/config`, `~/.ssh/known_hosts` | `config` (merged by `Host` block), known hosts (merged as a set) | private keys are **never** synced (not on the file list) |
| **Termix** | its own self-hosted server keeps hosts, credentials and snippets, and its desktop app can already sync with it | only the desktop app's server address and window settings | none (they live on the Termix server) |

- **Paths** inside sessions (a PuTTY or WinSCP private key file, a DBeaver driver folder) are written relative to the person's profile where they are under it, and otherwise kept but flagged "file not on this PC" when missing; MyDM never copies the files they point to.
- **Known host keys** are trust decisions: syncing them means a host trusted on one PC is trusted on the others. They are on by default for the person's own tools (it avoids "host key unknown" on every PC) and can be turned off per definition by policy.
- More apps (FileZilla, Remmina, SecureCRT, ...) are further definition files; each is reviewed for where it keeps passwords before it is added, and only apps whose password scheme MyDM can decode reliably get a decoder.

### Adding apps: definitions uploaded by admins

Owner, 5 Dec 2026: "approve and make it extensible". New apps are added **without a new MyDM release**: an app definition is data, and admins can add their own.

- **Format** `user_sync_app@1` (JSON Schema `schema/user-sync/app.schema.json`): `id` (`[a-z0-9-]+`, e.g. `notepad-plus-plus`), `name`, `version` (a number that only goes up), `platforms`, how to tell the app is installed and running (process names, registry key, file), `stores` (each a `registry` key, an `ini`, `json`, `jsonc`, `yaml`, `xml` or `plain` file, an `xml_elements` file (single-line elements with a `name` attribute, edited in place, as Notepad++ writes them), a `dconf` folder on Linux, or a `folder` of such files with a name pattern and per-file size limit), per store the **allow-list** of keys, sections, elements or file names to sync, the **deny-list** (always wins), which values are **paths** (rewritten relative to the profile), which are **secrets** and their decoder from the fixed list (`none`, `winscp_obfuscated`, `dbeaver_default_key`, `dpapi_user`, ...), the merge rule per store (`per_key`, `json_merge`, `xml_element`, `text_lines`, `whole_file`), whether to apply only while the app is closed, and `opt_in` (used only when the policy's `apps` names it, never by an empty list; for keys and tokens of command-line tools). Built-in definitions (`schema/user-sync/apps/*.json`) use exactly the same format. Details the client applies: a `/` or `~` inside an INI section or key name is written `~1` / `~0` (so `.npmrc`'s `//host/:_authToken` is the entry `~1~1host~1:_authToken`, which `*:_authToken` matches); secret keys are patterns like allow entries; a registry allow pattern `*/Name` reads every subkey; a location segment with `*` picks the newest matching folder (an IDE's version folder); and a value whose name looks like a secret and whose content looks like one (not a number or `true`/`false`) is never read unless declared a secret, whatever the allow-list says.
- **Uploaded by admins:** console **Settings sync → App definitions** (and `POST /api/v1/user-sync/apps`, `mydmctl user-sync apps add <file>`), permission `user_sync.manage_apps` (Owner, Admin). The server validates the file against the schema and the **guard rails** below, shows what it will touch in plain words, and stores it insert-only with its version. A test button runs it read-only against a device of the admin's choice later (not in the first step).
- **Signed:** definitions reach devices **inside the signed policy**: `desktop.user_sync@1` has an `apps` list, and at publish `mdm-api` fills each entry with the full definition (like `windows.admin_templates@1` is resolved at publish), so the policy key's signature covers it and the device never fetches a definition separately. Devices refuse a definition that fails their own copy of the guard rails, whatever the signature, and report it `failed` with the reason.
- **Guard rails** (`mdm_core::user_sync::app_def::check`, the same code on server and device; a definition outside them is refused):
  - Only locations in the person's own profile: `HKCU` (never `HKCU\Software\Policies`, `HKCU\Software\Microsoft\Windows\CurrentVersion\Run*`, `…\Explorer\Shell Folders`, `Environment`, file associations, `Classes`), and folders under `%APPDATA%`, `%LOCALAPPDATA%`, `Documents`, `~/.config`, `~/.local/share` or a dot-folder in the home folder. Never `HKLM`, system folders, other users, or a path with `..`.
  - Never: the locations other providers own (browser profiles, `.ssh` except `config` and `known_hosts`, `.gnupg`, Credential Manager files, KeePass databases, MyDM's own files), executable or script files (`.exe`, `.dll`, `.so`, `.ps1`, `.sh`, `.bat`, `.js` plugins …), whole folders without a name pattern, files over 1 MiB.
  - Secret values may only use a decoder from the fixed list; a value that looks like a secret (`password`, `token`, `secret`, `key` in its name) but isn't marked as one is refused, so a definition can't quietly ship a password as a plain setting.
  - `dconf` folders: never `/org/gnome/desktop/lockdown/`, `/org/gnome/system/proxy/`, `/system/`, the wallpaper and screensaver folders, or custom keyboard shortcuts (`…/media-keys/custom-keybindings/`, they start commands); a definition may name a parent folder, and the client then drops the keys under a denied one.
  - A new decoder, store kind or merge rule is code, reviewed and released like any other change.
- **Code providers** stay for what can't be described as files and values (browsers' SQLite and protected formats, Credential Manager, Start pins, the git helper): each implements the `Provider` trait in `mdm-user-sync` (`discover`, `read`, `write`, `merge`, `apply_when`), so adding one is one module and its tests.
- **Older devices:** a `mydm-sync` that doesn't know a definition's store kind, merge rule or decoder reports that app `unsupported` and syncs the rest; a newer definition format (`user_sync_app@2`) is a new major, refused cleanly by older ones (rule 1).
- Audit: `user_sync.app_added`, `user_sync.app_updated`, `user_sync.app_removed`.

### Recommended apps and developer logins

Owner, 5 Dec 2026: "Sync recommended items too", the first two groups of the suggestion list. All are app definitions in `schema/user-sync/apps/` unless named otherwise.

| Definition | What syncs | Never |
| --- | --- | --- |
| `git-config` | `.gitconfig`: name, email, aliases, default branch, pull, push, fetch, merge, rebase, diff and colour options | credential helpers, includes, editors, pagers, hooks, `sshCommand`, signing keys, proxies, `url.*`, `safe.*` |
| `notepad-plus-plus` | `config.xml` preferences (`GUIConfig` elements), `stylers.xml`, user-defined languages, themes | recent files and searches, backup and folder paths, window positions, the command-line interpreter, shortcuts (they include Run commands) |
| `sublime-text` | User package settings, key and mouse bindings, snippets, colour schemes, themes, completions, menus | build systems and macros (they run commands), projects, Package Control's package list |
| `7-zip` | File Manager, context menu, compression and extraction options | histories, panel paths, editor, viewer and diff programs |
| `paint-net` | values under `HKCU\Software\paint.net` (theme, language, units, tool defaults) | recent files, folders, window positions, updates, plugins; the value names are still to be checked in the lab |
| `gnome` (dconf) | style and accent colour, themes and fonts, clock, window manager, shell and media keys shortcuts, dash favourites, workspaces, mouse, touchpad, keyboard, input sources, Files and file chooser options | wallpaper (pictures provider), lock screen, proxy, extensions, custom shortcuts |
| `kde-plasma` | `kglobalshortcutsrc`, colour scheme, global theme, widget style, icons, fonts, accent colour, single click, keyboard layouts, mouse and keyboard options (applied at the next sign-in) | anything else in `kdeglobals` |
| `office` | Outlook (classic) signatures (`.htm`, `.txt`, `.rtf` in UTF-8 or UTF-16) and custom dictionaries (`UProof\*.dic`) | pictures inside signatures and AutoCorrect lists (binary `.acl`): later |
| `npm` | `.npmrc` registries and scopes with their tokens (secrets), init and save options | scripts, proxies, TLS and certificate settings, prefix and cache folders |
| `pip` | index and extra indexes (secrets: the address may carry a login), timeout | trusted hosts, certificates, proxies |
| `maven` | `~/.m2/settings.xml` as one secret item | `settings-security.xml` (the master password stays on each PC) |
| `nuget` | the user `NuGet.Config` as one secret item | passwords NuGet encrypted for Windows only work on the PC that saved them |
| `docker`, `podman` | registry logins (`auths`, secret) and list formats | credential store and helper settings, proxies, plugins, the current context |
| `aws-cli` | `~/.aws/config` profiles and SSO sessions: regions, output, SSO addresses, roles, MFA devices | keys (only `aws-cli-keys`), `credential_process` (it runs a program), certificates |
| `aws-cli-keys` (opt-in) | `~/.aws/credentials` keys (secrets) | |
| `azure-cli` | `~/.azure/config` defaults, output, cloud | sign-ins (MSAL keeps them encrypted for each PC), extension settings |
| `gcloud` | named configurations and the active one | sign-ins (`credentials.db`) |
| `kubernetes` | `~/.kube/config` clusters, contexts, current context, preferences (YAML, rewritten as plain YAML) | users (only `kubernetes-credentials`) |
| `kubernetes-credentials` (opt-in) | the kubeconfig's users with client keys, tokens and sign-in plugin settings (secret) | |

Code additions with them: **`thunderbird.prefs@1`** (a provider like `firefox.prefs@1`: the default profile's `prefs.js` on an allow-list of layout, composing, fonts, tabs, start page and alerts; never accounts, identities, servers, SMTP, address books, OpenPGP, security, proxies or add-ons), and in **`windows.settings@1`** the item `languages` (display and input languages with their keyboard layouts and IMEs, read from `Control Panel\International\User Profile` and set with `Set-WinUserLanguageList` after a strict check of every tag and input method), accessibility (always show scrollbars, Sticky, Toggle, Filter and Mouse keys, text cursor, colour filters), and more mouse, region and File Explorer view options. Left out of this step: Obsidian (its settings live in each vault's `.obsidian` folder, which travels with the vault), and the owner's third group: SSH private keys, shell, PowerShell and Vim profiles, Wi-Fi passwords.

### Code editors and IDEs

Owner, 5 Dec 2026: "include intellij, vs code settings". Both are app definitions, on Windows and Linux.

**VS Code** (`vscode.json`; also VS Code Insiders and VSCodium, each separately, from their own folders):

- **Where:** the user folder `%APPDATA%\Code\User` (Linux `~/.config/Code/User`; Insiders `Code - Insiders`, VSCodium `VSCodium`).
- **Synced:** `settings.json`, `keybindings.json`, `snippets/*.json`, user `tasks.json`, and VS Code's own **profiles** (`profiles/<id>/` with the same files, matched by profile name like browser profiles), plus the **list of installed extensions** (ID and version, with enabled or disabled).
- **Extensions:** MyDM syncs the list, not the extensions. On another PC the window shows the missing ones; **Install** runs `code --install-extension <id>`, which needs the Marketplace (or Open VSX for VSCodium) unless the admin points VS Code at an internal gallery. The policy can turn the button off (`vscode_extensions`: `list_only`, `install`), and app control still applies to what they run.
- **Never synced:** `globalStorage`, `workspaceStorage` and `state.vscdb` (they hold extension secrets, tokens and history), recent folders, settings VS Code itself marks as machine-specific (`machine` or `machine-overridable` scope) and settings whose value is a path to a program or interpreter (`*.path`, `*Path`, `python.defaultInterpreterPath`, `terminal.integrated.shell*`, ...; the definition lists them). Settings managed by policy are left alone.
- **Merge:** JSON with comments is merged key by key against the base and written back keeping the person's comments and order (a JSONC-aware editor in `mydm-sync`, not a re-serialiser). Key bindings are merged as a list of `{key, command, when}` rules; snippets by name.
- VS Code's own **Settings Sync** (Microsoft or GitHub account) keeps working beside this; admins who want only MyDM turn it off by policy.

**IntelliJ IDEA and the other JetBrains IDEs** (`jetbrains.json`: IntelliJ IDEA, PyCharm, WebStorm, GoLand, Rider, CLion, PhpStorm, RubyMine, DataGrip, Android Studio):

- **Where:** the IDE's config folder, `%APPDATA%\JetBrains\<Product><version>` (Linux `~/.config/JetBrains/<Product><version>`; Android Studio `Google\AndroidStudio<version>`). Applied only while that IDE isn't running (it writes its settings on exit).
- **Versions:** settings are matched by **product** (IntelliJ IDEA Ultimate with Ultimate, PyCharm with PyCharm), and on each PC go to the newest installed version, as the IDE's own "import settings" does; an older IDE never receives settings from a newer major than it (they may not load), and the window says so.
- **Synced:** look and feel and UI options (`options/laf.xml`, `ui.lnf.xml`), editor options and fonts (`editor.xml`, `editor-font.xml`, `console-font.xml`), the chosen colour scheme and the person's own schemes (`colors/*.icls`, `options/colors.scheme.xml`), keymaps (`keymaps/*.xml`, `options/keymap.xml`), code styles (`codestyles/*.xml`, `options/code.style.schemes.xml`), live templates (`templates/*.xml`), file templates (`fileTemplates/`), inspection profiles (`inspection/*.xml`), and the **plugin list** (enabled, disabled, installed IDs and versions; installing is offered like VS Code extensions, from the JetBrains Marketplace or the admin's custom plugin repository).
- **Never synced:** recent projects and paths (`recentProjects.xml`, `jdk.table.xml`, `path.macros.xml`, `trusted-paths.xml`, `other.xml` keys holding paths), the IDE's password store (`c.kdbx`, `c.pwd`; tokens for GitHub, GitLab and databases are kept in the OS keyring as `IntelliJ Platform …` entries, which stay on each PC), licences and evaluation state (`eval/`, `*.key`), workspace and project files (`workspace/`, `.idea` in projects), caches, logs and indexes, the `plugins` folder itself (plugin code).
- **Merge:** each `options/*.xml` file is merged per `<component>` and `<option>` element; scheme, keymap, template and code-style files are each one item merged by element, newer wins for a differing value.
- JetBrains' own **Backup and Sync** (JetBrains account) keeps working beside this; admins can turn it off by the IDE's managed-settings file.

### Windows settings

Owner, 5 Dec 2026: "can windows settings be sync?", "ie task bar start menu", "also add the above". Two providers, both per person (HKCU and the person's own profile files; nothing machine-wide), applied by `mydm-sync` running as the person, so it can change only what the person could change themself.

**`windows.settings@1`**, one item per value. Applied with the API that makes Windows take the change at once (`SystemParametersInfoW` with `SPIF_SENDCHANGE`, `IDesktopWallpaper`, `Set-WinUserLanguageList`'s API, a `WM_SETTINGCHANGE` broadcast), never by the registry alone where Windows wouldn't notice.

| Group | What (allow-list) |
| --- | --- |
| Theme and colours | light or dark for apps and Windows (`…\Themes\Personalize` `AppsUseLightTheme`, `SystemUsesLightTheme`, `EnableTransparency`), accent colour and where it shows (`…\Explorer\Accent`, `HKCU\Software\Microsoft\Windows\DWM` `AccentColor`, `ColorPrevalence`) |
| Wallpaper | see [Pictures](#pictures-wallpaper-lock-screen-account-picture): the picture itself syncs, not its path |
| Mouse | pointer speed, acceleration, primary button, double-click speed, wheel lines (`HKCU\Control Panel\Mouse`), pointer scheme (Windows' own schemes and size only) |
| Keyboard | repeat delay and rate (`HKCU\Control Panel\Keyboard`), input languages and layouts (only ones already installed on the target PC) |
| Region | formats (`HKCU\Control Panel\International`: short and long date, time, first day of week, number and currency), the preferred display languages (only installed language packs; a missing one is reported, never downloaded) |
| Explorer | show file extensions, hidden files, open to This PC or Home, compact view, show full path in the title bar (`…\Explorer\Advanced`) |
| Taskbar options | alignment (Windows 11), search box, Task view button, auto-hide, combine buttons, small icons (Windows 10) |
| Accessibility | text size (`TextScaleFactor`), cursor size and colour, animation and transparency effects |

**`windows.shell_layout@1`:**

- **Taskbar pins:** an ordered list of pinned apps (each by its AppUserModelID or the program path, with the shortcut). On another PC MyDM rebuilds the pin folder and the `Taskband` value at sign-in, before Explorer reads them (the tray starts Explorer's restart only when the person clicks **Apply now**, since it closes open File Explorer windows). Apps not installed on the target are left out there and kept in the list. Merged as an ordered list: pins added or removed on either side are combined, order follows the newer change. *Built (6 Dec 2026):* `Taskband\Favorites` is a list of entries (`0x00`, a u32 length and the pin's shell item list, ending with `0xFF`) and `FavoritesResolve` one shell link per entry (a u32 length and the link) in the same order; the item `taskbar` has one field per pin under `pins` (both entries and, for a shortcut in the pin folder, the shortcut), keyed `lnk:<shortcut name>`, `app:<AppUserModelID>` (Store apps, which have no shortcut) or `raw:<digest>` (neither found), and the order as one field `order`. The generic field merge therefore combines pins added or removed on two PCs, and the newer change's order wins; pins the order doesn't name go last. Checked against a real taskbar (`reads_this_pcs_pins`, ignored test: read and written back, the values equal what Windows holds). The writer leaves `taskbar-apply` in the sync folder when it changed anything; while that file is newer than this session's Explorer (`GetShellWindow`, `GetProcessTimes`), the tray's Settings sync tab shows **Taskbar pins** changed with **Apply now** (`mydm-sync apply-now`: Explorer is ended and Windows starts it again, or MyDM does after 10 s). Still to watch in a lab run with two Windows PCs: whether Explorer rewrites `Favorites` at sign-in (new file times in the entries), which would send the pins back once.
- **Start pins (Windows 11):** Windows 11 keeps them only in `start2.bin`, a binary file whose format Microsoft doesn't publish, and Windows' Start-pin policy works only under a real MDM enrolment (found on 29 Nov 2026 for `windows.pinned_apps@1`). MyDM syncs the file as a whole, only between PCs on the same Windows 11 release family (24H2 and 25H2 share it; the release is in the item), writes it while Start's host isn't running (it restarts `StartMenuExperienceHost`, as `windows.pinned_apps@1` already does), and keeps the PC's previous file as `start2.bin.mydm-bak`. Apps not installed on the target simply don't show. An opaque file can't be merged: the newer layout wins and the previous one is kept in the history for **Undo**.
- **Windows 10 Start tiles** are not synced (kept in the CloudStore registry in a form Windows rebuilds and doesn't take back reliably); Windows 10 and 7 sync taskbar pins only.

**Admin policy wins.** When the device has `windows.pinned_apps@1`, `desktop.branding@1` (wallpaper, lock screen) or a group policy that sets a value, that part is not synced or written, and the window says "set by your organisation".

**Not synced, and why:**

- **Default apps and file associations** (`UserChoice`): Windows protects them with a hash and, since 2024, a driver (UCPD) that blocks other programs from writing them for browsers and PDF. Admins set defaults with a default-associations file by policy.
- **Display** (resolution, scaling, monitor layout), **power**, **printers**, **network**, **sound devices**: they belong to the hardware, not the person.
- **Sign-in options**, Windows Hello, privacy and app permissions, notifications per app, Microsoft account and OneDrive: security or account-bound settings.
- Anything under `HKLM`, `HKCU\Software\Policies`, or in another program's settings (those would be new providers).

Windows' own "Remember my preferences" (Windows Backup, Microsoft account) can sync some of the same values; admins who want only MyDM turn it off by policy (`DisableSettingSync`), which the console mentions.

### Pictures: wallpaper, lock screen, account picture

Owner, 5 Dec 2026: "also include wallpaper etc". Provider `personal.pictures@1`, on every platform. The **picture itself** is synced (as an item split into parts like a KeePass file), never a path that wouldn't exist on the other device.

| Picture | Windows | Linux | Android |
| --- | --- | --- | --- |
| **Desktop wallpaper** | `IDesktopWallpaper` (per monitor where the person set different pictures, matched by monitor position; fit and background colour); a slideshow syncs its folder's pictures only if the person ticks it, within the limit; Windows spotlight is synced as the choice, not the pictures | GNOME `org.gnome.desktop.background` `picture-uri` and `picture-uri-dark`, options and colours through `gsettings`; KDE Plasma through `plasma-apply-wallpaperimage`; Xfce `xfconf-query` (`xfce4-desktop`) | `WallpaperManager` home screen (the agent has the permission; fully managed and work-profile devices) |
| **Lock screen** | the person's lock screen picture (`LockScreen.SetImageFileAsync`, as the tray already does for branding) | GNOME `org.gnome.desktop.screensaver picture-uri`; KDE `kscreenlockerrc` | `WallpaperManager` lock screen |
| **Account picture** | the person's own account picture, which Windows keeps per account under `C:\Users\Public\AccountPictures\<SID>` and `HKLM` (written by the agent service for the calling account only, see below) | AccountsService `SetIconFile` over D-Bus (allowed for one's own account) | not available to apps (left out) |

- **Size:** before upload a picture is scaled down to at most 3840 × 2160 and re-encoded as JPEG (quality 90) when it is bigger than 4 MiB; the original stays on its own device. The account picture is kept at 448 × 448. Pictures count against the person's limit and can have their own `provider_limits` entry.
- **Across platforms:** policy `pictures_scope`: `same_platform` (default: Windows pictures go to Windows PCs, Android's to Android devices) or `everywhere` (one wallpaper for all; the phone gets a centred crop).
- **Branding: enforced or a default** (owner, 5 Dec 2026: "for branding, allow user to override or always override"). `desktop.branding@1` and `android.branding@1` get one new optional field, `person_override` (`never` or `allowed`), set per policy by the admin:
  - `never` (the default, and what older agents do since they don't know the field): the organisation's wallpaper and lock screen always win. They are not synced or changed by the person's sync, the window says "set by your organisation", and the branding plugin keeps putting them back as today.
  - `allowed`: the branding pictures are only the **default**. The branding plugin sets them when it first applies (and again when the admin publishes a new picture) but no longer puts them back after the person changes them; the person's own or synced wallpaper and lock screen then win, and **Use my organisation's picture** in the window goes back to the branding one. Logos, the boot logo, the About logo and the screensaver stay enforced either way.
  - Pictures MyDM's branding put there are never uploaded as the person's own.
- **Built** (`ui/mdm-user-sync/src/providers/pictures.rs`): wallpaper and lock screen (items `<scope>|wallpaper` and `<scope>|lockscreen`); not read or written while the organisation sets them (Windows: the Desktop Wallpaper policy, or a branding lock screen without `person_override: allowed`; GNOME: a dconf lock, `gsettings writable` false). Another platform's pictures (scope `same_platform`) and a lock screen on the Windows 7 build have no place on the device and wait instead of being taken for deleted (`Provider::holds`). Account picture (item `<scope>|account`, 6 Dec 2026): read from `HKLM\…\AccountPicture\Users\<SID>` `Image448` (Windows) or AccountsService `IconFile` (GNOME), applied as its centre square at 448 × 448 (`mdm_core::picture`); on Windows `mydm-sync` hands the PNG to the service (`agent/mdm-agent/src/account_picture.rs`), which writes every size Windows keeps as `MyDM-<hash>-Image<size>.png` and removes its older ones, on Linux `SetIconFile`. Windows and AccountsService keep their own copy, so the hash of the file they show after applying is kept (`<scope>-account.seen`) and that file then reports the synced original. Left alone while `UseDefaultTile` is set.
- **Format check:** a picture is decoded and re-encoded on the receiving device before use (PNG, JPEG or BMP by their first bytes; anything else refused), so a crafted file never reaches the shell or the lock screen as it came.
- **The one place the agent service sees a synced value:** Windows keeps account pictures under `HKLM` and `C:\Users\Public`, which the person can't write. `mydm-sync` hands the decoded picture to the service over the local socket (`usersync_set_account_picture`); the service writes it only for the account on the other end of the connection, after checking the image again. Nothing else synced passes through the service in plain form.

### Android

Android browsers keep their data where other apps can't reach it, so on Android the agent takes part in sync for the credential providers and pictures (wallpaper and lock screen) only: the person can see their synced logins, tokens and variables in the agent's **My settings** screen and copy one (the clipboard is marked sensitive and cleared after 60 s). An Android device also counts as an unlocked device for a [password reset](#password-change-reset-and-a-forgotten-password). Browser setting items pass through untouched; bookmarks reach Chrome read-only (below).

**Built** (6 Dec 2026, first step): `android/app` `ui/SyncActivity` (button on the status screen while the held policy has `android.user_sync@1` on) links the phone as OS account `android` with the person's MyDM user name and password (`/device/v1/user-sync/link`), opens the vault with the sync password (`UserSync.unlockPassword`, in memory only), pulls every item as ciphertext and lists git logins, `gh`/`glab` tokens and environment variables (`android/core` `UserSyncView`, which also applies the policy's `providers`) with a Copy button (`IS_SENSITIVE`, cleared after 60 s); `FLAG_SECURE` keeps the screen out of screenshots and recents. Read-only. Lab: `android/scripts/usersync-emulator-test.sh` against `server/deploy/lab-usersync-run.sh` (11/11 on the API 35 emulator, 6 Dec 2026; the screen is checked through the accessibility tree, since FLAG_SECURE blanks screenshots, and the server's database is searched for the secrets afterwards). Still to do on Android: remembering the key in the Keystore, pictures, KeePass databases in a chosen folder, the password reset as an unlocked device.

#### Bookmarks on Android

Built 6 Dec 2026 (owner's request). No Android browser lets another app read or write its bookmarks, but Chrome takes **managed bookmarks** from its managed configuration (key `ManagedBookmarks`, a JSON string in Chrome's policy format `[{"toplevel_name": …}, {"name", "url"}, {"name", "children"}]`), set by the device or profile owner with `DevicePolicyManager.setApplicationRestrictions`. So the phone receives a read-only folder and sends nothing back.

- `android/core` `ManagedBookmarks.tree` turns the opened `browser.bookmarks@1` items into the folder: the shared tree (`shared|default|…`) when there is one, otherwise one subfolder per browser and profile (the profile named only where a browser has several). The bar's items go at the top, Other, Mobile and Menu become subfolders. Only `http`/`https` addresses, no deleted items, separators or empty folders; at most 5,000 entries and 32 levels, loops ignored.
- `wanted`: the policy's `providers` allow `browser.bookmarks@1` (an empty list allows everything) and the person's `sync.choices@1` item doesn't switch `kind:browser.bookmarks` off.
- `app` `backend/ChromeBookmarks` writes it when the person unlocks **My settings** (the opened items are never stored, so it can't refresh in the background). Other keys of Chrome's configuration stay; managed bookmarks someone else set (found there and not ours by hash) are kept as the base, with the folder added at their end (`ManagedBookmarks.combine`). Only the SHA-256 of what was written and the base are stored. On a work-profile phone the agent is the work profile's owner, so only the work profile's Chrome gets the folder.
- `DpcBackend` takes the folder away in the next round when the policy no longer allows bookmarks or drops `android.user_sync@1`; `SyncActivity` does when the person switched bookmarks off.
- Lab: `android/scripts/usersync-emulator-test.sh` 16/16 on the API 35 emulator (6 Dec 2026): Chrome accepts the value on chrome://policy and shows the folder; the `javascript:` bookmark never reaches its configuration.
- Other browsers (Firefox, Edge, Samsung Internet) get nothing: none of them reads managed bookmarks from Android's managed configuration.

### Not in the first step

Edge's and Chrome's saved passwords (encrypted by the browser with DPAPI or the OS keyring and, on Windows, app-bound encryption meant to keep other programs out; best left to a password manager or KeePass), extensions, open tabs and history, SSH and GPG private keys, and arbitrary files (that is phase 12 file sync). Each could be a later provider.

## The person's own choices

Owner, 6 Dec 2026: "Allow user to configure via mdm tray which apps to participate in the sync". Within what the policy allows, the person switches parts of sync on and off in the MyDM window's **Settings sync** tab (Windows WinUI 3 window, the tray's own window, the Linux page) or with `mydm-sync choose` (`ui/mdm-user-sync/src/choices.rs`):

- **What can be switched:** each kind of data (git logins, command-line sign-ins, environment tokens, bookmarks, browser settings, Firefox saved logins, Thunderbird, KeePass, Windows saved credentials, Windows settings, the taskbar and Start, pictures), each app the policy describes (WinMerge, VS Code, PuTTY, ...) and each browser (Firefox, Edge, Chrome, Chromium). Only what the policy turns on is listed; the person can never turn on something the policy leaves out.
- **Where a choice applies:** by default on all the person's devices: the choices are one encrypted item (`sync.choices@1`, key `choices`, value `{"off": [...]}`) synced like any other. A device can keep its own choice for a part ("only on this PC"), stored in the device's sync store and never uploaded; it wins over the shared one there.
- **Switched off** means this device neither reads nor writes that part: its items stay on the server and on the other devices, and nothing is deleted. Switched on again, the device merges what changed meanwhile as usual (three-way, against what it last synced). Deleting one part's items from the server ("remove from sync") is not built: a device that still syncs that part would take the deletes as its own and remove the local data, so it waits for a delete that only clears the server; meanwhile **Start over** (`mydm-sync reset`) clears everything.
- **How it works:** the client narrows the policy setting before a round (providers, `apps`, `browsers`), so providers need no change; a browser switched off has no place (`holds` false), so its items wait.
- **Ids** of parts: `kind:<provider family>` (`kind:git.credentials`, `kind:browser.settings` for `firefox.prefs` and `chromium.prefs`, `kind:keepass` for both KeePass providers), `app:<definition id>`, `browser:<id>`. Unknown ids in the item are ignored (a newer client's parts on an older one).
- **Window:** each row of **What is synced** and **Apps found on this PC** gets a switch, and a **Browsers** section lists the browsers; a check box **Only on this PC** decides where the next switch applies. The window runs `mydm-tray --info-action choose:<id>:on|off[:here]`, which runs `mydm-sync choose`.

## Across platforms

Owner, 5 Dec 2026: "how does it handle cross platform?". One vault per person serves all their devices; what each device does with an item depends on its platform.

- **Items are platform-neutral when the app is.** Natural keys never contain the OS: a git login, a `gh` token, a Firefox preference, a VS Code setting, a bookmark and a KeePass database are the same item on Windows and Linux (and, for credentials and pictures, Android). So Firefox on Windows and Firefox on Ubuntu share one bookmark tree, and a git login stored on Windows is answered by `git` on Linux (written into Credential Manager there, the Secret Service here).
- **Each provider says where its items apply.** Every item carries `platforms` inside the ciphertext: `any`, or a list (`windows.settings`, Credential Manager, WinMerge, MobaXterm: `windows`; Start pins: Windows 11 of the same release family). A device leaves items for other platforms untouched and never deletes them, so a Windows-only setting survives a week on a Linux laptop.
- **Apps installed on only some devices:** items of an app that isn't installed wait on the server and are applied when it is installed; nothing is created for an app that isn't there (except Firefox profiles, which the person can ask for).
- **Values that differ per OS:** an item may hold a value per platform (`value_by_platform`: `{"windows": …, "linux": …}`) where one value can't fit both, and a device reads and writes only its own entry. Used for: paths (below), fonts that exist on one OS only, VS Code key bindings (kept per platform by default, as VS Code's own sync does, because Windows and Linux shortcuts collide differently; one shared set if the person turns that off), shell and terminal choices, and Firefox and Chromium preferences on the OS-specific list (e.g. `widget.*`, `gfx.*`, hardware acceleration, the GTK theme). Everything else is one value.
- **Paths:** a path under the person's profile is stored with a placeholder (`${HOME}/…`, `${DOCUMENTS}/…`, `${APPDATA}/…`, `${CONFIG}/…`) and `/` separators, and written in the target's form (`C:\Users\alice\Documents\…`, `/home/alice/Documents/…`). A path outside the profile (`C:\Tools\…`, `/opt/…`) can't be mapped, so it goes into `value_by_platform` for the OS it came from; another OS sees it as unset and keeps its own. App definitions name which values are paths.
- **Text files:** compared and merged with line endings normalised to LF and the encoding decoded (UTF-8, UTF-8 with BOM, UTF-16 LE, as many Windows INI files are); written back with the line endings and encoding the file already has on that device, or the platform's usual ones for a new file (CRLF and the app's encoding on Windows, LF and UTF-8 on Linux). File names are compared case-insensitively for Windows-only apps and exactly otherwise.
- **Registry and files are both "settings":** an app whose settings are in the registry on Windows and in a file on Linux (KeePass 2 under Mono, Tera Term) has one definition with a store per platform mapped to the same setting names, so the values cross over.
- **Pictures:** `pictures_scope` (`same_platform` by default, or `everywhere`).
- **Different app versions:** a setting the local version doesn't know is kept in the item and the file as it is (Firefox keeps unknown preferences, VS Code unknown settings), never dropped; JetBrains settings go only to the same or a newer major.

## Cryptography

All of it runs in the person's own user-side program (see [Where the code runs](#where-the-code-runs)); the agent service and the server only carry ciphertext. Rust: `argon2`, `chacha20poly1305` (`XChaCha20Poly1305`), `hkdf`, `sha2`, `hmac`, `zeroize`, all already in the workspace. Android: Bouncy Castle (already a dependency of `android/core`). Format `user_sync@1` (contract §36), with test vectors in `schema/test-vectors/user-sync.json` checked by both.

### The sync password and the KDF

- The **sync password** is the person's own and is never sent anywhere. It is separate from the MyDM sign-in password, because the server checks that one in plain text at sign-in (contract §23) and could then derive the key. The tray says why and refuses the person's MyDM password where it can tell (the user-sign-in device keeps nothing to compare, so this is advice, not a check). Minimum 12 characters, and a strength estimate warns about weak ones (no server-side rule is possible).
- **KDF:** Argon2id (RFC 9106), output 32 bytes, salt 16 random bytes per vault. Default parameters **m = 128 MiB, t = 3, p = 4**; floor m = 64 MiB, t = 3, p = 1 (RFC 9106's second recommendation is 64 MiB, t = 3, p = 4). The parameters live in the vault header, so every device uses the ones the vault was made with; the slowest device (a 32-bit Windows 7 PC or a phone) must manage them in a few seconds, which is why the default is not RFC 9106's 2 GiB option. The KDF runs only when the password is typed (setup, a new device, a password change), not at every sync.
- The server setting `user_sync.kdf_memory_mb` (64–1024, default 128) applies to new vaults and password changes; raising it upgrades a vault at its next password change.

### Keys and wrapping

```
pw_key       = Argon2id(password, salt, m, t, p)                      32 bytes
wrap_key     = HKDF-SHA256(pw_key, info "mydm user_sync@1 wrap")
data_key     = 32 random bytes, kid "udk-<n>"                          the person's data key
item_key_id  = HKDF-SHA256(data_key, info "mydm user_sync@1 id")       for opaque item IDs
check        = HMAC-SHA256(data_key, "mydm user_sync@1 check")[0..16]  key commitment
slot         = XChaCha20-Poly1305(wrap_key, nonce 24 random bytes, data_key,
               aad = "user_sync@1|slot|" + tenant + "|" + user + "|" + slot kind + "|" + kid)
```

The **vault header** (stored by the server, versioned with `header_version`) holds: format, KDF name and parameters, salt, `kid` of the current data key, `check`, and the **slots**: one `password` slot and an optional `recovery` slot (the data key wrapped under a key derived the same way from a recovery code). A slot opens only with the right password; `check` proves the opened key is the one the items were written with (XChaCha20-Poly1305 alone doesn't commit to its key).

### Items

```
item_id    = hex(HMAC-SHA256(item_key_id, provider + "\n" + natural key))   opaque to the server
plaintext  = canonical JSON {provider, key, value, value_by_platform, platforms, modified_at, device, deleted, history}
ciphertext = XChaCha20-Poly1305(data_key, nonce 24 random bytes, plaintext,
             aad = "user_sync@1|item|" + tenant + "|" + user + "|" + item_id + "|" + version + "|" + kid)
```

The same login, bookmark or preference on two devices gets the same `item_id`, so the server can do compare-and-set without knowing what it is. Each item is at most 256 KiB after encryption (a bookmark folder or `browser.uiCustomization.state` fits easily); bigger values (KeePass databases) are split into parts, each its own item, with a small index item listing the parts' IDs and hashes, uploaded parts first and the index last, so a device never sees a half-written file. Plaintext is zeroed after use (`zeroize`).

### Remembering the key on a device

After the person types their sync password once on a device, the opened data key is kept so they aren't asked again:

- Windows: in Credential Manager as a generic credential `MyDM/user-sync/<user id>` (protected by DPAPI under the person's own logon), persistence `LOCAL_MACHINE` (never roamed).
- Linux: in the Secret Service's login collection (unlocked with the person's login), attributes `mydm-user-sync`, user id. Without a Secret Service (headless), the key is not kept: the person runs `mydm-sync unlock`, which keeps it in memory until they log out (a small per-user process), or they choose "remember on this device" and it is stored in a file readable only by them (warned: anyone with root or the disk can read it).
- Android: wrapped by an Android Keystore key (`setUserAuthenticationRequired` off, unlocked-device-only on), in the agent's private storage.

"Forget on this device" in the tray removes it. Unenrolling or unlinking a device removes it too.

### Protection against a malicious server

- **No plaintext, no cheap guessing:** the server has the header, so it can try passwords offline, but each guess costs a full Argon2id run with the vault's memory; that is why the password must be long. This is the main limit of any password-derived design and is stated in the guide.
- **No swapping:** the AAD binds each item to tenant, user, item ID, version and key `kid`, so the server can't move an item to another user or another ID, or replay it as a newer version. Each device remembers the highest version it has seen per item and refuses older ones (a server that rolls data back is detected, and the tray says "the server's copy is older than this device's"; the device then uploads its own).
- **No forced key:** a device that has a remembered data key ignores a header whose slots don't open with it, or whose `check` differs, unless the person types their password and it opens the new header (that is how a [reset](#password-change-reset-and-a-forgotten-password) reaches other devices). A forged header can't make a device encrypt under a key the server knows, because the server doesn't know the password.
- **No server-chosen parameters:** devices refuse KDF parameters below the floor, so a server can't weaken a password change by lowering them.
- The vault is reached only over the device's pinned mTLS channel; the server authenticates the device and the OS user link ([below](#who-is-the-user-on-a-device)), which limits who can fetch ciphertext, but the design does not depend on it.

## Password change, reset and a forgotten password

| Situation | What happens | Data kept? |
| --- | --- | --- |
| **Change** (person knows the old password, or is on a device with the remembered key) | The tray asks for the new password (old one too when the key isn't remembered), makes a new salt and `password` slot for the same data key, and uploads the header with `header_version + 1`. Items are not touched. Other devices keep working with their remembered key; a device without one asks for the new password | Yes |
| **Forgotten, but a device still remembers the key** | On that device: **Set a new sync password** (no old password needed; the device's own login protects the remembered key). Same as a change | Yes |
| **Forgotten, recovery code available** | The person types the recovery code on any device; it opens the `recovery` slot, and they set a new password | Yes |
| **Forgotten, nothing else** | **Start over:** the person (on a device) or an admin (console, `user.manage`, audited) resets the vault: the server deletes the header and every item. The next device that opts in makes a new vault. Local copies on devices are not deleted, so the person's logins, bookmarks and settings still on their devices are uploaded again from there | No, on the server; yes, what is still on the devices |

- **Recovery code:** offered at setup (on by default, the person may decline): 128 random bits shown once as 26 base32 characters in groups, for printing or a password manager. A new code can be made from any unlocked device, which replaces the slot. The KDF for the recovery slot is HKDF only (the code has full entropy).
- **No admin or server recovery.** An escrow copy held by the organisation would mean the server or its admins could decrypt, which the ask rules out. If the owner wants an organisation recovery key later, it would be an offline key (like the trust root) whose public half wraps a third slot, made visible to the person, and its own decision.
- A reset or a new data key reaches other devices as a header they can't open with the remembered key: they stop syncing, keep their local data, and ask the person for the (new) password, then merge their local items into the new vault.

## Conflicts and merging

Owner, 5 Dec 2026: "try to support merge resolution". MyDM merges by itself wherever the data allows it, and asks the person only when two devices made different changes to the same value and neither can be picked safely.

**How a conflict is found.** The server keeps one current version per item, a number it assigns (never reused). A device uploads a change with `base_version` (0 for new); the server stores it only if that is still current (compare-and-set), else answers `409` with the current version. Uploads are batched; each item succeeds or conflicts on its own. The server never merges: it can't read the items.

**Three-way merge on the device.** Each device keeps, encrypted in its local cache, the **base**: the item as it was at its last successful sync. On a `409` it has three copies (base, its own, the server's) and merges per field:

- A field changed on one side only: that side's value.
- A field changed on both sides to the same value: that value.
- A field changed on both sides to different values: the provider's rule below.
- The merged item is uploaded with the server's version as `base_version`; if that conflicts again (a third device), the merge repeats.

| Provider | Fields merged separately | Same field changed differently on both |
| --- | --- | --- |
| `browser.bookmarks@1` | title, URL, parent folder, position, tags, keyword | Title or URL: newer wins, the other kept in history. Position: both moves are replayed in time order. A move that would put a folder inside itself is dropped. A folder deleted on one side while the other added a bookmark to it: the folder comes back with only the new bookmarks in it |
| `firefox.prefs@1`, `chromium.prefs@1`, `keepass.settings@1` | each preference is its own item | Newer wins, the other kept in history (no prompt: settings are cheap to change back). JSON-valued preferences (`browser.uiCustomization.state`, Chromium lists) are merged as JSON objects field by field, lists as sets |
| `git.credentials@1`, `cli.tokens@1`, `env.tokens@1`, `firefox.logins@1`, `windows.credentials@1` | secret; user name; description and other attributes | Secret: **ask the person** (below). Other attributes: newer wins |
| `keepass.databases@1` | entries and groups inside the database ([below](#merging-keepass-databases)) | as KeePass merges: newer entry wins, the older goes into the entry's own history |

- **Changed on one side, deleted on the other:** the change wins and the item comes back (a deletion never destroys an edit made after the last sync), except for credentials, where the person is asked "deleted on <device>, changed here: keep it?".
- **Newer** means the later `modified_at` (device clock, inside the ciphertext; a clock more than a day ahead is clamped to the server's time from the sync answer). The losing value is kept as a **previous value** inside the merged item (at most 3, counted in the size limit), so the person can undo from the tray's history list.

**When the person is asked.** Two different secrets for the same login can't be chosen automatically: one of them is probably stale, but the newer one isn't always right (a token rotated on one PC, an old one pasted back on another). Until the person answers, the device keeps using the value it had, so nothing stops working; the other device's value waits in the item. The tray shows **Sync needs you: 1 conflict**, and the Settings sync window lists each with both sides (where it came from, when; secrets hidden until shown) and **Keep this one**, **Keep the other one**, or **Keep both** (for git logins and Credential Manager entries: the second becomes a separate entry with a suffix on its description). The answer is uploaded like any change and reaches the other devices. Unanswered conflicts don't block other items.

**Deletes** are tombstones (the item's ciphertext replaced by a small encrypted `deleted` record) kept for `user_sync.tombstone_days` (default 90), so a device offline for less than that applies the delete instead of bringing the item back. A device offline longer has no common base: it does a two-way merge and asks the person about items the server no longer has ("Keep on this device and sync again?").

**First sync on a new device** is a two-way merge with no base: items only local are uploaded, items only on the server are written locally; the same item on both is merged with "newer wins" for settings and bookmarks and a prompt for differing secrets. For bookmarks, a local bookmark with the same URL in the same folder as a synced one is treated as the same bookmark (and its GUIDs mapped), so turning sync on twice doesn't double the tree.

### Merging KeePass databases

A `.kdbx` file is encrypted under its own master key, so a merge needs the database opened. Three ways, tried in order:

1. **KeePassXC's own merge**, when KeePassXC is installed: when both sides changed, MyDM asks the person for the database's master password (and key file or hardware key, as the database needs) in the Settings sync window, writes the other side to a temporary file readable only by the person, and runs `keepassxc-cli merge --same-credentials <ours> <theirs>`, passing the password only on standard input. KeePassXC merges entry by entry (by UUID, newer modification time wins, the older version goes into the entry's history, deletions follow its deleted-objects list). The merged file is then synced as the new version. The password is held in memory for that one merge and then wiped. **Built** (6 Dec 2026) as `mydm-sync keepass merge <name>` without MyDM handling the password at all: it runs `keepassxc-cli merge --same-credentials [--key-file <key>] <database> <copy>` for each conflict copy with the terminal handed to KeePassXC, which asks for the master password itself, and deletes a copy only after KeePassXC merged it (`keepass::conflict_copies`, `merge_args`). Asking in the Settings sync window comes with the WinUI 3 window.
2. **The KeePass app the person has open** (KeePass 2, KeePassDX): MyDM writes the other side beside the database as `<name> (from <device>, <date>).kdbx` and the window walks the person through **File → Synchronize** (KeePass 2) or **Database → Merge from database** (KeePassXC GUI). When the copy has been merged and deleted, MyDM syncs the result.
3. **Nothing open and no answer:** both files are kept (the newer in place, the other as the copy above), so nothing is lost; the conflict stays in the list.

MyDM does not merge kdbx itself: the Rust KeePass library available today rewrites the whole inner XML and drops fields it doesn't know (plugin data, custom icons in newer formats), so a merge by MyDM could quietly lose data. If that changes, an in-process merge can replace step 1 (a later decision).

## Who is the user on a device

Synced data belongs to a **device user** (`end_users`), not a console account. The agent service knows which OS account is talking to it (peer UID on Linux, the pipe client's token on Windows, the same as temporary admin rights) and maps it to a device user through a **link**:

- **Accounts made by user sign-in** (contract §23) are linked automatically to the device user who signed in.
- **Other accounts:** on opt-in, the person types their MyDM user name and MyDM password in the tray; the agent sends them over mTLS to the server, which checks them like user sign-in (rate limits, lockout, audit) and links that OS account on that device to that user. Or an admin links it in the console (device page, "Settings sync": OS account name → device user), or hands the person a one-time link code (8 digits, 15 minutes).
- A link needs the policy to allow the user on that device: `who` = `primary_user` (default: only the device's primary user) or `any_user` (shared PCs). An OS account links to at most one device user; a device user can be linked on many devices.
- Unassigning the user from the device or unenrolling removes the link; the device then forgets the remembered key and stops syncing (local copies stay, as the person's own data).
- Root/SYSTEM and service accounts can't be linked.

## Where the code runs

```
 person's apps (git, gh, Firefox …)
        │  provider read/write, credential helper, shell snippet
 mydm-sync  (runs as the person; crypto, providers, merge)   ←  tray: "Settings sync" window
        │  agent_local@1  usersync_* (ciphertext only)
 mydm-agent service  (maps the OS account to the device user, relays)
        │  mTLS  /device/v1/user-sync/*
 mdm-device  (stores ciphertext, compare-and-set, size limit)  →  MQTT nudge to the user's other devices
```

- New crate `ui/mdm-user-sync` (library: format, crypto, merge, providers) and binary `mydm-sync` (CLI and git credential helper), shipped in `mydm-agent-desktop` and the MSI next to the tray; the tray gets a **Settings sync** window (status, providers on and off, unlock, change password, recovery code, history, forget on this device). WinUI 3 on Windows 10 1809+, a tray dialog elsewhere (Windows 7 gets the web-style fallback like the store).
- The agent service never sees plaintext or the key: it only relays `usersync_*` requests of a fixed shape over `agent_local@1` and answers with ciphertext. It does not run the KDF.
- **When it syncs** (owner, 5 Dec 2026: "does it use a file watcher to monitor, or periodic polling?"): both. Watchers catch changes quickly, and a slow full scan catches anything a watcher missed.
  - **Local changes, watched:** `mydm-sync` watches only the files and keys on the providers' allow-lists, never whole folders: file changes through `ReadDirectoryChangesW` on Windows and `inotify` on Linux (one watch per parent folder, events filtered to the listed names), registry keys through `RegNotifyChangeKeyValue`, Secret Service items through its `ItemCreated`/`ItemChanged`/`ItemDeleted` D-Bus signals, and the git credential helper's `store` and `erase` calls, which are changes in themselves. A change is picked up 5 seconds after the last event (apps save in bursts), so one save is one upload.
  - **Local changes, polled:** where Windows offers no change notice (Credential Manager entries, Web Credentials, Start pins in `start2.bin` while Start is running) `mydm-sync` compares a hash of what it last synced every 5 minutes, which reads little and writes nothing.
  - **Full scan:** every `interval_minutes` (policy, default 15), at sign-in, after the PC wakes up and when the network comes back, every provider is read again and compared with the last synced state. This is the safety net for missed events (network folders, a watcher queue that overflowed, a change made while `mydm-sync` wasn't running).
  - **Apps that must be closed** (browsers, IDEs, WinMerge, KeePass settings): incoming changes wait until the app's process exits (watched with a process handle on Windows and `pidfd` or `/proc` on Linux), then are written.
  - **Remote changes:** after a device uploads, the server nudges the person's other linked devices over MQTT (`policy::push()` kind `user_sync`, the same push as policies). The agent passes the nudge on over the local socket to `mydm-sync` (a waiting `usersync_wait` request, answered at once), which pulls. When MQTT isn't connected, the full scan's pull every `interval_minutes` brings the changes instead.
  - It runs only while the person is signed in, and respects the agent's metered-network and user-pause rules (docs/design/roaming-metered-networks-and-user-pause.md): on a metered network only credentials and settings sync, and pictures and KeePass databases wait.

## Size limits

Owner, 5 Dec 2026: 10 MB per person "configurable", then "allow configurable sync storage max size". Every limit is a setting on the console's **Settings** page (category *Settings sync*) or on the person's or group's page; none is a constant.

| Limit | Where it is set | Default | Enforced by |
| --- | --- | --- | --- |
| **Per person** | server setting `user_sync.max_mb_per_user` (0–1024 MB) | **10 MiB** (10,485,760) | the server |
| Per person, for a device group | a value for a device group (`user_sync_group_limits`, set on the group's page); a person gets the **largest** value of the groups their linked devices are in | the server default | the server |
| Per person, one person | the device user's page (`end_users.user_sync_max_mb`), wins over both above | not set | the server |
| **Whole server** | `user_sync.max_total_gb` (0 = no limit beyond the disk) | 0 | the server: when the total of all people reaches it, uploads that grow anyone's data are refused (`507`, "the organisation's sync storage is full"); shrinking and deleting still work. The console warns at 80 % and shows the total beside the content store's free space |
| **Per provider or app** | policy `desktop.user_sync@1` / `android.user_sync@1` `provider_limits` (e.g. `{"keepass.databases": 5242880, "personal.pictures": 4194304}`) | none | the **device**: the server can't see which provider an item belongs to, so `mydm-sync` refuses to upload past a provider's limit and says so in the window |
| Per item / batch / items per person | `user_sync.max_item_kb` (default 256 KB), `user_sync.max_batch_kb` (2048 KB, at most 16 MB), `user_sync.max_items_per_user` (50,000) | as given | the server |

- The size counted for a person is the stored ciphertext of their current items and tombstones plus the header. Usage is kept in the vault row in the same transaction as each change, and the server-wide total is the sum (cached per minute).
- An upload that would go over a limit is refused as a whole batch (`413` with `used`, `limit` and which limit), so a device never ends up with half a change. The tray shows usage ("3.1 MB of 10 MB") and, when full, which providers use most (it knows; the server doesn't).
- Lowering a limit below what someone uses keeps their data but refuses further growth until they are under it; the console lists who is over.
- The server sizing panel (`console/src/sizing.ts` `FEATURES`) gets a line for settings sync: disk = people × their limit at most.

## Policy, server, API and RBAC

- **Setting types** (new, so older agents report them `unsupported`, counted as compliant): `desktop.user_sync@1` (Windows and Linux) and `android.user_sync@1`. Fields: `enabled`, `providers` (list of allowed provider names), `who` (`primary_user`, `any_user`), `interval_minutes`, `provider_limits`, `pictures_scope` (`same_platform`, `everywhere`), `env_mode` (`on_demand`, `persist`), `env_allow` (names and `*` patterns), `bookmarks_scope` (`per_browser`, `shared`), `browsers` (`firefox`, `edge`, `chrome`, `chromium`), `browser_profiles` (`default`, `person_chooses`, `all`), `windows_credential_targets` (target patterns), `keepass_files` (paths or patterns), `keepass_key_files` (`never`, `person_chooses`), `firefox_prefs_extra` and `chromium_prefs_extra` (more allowed preference names; the always-excluded list can't be overridden), `recovery_code` (`offer`, `require`, `off`), `remember_key` (`allowed`, `secret_service_only`, `never`). JSON Schemas in `schema/settings/`.
- **Device API** (`/device/v1/user-sync`, device certificate only, never the bearer fallback):
  - `POST /link` `{os_account, username, password}` or `{os_account, code}` → `{user_id}`; `DELETE /link`.
  - `GET /vault?os_account=` → header (or `404` none yet); `PUT /vault` `{header, base_header_version}` (create or replace; `409` on a stale version).
  - `GET /items?os_account=&since=<cursor>` → changed items `{item_id, version, ciphertext, device_id, updated_at}` in pages; `POST /items` `{changes: [{item_id, base_version, ciphertext}]}` → per item `ok` with the new version or `conflict` with the current one; `413` over the limit.
  - `DELETE /vault` (reset by the person, from the device). Every answer carries `used`, `limit`, `server_time`.
- **Local socket** `agent_local@1` (additive): `usersync_status`, `usersync_link`, `usersync_get_vault`, `usersync_put_vault`, `usersync_pull`, `usersync_push`, `usersync_reset`. The agent fills in the OS account from the connection, never from a request field.
- **Database** (migration `20261206000400_user_sync`): `user_sync_links` (tenant, device, os_account, end_user, linked_at, linked_by), `user_sync_vaults` (tenant, end_user, header jsonb, header_version, bytes, created_at, updated_at), `user_sync_items` (tenant, end_user, item_id, version, ciphertext bytea, size, deleted, device_id, updated_at; one row per item, upserted), `end_users.user_sync_max_mb`, `user_sync_group_limits`, `user_sync_link_codes`, `user_sync_daily`. Usage is kept in the vault row in the same transaction as each change.
- **Admin API:** `GET /api/v1/user-sync` (per user: on/off, devices, item count, bytes, last sync), `GET /api/v1/end-users/{id}/user-sync`, `DELETE /api/v1/end-users/{id}/user-sync` (reset), `PUT /api/v1/end-users/{id}/user-sync/limit`, `POST /api/v1/devices/{id}/user-sync/links` and `DELETE …/{link}`, `POST /api/v1/end-users/{id}/user-sync/link-codes`. Permissions: `user_sync.view` (every built-in role) and `user_sync.manage` (Owner, Admin, Helpdesk). `mydmctl user-sync …` for each.
- **Audit:** `user_sync.enabled`, `user_sync.linked`, `user_sync.unlinked`, `user_sync.password_changed` (a new header version, which the server can see), `user_sync.reset`, `user_sync.limit_changed`, `user_sync.limit_refused`. Items are not audited one by one (that would be a log of the person's activity); daily counts per user are.
- **Console:** Device users page shows usage and the reset; device page shows linked OS accounts; Settings shows the limit and KDF memory.

## Older agents and older servers (rule 5)

- Older agents report `desktop.user_sync@1` and `android.user_sync@1` `unsupported` (compliant) and never see the new endpoints. Devices that never link never appear in usage.
- A new agent against an older server gets `404` from `/device/v1/user-sync/*`; the tray shows "Settings sync isn't available on your organisation's server" and does nothing.
- An older `mydm-sync` meeting a newer provider's items keeps them untouched; a newer `user_sync@N` header format would be refused with "update MyDM to sync" rather than misread.

## Key rotation (rule 2)

- **Data key:** `kid` `udk-<n>`. **Rotate sync key** in the tray (also done after a reset, and offered after a device is lost): make `udk-<n+1>`, put it in the header next to the old one (`next`), re-encrypt every item under it in batches, then make it current and drop the old one from the header. Devices accept both while the header lists both. A lost device's remembered key is then useless for new data; its old data was already on it.
- **Password and recovery slots** rotate with a password change or a new recovery code.
- **No server key** is involved, so nothing enters the server's `signing_keys`/`secret_keys` or the phase 9 drill except a test that rotates the data key while two devices keep syncing. The key inventory gets a line saying so.

## Build steps and exit tests

1. Contract §36 (`user_sync@1` header, item, AAD strings, API) and test vectors; `mdm-user-sync` crypto and merge with unit tests, Java twin in `android/core`.
2. Server: migration, device API, admin API (with app definition upload and its guard rails), settings, RBAC, audit, MQTT nudge; `mdm-device/tests/user_sync_flow.rs` (link, create vault, two devices, compare-and-set conflict, tombstone, over-limit `413`, reset, a device with an old remembered key after a reset, a rolled-back server copy refused).
3. Agent relay on `agent_local@1` and the link from sign-in accounts; e2e test in `agent/mdm-agent/tests/user_sync.rs` with two agents and two `mydm-sync` clients against the real server.
4. Three-way merge engine with tests per provider (one-sided edits, same edit, differing edits, edit against delete, a third device during a merge, no base after a long absence); providers one at a time, each with fixture tests: `git.credentials`, `cli.tokens`, `env.tokens`; then `browser.bookmarks` (Chromium JSON, Firefox places.sqlite), then `firefox.prefs`, `chromium.prefs`, `app.settings` (WinMerge, KeePass), `windows.settings`, `windows.shell_layout`, `firefox.logins` (fixture profiles made by Firefox with and without a primary password), `keepass.databases` and `keepass.settings` (fixtures saved by KeePassXC and KeePass 2).
5. Tray window and Android **My settings**; translations; console pages; `mydmctl`; user guide `docs/USER-SYNC.md` with screenshots.
6. Lab (queued with the coordinator): Windows 11 VM and Ubuntu desktop VM linked to the same device user: a git login stored on one is used by `git clone` on the other; a `gh` token; an env token in a new shell; a second Firefox profile named "Work" on one VM is matched by name on the other and keeps its bookmarks apart from the default profile's; a bookmark added in Edge on Windows appears in Chromium on Ubuntu (scope `shared`) and in Edge's file after it is closed; a Firefox preference and a Firefox saved login; WinMerge's compare options and a file filter; VS Code settings, key bindings and the extension list, and IntelliJ IDEA's keymap, colour scheme and live templates; a PuTTY session, a WinSCP site with its saved password and a DBeaver connection with its password appear on the other VM and connect; dark mode, mouse speed and taskbar and Start pins set on one Windows 11 VM appear on a second one after sign-in; a wallpaper, lock screen and account picture set on Windows reach the other Windows VM, and a GNOME wallpaper reaches the Ubuntu VM and (scope `everywhere`) the emulator; a branded wallpaper is left alone with `person_override: never` and replaced by the person's with `allowed`; the server-wide limit refuses growth; a KeePassXC database changed on Ubuntu opens with the change in KeePass 2 on Windows, and conflicting changes merged by `keepassxc-cli` (and, without KeePassXC, a copy left to merge); a bookmark renamed on one PC and moved on the other ends up renamed and moved; two different git tokens raise a prompt and the chosen one reaches both; the network cut and restored; a password change and a reset; the emulator shows the token. The server's database contains no plaintext (searched for every test value).

## Decisions for the owner

Approved on 5 Dec 2026, all as recommended, with extensibility added ("approve and make it extensible", [Adding apps](#adding-apps-definitions-uploaded-by-admins)). Added after the approval at the owner's request the same day: the [size limits](#size-limits) per group, server-wide and per provider, and [pictures](#pictures-wallpaper-lock-screen-account-picture).


1. **Separate sync password** (recommended), rather than the MyDM sign-in password, which the server receives at sign-in and could use to derive the key.
2. **Forgotten password:** recovery code offered by default, reset from any device that remembers the key, otherwise start over from what's on the devices. **No organisation escrow** (recommended, since escrow would let the server side decrypt).
3. **Remember the key on the device** in Credential Manager, the Secret Service or the Android Keystore (recommended), so people type the sync password only once per device.
4. **Chromium settings:** only untracked preferences; tracked ones (home page, startup pages, search engine) are left to browser policy rather than forging Chromium's MACs (recommended).
5. **Firefox bookmarks need a SQLite writer:** `rusqlite` with bundled SQLite in `mydm-sync` only (recommended; the server stays pure Rust), or skip Firefox bookmarks.
6. **Default bookmark scope** `per_browser` (recommended) or `shared`.
7. **Environment tokens** default `on_demand` (nothing in plain text on disk) with `persist` as an admin option (recommended).
8. **Firefox saved logins** as an opt-in provider, decrypted and re-encrypted in Rust (recommended), or leave website passwords to KeePass and sync only Firefox bookmarks and settings.
9. **KeePass:** sync `.kdbx` files as they are (MyDM never sees the master password), key files only when the person ticks it, conflicts kept as a second file for KeePass to merge (recommended).
10. **Allow-lists:** each provider touches only the files in the table under "Only essential files"; admins can narrow them and add preference names, never files (as asked).
11. **Windows Credential Manager:** sync generic, visible-password and Web Credentials through the API; Windows credentials (Remote Desktop, shares) only when the person types the password into MyDM once, since Windows won't hand existing ones out (recommended).
12. **Merging:** three-way merges per field on the device, newer wins for settings and bookmark fields, the person asked only for differing secrets, KeePass databases merged by KeePassXC's own `merge` with the master password typed once (recommended).
13. **Windows settings:** the allow-listed per-person values above plus taskbar pins and Windows 11 Start pins (`start2.bin` as a whole, same release family only); default apps, display and sign-in settings left out (recommended).
14. **Browser profiles:** synced per profile with their own IDs, the default profile on by default and others ticked by the person, matched on other devices by name, and the person asked when nothing or more than one matches (recommended).
15. **Other apps' settings:** one generic `app.settings@1` provider driven by reviewed app definition files, WinMerge first (compare options, colours, fonts, line and substitution filters, file filters; no recent files, paths or plugins), so more apps need no new code (recommended).
16. **Terminal and connection tools:** PuTTY, Tera Term, WinSCP, DBeaver, MobaXterm, Windows Terminal, OpenSSH config and Termix's client settings as app definitions; saved passwords travel only as credential items, decoded where the app only obfuscates them (WinSCP without a master password, DBeaver's built-in key), with the master password typed where it encrypts them (WinSCP), and not at all where MyDM can't decode them reliably (MobaXterm, Eclipse secure storage); private keys never (recommended).
17. **Code editors and IDEs:** VS Code (and Insiders, VSCodium) and the JetBrains IDEs as app definitions; settings, key bindings, snippets, schemes, templates and the extension or plugin list sync, extensions and plugins themselves are installed only on request from the Marketplace or the admin's internal source, and secrets, recent projects, paths and caches never sync (recommended).
