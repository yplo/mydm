# Games in the inventory

**Status: built on branch `feature/games-inventory` with the recommended answers below; the owner has not approved the spec yet, and it is not merged before that (22 Dec 2026).** Asked for by the owner on 4 Dec 2026: show games installed through launchers and stores, so admins can find and block them.

<!-- toc:begin -->
**Contents**

- [Why the app list is not enough](#why-the-app-list-is-not-enough)
- [What the agents read](#what-the-agents-read)
- [What is sent](#what-is-sent)
  - [As built](#as-built)
- [Who sends it](#who-sends-it)
- [In the console](#in-the-console)
- [Blocking](#blocking)
- [Older agents and servers](#older-agents-and-servers)
- [Tests](#tests)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## Why the app list is not enough

A game launcher shows in the app list, but the games it downloads often don't: many launchers keep their own list and register nothing with Windows or the Linux package manager. An admin who looks for games today finds Steam and not what is in it.

## What the agents read

Reading only: the agent never starts a launcher, signs in to one or calls the internet.

| Launcher | System | Where its installed games are listed | Checked |
| --- | --- | --- | --- |
| Steam | Windows, Linux | `libraryfolders.vdf` names the library folders; each has `steamapps/appmanifest_<id>.acf` with `appid`, `name`, `installdir`, `SizeOnDisk`, `LastUpdated` | [`steamlocate`](https://docs.rs/crate/steamlocate/2.0.1/source/src/app.rs), a Rust reader of these files |
| Epic Games | Windows | JSON files `*.item` in `%ProgramData%\Epic\EpicGamesLauncher\Data\Manifests` | [`game-detector`](https://docs.rs/crate/game-detector/0.2.1/source/src/epic_games.rs) |
| GOG Galaxy | Windows | Registry `GOG.com\Games\<id>` | [`game-scanner`](https://docs.rs/crate/game-scanner/1.1.0/source/src/gog/utils/windows.rs) |
| Xbox and Microsoft Store | Windows 10, 11 | App packages with a `MicrosoftGame.config` in their folder. A game can lack the file, so an absent one proves nothing | [Microsoft](https://learn.microsoft.com/en-us/gaming/gdk/docs/features/common/game-config/microsoftgameconfig-overview) |
| Heroic | Linux | JSON lists of its Epic, GOG and Amazon back ends, under the person's configuration folder or its Flatpak's | Folder only ([issue](https://github.com/DavidoTek/ProtonUp-Qt/issues/168)) |
| Ubisoft Connect, EA app, Battle.net | Windows | Uninstall entries, matched by publisher and launcher | To check on a lab PC |
| Lutris | Linux | Its SQLite database in the person's data folder | To check on a lab PC |
| Flatpak | Linux | Installed apps whose AppStream category is Game | To check on a lab PC |
| Android | Android 8 and later | Apps whose category is `CATEGORY_GAME`; on older versions the deprecated flag `FLAG_IS_GAME` | [Android](https://developer.android.com/reference/android/content/pm/ApplicationInfo) |

The launchers don't document these files as interfaces, so they can change with any launcher update. A file the agent can't read makes that launcher's state `unreadable`, never "no games". Lines marked "to check" are left out of a release until a lab run with the real launcher has confirmed them.

A Steam manifest can outlive its game, so a game counts only while its folder exists.

## What is sent

A new optional inventory section `games` (rule 5: an older agent doesn't send it and counts as "not reported"):

```json
{
  "launchers": [{"id": "steam", "state": "read", "app_key": "Steam"}],
  "games": [
    {"launcher": "steam", "id": "70", "name": "Half-Life", "size_bytes": 589449723,
     "path": "D:\\SteamLibrary\\steamapps\\common\\Half-Life", "app_key": null}
  ],
  "truncated": false
}
```

- `launcher`: `steam`, `epic`, `gog`, `xbox`, `ubisoft`, `ea`, `battlenet`, `heroic`, `lutris`, `flatpak`, `android`. The server keeps an unknown one as it is.
- `state`: `read` or `unreadable`. A launcher that isn't installed is not listed.
- `app_key` is the game's entry in the app list where it has one, so the console doesn't count it twice.
- At most 2,000 games and 1 MB, names cut at 200 characters.
- **Never sent:** store accounts, play time, saved games, friends, or which person of a shared PC installed a game. On Linux the path is shortened to begin at `~`.
- Sizes change with every update, so they don't enter the change history; a game that appears or goes does.

Files in people's own folders are written by them. The agent, which runs as SYSTEM or root, reads them with limits on size and depth, refuses links that lead out of the folder, and treats every value as text to show, never as a path to open beyond checking that the folder exists.

### As built

- Shared rules in `mdm_core::games`, the readers in `agent/mdm-agent/src/games.rs`, Android in `sync/Inventory.java`. FreeBSD has no reader and sends nothing.
- First launchers: Steam, Epic Games, GOG, Xbox and Android. The others in the table wait for a lab check.
- The launcher's own entry in the app list travels as its `app_key`, so the console can block the launcher.
- The agent opens a launcher's file only when it is a regular file of at most 1 MB that is really below the launcher's folder, whatever links lie on the way (`Sys::read_bounded`). Shares on other machines are never read.
- Turned off again, a device that had reported games sends the section once with `"off": true`. The server then has no list from it and counts it as not reporting. Older copies stay in the inventory history until its retention ends.
- With Xbox nothing says "installed, no games": the Store always is, and a game can lack its file. So the launcher is listed only where a game was found.

## Who sends it

Off by default. The server setting `inventory.games` turns it on, for everyone or per device group, and reaches devices as the field `report_games` of `mdm.agent_config@1`. **Personal phones never send it**, and the server drops it from one that does. The device's status page says that installed games are reported while it is on.

## In the console

- **Apps → Games**: every game with its launcher, how many devices have it, and filters by group and launcher. Launchers MyDM couldn't read and devices that don't report are counted separately.
- **Device page → Inventory → Games.**
- `mydmctl games list` and `GET /api/v1/games`, with the permission the installed apps list needs.

## Blocking

**Block** on a game adds an entry to an app control block list that the admin picks; app control does the rest, with its own training, audit and enforcement.

- **Windows and Linux:** a rule for the game's folder. Folder rules follow the place, not the game: someone who can write to another folder can move the game there. The dialog says so and offers to block the **launcher** as well, by its publisher, which also stops new installs.
- **Games in a person's home folder** (most of Steam on Linux) have another address for every person, and folder rules need a full one. There the console offers the launcher only.
- **Android:** a rule for the package, as for any app.
- A game that several launchers list gets one rule per folder.

There is no built-in list of forbidden games, and nothing is blocked by itself.

## Older agents and servers

An older server ignores the section; an older agent never sends it. No wire format changes, no compliance effect, and no device becomes non-compliant because of a game. The section and setting are additive within v1 of the contract.

## Tests

- Parsers against small files made for the tests: normal, cut off, nested too deep, very large, and with a link out of the folder.
- Server: section stored, personal phones stripped, "not reported" kept apart from "none".
- Lab: Windows 11 with Steam, Epic and GOG and one free game each; Ubuntu with Steam and Flatpak; the emulator with an F-Droid game. Installing the launchers means downloads and accounts, so the owner has to agree first; free games need no purchase.

## Decisions for the owner

| Question | Recommended | Otherwise |
| --- | --- | --- |
| Off or on at first? | Off, since it shows what people do for fun | On for new installations |
| Which launchers first? | Steam, Epic, GOG, Xbox and Android; the rest after a lab check | All at once, later |
| How to block | Through app control, by folder, package or launcher | Uninstall games from the console, which needs each launcher's own uninstaller |
