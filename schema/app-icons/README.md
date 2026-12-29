# App icons by name

Two lists (`app_icons_format` 1) sort well-known apps into the kinds of the App Store's icon sets (`mdm_core::store_icons`, [styles](../../docs/design/icon-styles.md)), so an app without an icon of its own gets a fitting one by its name: LibreOffice the office icon, Steam the games icon. The pictures are MyDM's own drawings, in every set. The lists hold names only and ship no maker's logo, since logos are trademarks with terms of their own. Since 26 Dec 2026 (owner) some well-known apps do have a picture of their own, with the project's logo where its terms allow: that is a separate set, [`schema/app-logos`](../app-logos/README.md), matched by package and never by name.

| File | What it holds |
| --- | --- |
| `app-icons.json` | About 1,200 apps sorted by hand. It wins over the other list. |
| `app-icons-feeds.json` | About 8,000 more, **generated** from the package lists of winget, Chocolatey and the Linux distributions. Never edit it by hand. |
| `app-icons.bin` | Both lists packed with gzip, about a third of their size: the one file the server, the agents and the Android app carry. **Generated** |
| `build.py` | Writes `app-icons-feeds.json` and `app-icons.bin` |
| `checks.json` | Examples that the Rust and the Java tests both run |

**Which kind an app gets:** a more exact picture for its name, when `app-icons.json` has one; else its category, when that says one; else its name in these lists; else the general icon.

**More exact pictures** (27 Dec 2026): `app-icons.json` may also name mail, contacts, phone, maps, calculator, calendar, notes, photo, payment, music and files (`store_icons::EXACT`, Java `StoreIcons.EXACT`), so Gmail shows an envelope and not the speech bubble of its category. They are pictures of the same sets, not categories: no admin picks one, the console's filters don't list them, and their names never reach a device, because every program has its list and its pictures together. An older agent keeps the icon of the app's category. An admin's own picture (**Own icons**) for the exact one goes first, then their own for the app's category (`store_icons::Picture`, Java `StoreIcons.categoryBehind`).

**How names are matched** (`store_icons::kind_for_name`, Java `StoreIcons.kindForName`). Case and punctuation don't count.

- `app-icons.json`: the longest entry the name starts with wins, so `Firefox` also covers `firefox-esr` and `Firefox 146 (x64)`. One of the `publishers` in front of a name may be missing from the entry (`Mozilla Firefox`). An entry of one or two letters (`R`, `Go`) must be the whole name, apart from a version after it.
- `app-icons-feeds.json`: the whole name must be the same, apart from a version, the processor, and "install" or "portable" at its end.

Add an app to `app-icons.json` under its kind, in alphabetical order, once, then run `python schema/app-icons/build.py --pack`. The test `known_names_are_listed_once` fails when the packed file is out of date or a name is in both lists; for the second, take it out of `app-icons-feeds.json` by making that list again (below).

## Making the generated list again

Each tag of winget and Chocolatey, each Debian section and each F-Droid category votes for a kind. An app is listed when the votes are clear: it is in several of the lists, or its tags in one list leave no doubt. Parts of apps (libraries, plug-ins, language packs), everyday words (`Notes`, `Player`) and apps only F-Droid has (an APK brings its own icon) are left out.

The input is the feed cache of a server with the preset feeds, read-only:

```sql
\copy (select f.name feed, f.kind, package_id, p.name, p.publisher, left(p.description, 200) descr, section, category, left(keywords, 200) kw, homepage from feed_packages p join app_feeds f on f.id = p.feed_id) to 'packages.csv' csv header
```

```sh
python schema/app-icons/build.py packages.csv [--show <name> ...]
```

Last made on 20 Dec 2026 from 17,459 winget and 12,687 Chocolatey packages and the Debian, Ubuntu, Fedora, EPEL, Rocky, AlmaLinux and Alpine lists.
