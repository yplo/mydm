# Bundled icons for well-known apps

Icons for often-used apps whose feed and package have none, only a small one, or one on a solid
background. The server shows one when it finds no better real icon for the app (design:
[Substitute icons](../../docs/design/console-look-and-feel-icons-and-layout.md)). As soon as MyDM
finds a sharp icon of the app's own, that one takes over by itself. The setting **Sharp icons from
MyDM** (Settings → App icons) turns them off.

| File | What it is |
| --- | --- |
| `app-logos.json` | The list (`app_logos_format` 1): one entry per app with its picture, SHA-256, licence, copyright, source and the package IDs it is for |
| `icons/` | The pictures: SVG, or WebP of 256 to 512 pixels |
| `originals/` | The projects' own files of the logos that were converted to WebP |
| `licences/` | The texts of their licences |
| `redraw.py` | Draws MyDM's own pictures after the apps' icons and updates their hashes in the list |
| `THIRD-PARTY.md` | Where each project's logo comes from, and its licence |
| `SURVEY.md` | How the 100 apps were chosen, what was wrong with each icon, and what each maker's rules say |

<!-- toc:begin -->
**Contents**

- [Rules](#rules)
- [Adding an app](#adding-an-app)
<!-- toc:end -->

## Rules

- **Read the maker's rules first** (owner, 26 Dec 2026): its licence, trademark and logo pages. The
  sentence that decides, its page and the date go into the entry's `rules`. Then one of three kinds:
  - **`logo`**: the project's own file, unchanged, from its own source, where its licence and rules let
    MyDM pass it on. Also where only the unchanged logo may be shown.
  - **`redrawn`**: drawn by MyDM after the app's icon, with the same motif, shapes and colours, where no
    rule speaks against it. Drawn by hand from simple shapes: never an enlarged or traced picture, never
    the maker's vector file.
  - **`generic`**: where the rules allow neither. No picture here: the app shows the platform's icon for
    its kind (`shows`, from `schema/app-icons`), and never a drawing after its logo. That is so for
    Microsoft, Google, Adobe and Meta, among others.
- **Never** a logo from an icon collection site.
- **The app's own icon wins** as soon as it is at least 128 pixels and has a transparent background.
- **`over_small`** says whether the picture also takes the place of the app's own icon of 32 to 127
  pixels (the default). Set it to `false` for an app people know better by its small icon.
- **Matched by package ID only**, never by name, and only for a feed that is one of MyDM's presets
  (`schema/feeds/presets.json`): somebody else's package with the same ID gets nothing.
- The pictures ship as separate files in the server image (`/usr/share/mdm/app-logos`,
  `MDM_APP_LOGOS_DIR`), not inside a program, so each keeps its own licence.

## Adding an app

1. Read the maker's rules and pick the kind. For a `generic` app, give its name a kind in
   `schema/app-icons/app-icons.json`, and that's all. Else add the picture to `icons/`: square, at least
   256 pixels, no solid background, small. An SVG must be simple enough for MyDM's reader of outside
   files (no masks, filters, text or embedded pictures); otherwise a WebP. For a drawing, add its shapes
   to `redraw.py`.
2. Add the entry to `app-logos.json` with the exact IDs (`winget`, `chocolatey`, `apt`, `dnf`,
   `fdroid`, `play`),
   the `rules` and its SHA-256. For a logo also a line in `THIRD-PARTY.md`, its original and its
   licence's text.
3. Run `cargo test -p mdm-api --lib substitute_icons`: it reads every picture and checks size,
   shape, hash and licence.
