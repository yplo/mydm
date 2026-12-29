# Icon styles

How MyDM's icons look and how to add one (owner, 5 Dec 2026). Every icon is drawn from shapes by
`ui/assets/make-icon.py` (Pillow), never copied from an operating system or another product, and
the pictures it writes are committed. Run `python ui/assets/make-icon.py` after any change and
commit what it writes.

<!-- toc:begin -->
**Contents**

- [Small sizes](#small-sizes)
- [What there is](#what-there-is)
- [The design grid](#the-design-grid)
- [The styles](#the-styles)
  - [iOS (modern)](#ios-modern)
  - [iOS classic](#ios-classic)
  - [Windows 7](#windows-7)
  - [Metro](#metro)
  - [Windows 11](#windows-11)
  - [Material](#material)
  - [Linux desktops](#linux-desktops)
  - [Windows 3.1](#windows-31)
  - [Comic](#comic)
  - [Wacky](#wacky)
  - [Cubie](#cubie)
  - [Blocks](#blocks)
- [Colours](#colours)
- [Choosing a set](#choosing-a-set)
- [Adding an icon](#adding-an-icon)
- [Packages](#packages)
- [Your own icons per group](#your-own-icons-per-group)
- [Where the icons appear](#where-the-icons-appear)
- [Overview of every icon](#overview-of-every-icon)
  - [iOS (`ios`)](#ios-ios)
  - [iOS classic (`ios_classic`)](#ios-classic-ios_classic)
  - [Windows 7 (`windows7`)](#windows-7-windows7)
  - [Metro (`metro`)](#metro-metro)
  - [Windows 11 (`windows11`)](#windows-11-windows11)
  - [Material (`material`)](#material-material)
  - [GNOME (Adwaita) (`gnome`)](#gnome-adwaita-gnome)
  - [KDE Plasma (Breeze) (`kde`)](#kde-plasma-breeze-kde)
  - [Xfce (Tango) (`xfce`)](#xfce-tango-xfce)
  - [Cinnamon (Mint-Y) (`cinnamon`)](#cinnamon-mint-y-cinnamon)
  - [MATE (Menta) (`mate`)](#mate-menta-mate)
  - [Windows 3.1 (`win31`)](#windows-31-win31)
  - [Comic (`comic`)](#comic-comic)
  - [Wacky (`wacky`)](#wacky-wacky)
  - [Blocks (`blocks`)](#blocks-blocks)
  - [Cubie (`cubie`)](#cubie-cubie)
<!-- toc:end -->

## Small sizes

Small icons must be recognisable at 100 % scaling (owner, 25 Dec 2026), so nothing is just scaled down to 32 pixels or less. The glossy program icon's small sizes are drawn by hand (`SMALL` in `make-icon.py`), and the flat one is drawn anew for every size (`flat_mark`; `python ui/assets/make-icon.py program` writes only the program icon). The pictures of every set, an admin's own package included, are cut to their solid part and sharpened when a Windows menu or list shows them small (`ui/mdm-tray/src/crisp.rs`). The line icons of the older MyDM window and the Xfce app lie on the pixel grid (`ui/mdm-ui-core/src/info_icons.rs`), and the tray icon's mark is at least two pixels wide (`icon.rs`).

## What there is

| Icon | File | Style |
| --- | --- | --- |
| The MyDM program icon on Windows 10 and 11 (agent, tray, App Store, `mydmctl`, `mdm-keytool`) | `ui/assets/mydm-light.ico`, `mydm-dark.ico` (16 to 256 px) | Flat: filled shapes with soft gradients, a clear gap round the phone, each size drawn on whole pixels (`flat_mark`). The WinUI 3 windows switch between the two with light and dark mode; the program files carry the dark-mode one (owner, 25 Dec 2026) |
| The MyDM program icon on Windows 7 to 8.1 and Linux | `ui/assets/mydm.ico` (16 to 256 px), `mydm-{48,128}.png` | Windows 7, the mark's own shape without a background box, filling the picture from edge to edge; up to 32 px the same drawing on whole pixels, slightly exaggerated (`small_mark`; owner, 25 Dec 2026) |
| The "Sign in with your work account" tile on Windows 10 and 11 | `ui/assets/mydm-tile-flat.bmp` (192 px, 24-bit) | The flat icon of dark mode on deep navy: the sign-in screen is dark in both modes and doesn't say which is on. One picture for every size, so the icon fills most of the square (`flat_tile_picture`; `python ui/assets/make-icon.py signin`) |
| Account pictures of the accounts the sign-in makes, on Windows 10 and 11 | `ui/assets/mydm-account-flat-{48,192,448}.png`, `mydm-account-admin-flat-*.png` | The same person without gloss; administrators add a flat gold shield, larger in the 48-pixel picture (`flat_account`) |
| The same tile on Windows 7 to 8.1 | `ui/assets/mydm-tile.bmp` (192 px, 24-bit) | iOS classic, filling the square (Windows shows it in a frame) |
| The same account pictures on Windows 7 to 8.1 and Linux | `ui/assets/mydm-account-{48,192,448}.png`, `mydm-account-admin-*.png` | iOS classic, filling the square; administrators add a glossy gold shield badge |
| App Store category icons: apps, office, development, graphics, media, internet, communication, security, utilities, education, games, science, ai, business, health, travel, shopping, weather, sports, books, file_transfer (a folder with an arrow each way), cloud_storage (a cloud with a folder), remote_control (a screen with a pointer) | `ui/assets/icon-packs/<set>.mdmicons` (one package per set, 128 px PNGs) | every set |
| Status and app icons: store, compliant, noncompliant, warning, error, info, notification, message, settings (sliders, so it isn't mistaken for the utilities gear), camera, payment (a card), phone (a flip phone, for calls; the speech bubble is the communication category), password (a key), calendar, maps, news, photo, support (a headset), contacts (an address book), calculator, notes (a sticky note), iot (a chip with antenna waves), network (linked nodes), files (a folder), mail (the envelope; message is two chat bubbles), user, admin (a person with a shield badge), install, uninstall, delete (a bin), permission (a padlock), request (a paper plane), elevate (admin rights: a shield with an arrow up), update (two turning arrows), music, share, microphone, clipboard, text, add (plus), keyboard, mouse, usb (the USB trident, for device hardening), services (two gears), emoji (a smiley), switch (a toggle, on), lock and unlock (padlocks closed and open; permission is the closed padlock too); internet is the internet category's globe; media is the media category's play button | `ui/assets/icon-packs/<set>.mdmicons` | every set |
| Drivers, firmware and Windows updates (owner, 26 Dec 2026), without any maker's logo: driver (a card with a gear, for any other), graphics_card, sound, bluetooth (a device with waves, not the Bluetooth mark), printer, storage (a hard disk), processor (also chipsets and system devices), firmware (a chip with an arrow into it), monitor, battery, fingerprint, windows_update (an app window with an arrow down), security_update (a shield with an arrow down), feature_update (a window with a star), antivirus (a shield with a bug). `kind_for_driver`, `kind_for_firmware` and `kind_for_windows_update` pick one; network, camera, mouse, keyboard, usb, security, development (.NET) and services are shared with the rows above | `ui/assets/icon-packs/<set>.mdmicons` | every set |

The sets are `ios`, `ios_classic`, `windows7`, `metro`, `windows11` and `material`. `mdm_core::store_icons`
embeds every set (`SETS`, `KINDS`, `EXTRA`, `png_in`); the Android app carries the category icons
as `res/drawable-nodpi/icons_<set>_<kind>.png` (`ui/CategoryIcons.java`).

## The design grid

Every symbol is drawn once, as a function of a `Glyph`, on a 32 x 32 unit grid that the style maps
onto its drawing area (1024 px master, scaled down with Lanczos):

- Shapes are drawn `WHITE`: they are the symbol. Strokes are 1.6 to 3 units wide with round caps
  and joins; corners are rounded (2 to 7 units) unless the symbol needs a point.
- Details on top of a shape (lines on a page, a check on a shield, the dots of a speech bubble) are
  drawn `ACCENT` (the tile's colour in tile styles, white in the shape-only styles) or as
  `part("name")`, which the Windows 7 style paints as a part of its own.
- `g.paint("name")` names the part the following shapes belong to, for the Windows 7 palette.
  Other styles ignore part names.
- Keep a symbol inside units 2 to 30 and centred; leave room around thin strokes so they survive
  16 px.
- Shields have a rounded base (`shield_unit`), never a point.

## The styles

### iOS (modern)

`ios`, `flat_tile(rounded=True)`. A squircle (superellipse, exponent 4.6) filling 92 % of the
square, a soft vertical gradient from the colour lightened 12 % to a deeper shade, and the symbol
flat white on it, 20 % in from the edges. No gloss, no rim, no shadow.

### iOS classic

`ios_classic`, `tile()`. A rounded square (radius 22 % of its width) with a vertical gradient, a
glass gloss over the top half (a wide ellipse fading from 150 to 0 alpha), a reflected glow at the
bottom, a light inner rim and a faint dark edge, a soft drop shadow under the tile, and a white
symbol with a soft shadow. The sign-in tile and the account pictures use it filling the square.
The account pictures' person (`person()`) is a round head over square-cut shoulders (a rounded
rectangle, not an oval; owner, 5 Dec 2026), and the `user` and `admin` icons use the same shape.

### Windows 7

`windows7`, `shape_only(glossy=True)`. No tile: the symbol's own shape is the icon. Each part is
filled in its own colours with one of five gradients (`WIN7` in `make-icon.py`):

| Gradient | Look | Typical use |
| --- | --- | --- |
| `linear` | top to bottom | paper, plain shapes |
| `diagonal` | upper left to lower right | folds, edges |
| `radial` | lit from the upper left | discs, buttons, screens, globes |
| `split` | Aero glass: a light upper half over a deeper lower half with a hard step | shields, bags, bars, signs |
| `metal` | light, dark and light bands | rings, gears, stands, handles |

Each part gets a darker rim (its shape grown 5 px at master size), then one soft drop shadow
under the whole symbol and one glass gloss over its upper half. Use two to four colours per icon
and keep the family's colour for the main part. The MyDM program icon of Windows 7 to 8.1 and Linux is this style.

### Metro

`metro`, `flat_tile(rounded=False)`. A square tile in one flat colour (the middle of the kind's
gradient) and a flat white symbol, 24 % in from the edges. No gradient, gloss, rim or shadow. The
only style with a background box among the Windows looks; the automatic choice on Windows 8 and 8.1.

### Windows 11

`windows11`, `shape_only(glossy=False)`. No tile: the symbol's shape filled with one soft vertical
gradient (the colour lightened 10 % to a mid shade), a thin rim at 60 % alpha and a light shadow;
white details. The automatic choice on Windows 10 and 11 and on Linux.

### Material

`material`, `material_icon()`: Android's themed icons (Material You, Android 12 and later). A
circle filling 88 % of the square in a light tonal colour (the middle of the kind's gradient mixed
78 % towards white), the symbol flat in a deep tone of the same colour (its bottom colour darkened
22 %), 25 % in from the circle's edge, details knocked out in the container colour, and a faint
level-1 shadow below the circle. No gradient, gloss or rim. The automatic choice on Android.

### Linux desktops

Five sets, one per desktop's own icon theme (`LINUX_STYLES` in `make-icon.py`; owner, 5 Dec
2026). Every one keeps the white symbol (or, for Xfce, the symbol's own shape) and the kind's two
colours:

- **GNOME** (`gnome`, `adwaita_icon()`, Adwaita): a rounded tile (radius 11 % of the square, 80 %
  wide, a little shorter than it is wide) standing on a plinth: the same shape 6 % lower in the
  bottom colour darkened 30 %, which gives the tile its depth, and a soft shadow under both. The
  face has a gentle vertical gradient.
- **KDE Plasma** (`kde`, `breeze_icon()`, Breeze): a flat square with small corners (5 %) in one
  flat colour, the white symbol casting a long shadow at 45 degrees to the lower right (black at
  22 %, clipped to the square).
- **Xfce** (`xfce`, `tango_icon()`, Tango and elementary-xfce): no tile; the symbol's own shape
  with a three-stop vertical gradient (light, top colour, bottom colour), a dark outline in its own
  hue, a thin light inner edge (white at 45 %) and a small drop shadow.
- **Cinnamon** (`cinnamon`, `mint_icon()`, Mint-Y): a flat rounded square (radius 14 %) with a
  lighter diagonal fold over its upper-left half (white at 12 %), the white symbol with a soft
  shadow under it.
- **MATE** (`mate`, `menta_icon()`, Menta): a rounded tile (radius 13 %) with a dark outline, a
  three-stop vertical gradient and a light inner border (white at 40 %), as the classic GNOME 2
  icons.

### Windows 3.1

`win31`, `win31_icon()`: Program Manager's icons. Each part of the multi-colour drawing (the
Windows 7 palette's parts) is filled with one flat colour, pushed to full saturation and snapped to
the 16 VGA colours; the drawing is shrunk to 32 x 32 pixels, every pixel snapped to VGA again (a
pixel is either solid or empty), a one-pixel black outline goes round the shape, and the result is
enlarged pixel by pixel (nearest neighbour) so the pixels stay sharp. No gradient, gloss, soft edge
or shadow.

### Comic

`comic`, `comic_icon()` (owner, 5 Dec 2026: a set in the spirit of Comic Sans): hand-drawn marker
icons. The symbol's shape is warped gently along smooth waves (`_wobble`, a 16 x 16 mesh), so lines
wobble as a hand drew them; a thick outline in the kind's darkest tone; the colour (the kind's
gradient at 30 %, slightly lightened) printed a little off the line, down and right, as a cheap
comic print; a light stroke along its upper edge; a halftone dot shadow down and right; white
details.

### Wacky

`wacky`, `wacky_icon()` (owner, 5 Dec 2026): stick figures acting each icon out and poking fun
at it. The symbol is drawn as in the comic set at about half the square, and a stylised human
(owner, 5 Dec 2026: an improved stickman) acts on it by the icon's meaning (`POSES`). The figure
is a solid pictogram person in deep slate: a tapered torso (broad shoulders, narrower hips), thick
rounded limbs bent at elbows and knees and slimmer towards the hands and feet, round hands, small
shoes, and a solid head with a white cheeky face (eyes, and a grin, a smile, a strained "o" or a
pink tongue), with a soft shadow. It it **kicks** what goes away or goes wrong (delete, uninstall,
error, not compliant, warning, games, sports), **pushes** what moves (install, add, update,
request, share, admin rights, travel, shopping, files, network, services), **lifts** what it is
proud of (the store, apps, media, music, photos, compliant and more), **hugs** what it keeps
(lock, unlock, password, permission, security, health, people and messages), and **points and
laughs** at everything else (tongue out, with "ha" marks). A gentle wobble over the whole keeps
it hand-drawn. A new icon gets a pose by adding its name to `POSES` (otherwise it is laughed at).

### Cubie

`cubie`, `cubie_icon()` (owner, 5 Dec 2026): MyDM's own mascot, an original design (never a
copy of another company's character): a small orange cube with a lighter top and darker side, a
face (big eyes, pink cheeks, a mouth), stubby arms and legs and shoes. It lifts what it is proud of,
hugs what it keeps and holds out the rest with a matching face (cross, straining or cheeky), by the
wacky set's `POSES`.

### Blocks

`blocks`, `blocks_icon()` (owner, 5 Dec 2026): every icon a small block. A cube seen at a slant: the
front face square in the kind's colour with a gentle gradient, the top face above it (lighter)
and the right face beside it (darker), both receding up and to the right by 14 % of the square,
light edges along the front's top and left and the top's back, and a soft shadow on the ground.
The symbol on the front is built from 12 x 12 little raised cubes (voxels), each a white face
with its own pale top and grey side, drawn back to front; a cell is a cube where the symbol covers
it and no detail crosses it, so details (a keyhole, an exclamation mark) show as gaps.

Windows builds of the agent and tray leave these pictures out (`store_icons::has_set`); a Windows
PC given a Linux set shows the Windows 11 set.

## Colours

Each icon has a top and a bottom colour (`CATEGORIES` and `EXTRA` in `make-icon.py`), vibrant and
a step apart, for example blue `#6aaeff` to `#1c5ccc`. Meaning stays the same in every set: green
for compliant and approval, red for errors and not compliant, amber for warnings, blue for
information and messages, orange for notifications. The Windows 7 palette (`WIN7`) gives each
part its own pair and gradient.

## Choosing a set

`mdm.agent_ui@1` `store_icons` picks the set per device group (`auto` by default): Windows 7 gets
`windows7`, Windows 8 and 8.1 `metro`, Windows 10 and 11 `windows11`, Android `material`
(`mdm_core::store_icons::resolve`, Java `StoreIcons.resolve`). On Linux it follows the person's
desktop: the tray sends `XDG_CURRENT_DESKTOP` with `store_list` and `store_icon` (`agent_local@1`
`desktop`), and `store_icons::for_desktop` picks GNOME (also Ubuntu, Unity, Budgie, Pantheon),
KDE Plasma, Xfce, Cinnamon or MATE, and the GNOME set for any other desktop. The console's picker shows each set
with sample icons (`console/src/iconSets.tsx`, from `GET /api/v1/store-icons/{set}/{kind}`).

## Adding an icon

1. Write its symbol as a function of `g` in `make-icon.py` on the 32-unit grid: shapes `WHITE`,
   details `g.accent` or `part(...)`, parts named with `g.paint(...)`.
2. Add it to `CATEGORIES` (an App Store category) or `EXTRA` (anything else) with its top and
   bottom colour, and give it a `WIN7` entry: each part's gradient and colours, and `detail` when
   the remaining details shouldn't be white.
3. Run the script and look at the icon in every set at 128 and 32 px.
4. Add its name to `mdm_core::store_icons` (`KINDS` with its words in `WORDS`, or `EXTRA`) and to
   the `png_in` table; a category also goes into Java `StoreIcons` and `CategoryIcons` and is copied
   to `android/app/src/main/res/drawable-nodpi/icons_<set>_<kind>.png`.
   A symbol whose thin parts get lost between the 12 x 12 cubes of the `blocks` set gets its own
   cubes in `VOXELS` (make-icon.py).
5. Run the `store_icons` tests (Rust and Java): every name must have its own picture in every set.

## Packages

Every set is bundled into one file before it is distributed (owner, 5 Dec 2026):
`ui/assets/icon-packs/<set>.mdmicons`, written by `make-icon.py` with all 86 pictures (128 px
PNG). The format: `MYDMICONS1` and a newline, a 4-byte little-endian index length, a JSON index
`{"format": 1, "set": "<name>", "icons": {"<kind>": [offset, length]}}`, then the pictures in name
order (offsets from the end of the index), so a package is reproducible. Readers:
`mdm_core::icon_pack` (agent, tray and server embed the packages; the Linux desktop packages stay
out of Windows builds) and Java `IconPack` (the APK carries the sets Android offers as
`assets/icon-packs/`, copied by the `copyIconPacks` Gradle task). Both check every bound and hand
out only PNG or JPEG pictures. `GET /api/v1/store-icons/packs/{set}` downloads a built-in package.

## Your own icons per group

`mdm.agent_ui@1` `store_icon_overrides` (owner, 5 Dec 2026) lists pictures of the admin's own,
each for one kind (`kind` from `KINDS` or `EXTRA`, `image` an uploaded square PNG of at most
512 KB). They reach the devices of the groups the policy is assigned to and replace that kind's
picture in every set:

- The agent's content cache downloads them like any policy image; `appstore::kind_icon` answers
  the override when it is there and is a PNG or JPEG, else the set's picture. Apps without an icon
  of their own use it for their category, and `store_icon` with id `kind:<name>` answers any kind.
- An app with an exact picture (Gmail the envelope, `store_icons::EXACT`) shows the admin's own for that
  picture, else their own for its category, else the set's exact one (`store_icons::Picture`, on
  Android `StoreIcons.categoryBehind`).
- The tray asks for `kind:<name>` (`store::kind_icon`) for the menu pictures, the native store's
  default icon and button pictures, and the web store's `/api/glyph`; with an older agent or none
  reachable it uses its bundled copy.
- Android downloads them during the sync (`backend/StoreIconOverrides`) and the store shows them
  for categories.
- Publishing checks every picture is in the content store (`policy::image_refs`).

A whole package of your own: `store_icon_pack` (a `.mdmicons` file, at most 16 MB, uploaded
under **Own icon package**; console `x-editor: "file"`, `console/src/fileField.tsx`) replaces
the set for every icon it has; single pictures still win, and icons it lacks keep the set's.
Devices fetch it like any policy file (the agent's content cache, Android `StoreIconOverrides`)
and keep it in memory by its hash, so publishing an updated package rolls the new icons out like
any policy change. Make one by downloading a built-in set (**Download as a package** under each
set in the picker) or from a folder of `<icon name>.png` files:

    python ui/assets/make-icon.py pack <folder> ours.mdmicons "Our icons"

## Where the icons appear

- **Windows tray menu:** each entry shows its icon at the small-icon size in the device's set
  (`mdm_ui_core::menu::picture`: Sync now = update, Device status = info, Open App Store = store,
  Email = mail, helpdesk website = support, Request admin rights = elevate, give them back =
  permission, startup PIN = password, Settings = settings, Blocked apps = noncompliant, About =
  info).
- **Native App Store (Windows 7, 8 and 8.1):** follows the OS's own store style. Windows 7 shows a
  mixed list (32 px icon, name, version, status, publisher); Windows 8 and 8.1 mainly icons (a
  grid of 64 px icons with the name under each, details in the side pane), as the Windows Store
  did. The action button carries the install, update or request icon.
- **Web store** (Linux, and Windows where neither the WinUI 3 nor the native store runs): mixed
  cards; apps and unapproved catalogue entries without an icon get their category's icon, and the
  Install, Update and Request buttons carry theirs, in the set the agent picked (`icon_set`). The
  tray serves these from its own copy (`GET /api/glyph?set=&kind=|category=`, no agent call);
  with an older agent (no `icon_set`) the page keeps the first-letter tiles.
- **Other stores:** WinUI 3 (Windows 10 and 11, mixed list) and Android (Material cards in a
  grid) show category icons for apps without their own.
- **Sign-in:** the work account tile and the account pictures (standard and administrator).

## Overview of every icon

Every icon of every set, with the style's name above and each icon's name under it
(`docs/images/icon-sets/<set>.png`, written by `make-icon.py` with the packages). Use these
names for `store_icon_overrides`, in a package of your own and in code
(`mdm_core::store_icons::KINDS` and `EXTRA`).

### iOS (`ios`)

![Every icon in the iOS set](../images/icon-sets/ios.png)

### iOS classic (`ios_classic`)

![Every icon in the iOS classic set](../images/icon-sets/ios_classic.png)

### Windows 7 (`windows7`)

![Every icon in the Windows 7 set](../images/icon-sets/windows7.png)

### Metro (`metro`)

![Every icon in the Metro set](../images/icon-sets/metro.png)

### Windows 11 (`windows11`)

![Every icon in the Windows 11 set](../images/icon-sets/windows11.png)

### Material (`material`)

![Every icon in the Material set](../images/icon-sets/material.png)

### GNOME (Adwaita) (`gnome`)

![Every icon in the GNOME (Adwaita) set](../images/icon-sets/gnome.png)

### KDE Plasma (Breeze) (`kde`)

![Every icon in the KDE Plasma (Breeze) set](../images/icon-sets/kde.png)

### Xfce (Tango) (`xfce`)

![Every icon in the Xfce (Tango) set](../images/icon-sets/xfce.png)

### Cinnamon (Mint-Y) (`cinnamon`)

![Every icon in the Cinnamon (Mint-Y) set](../images/icon-sets/cinnamon.png)

### MATE (Menta) (`mate`)

![Every icon in the MATE (Menta) set](../images/icon-sets/mate.png)

### Windows 3.1 (`win31`)

![Every icon in the Windows 3.1 set](../images/icon-sets/win31.png)

### Comic (`comic`)

![Every icon in the Comic set](../images/icon-sets/comic.png)

### Wacky (`wacky`)

![Every icon in the Wacky set](../images/icon-sets/wacky.png)

### Blocks (`blocks`)

![Every icon in the Blocks set](../images/icon-sets/blocks.png)

### Cubie (`cubie`)

![Every icon in the Cubie set](../images/icon-sets/cubie.png)
