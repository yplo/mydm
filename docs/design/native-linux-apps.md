# Native Linux apps

The App Store and the MyDM window (status, settings, settings sync, about) as an app of the desktop itself, for GNOME, KDE Plasma and Xfce (owner, 25 Dec 2026: "real apps for the major ui such as xfce, gnome and kde" and "put each in different agent package"). The tray's pages (`ui/mdm-tray/src/open_page.rs`) stay for every other desktop.

<!-- toc:begin -->
**Contents**

- [The apps](#the-apps)
- [One package per desktop](#one-package-per-desktop)
- [How they reach a device](#how-they-reach-a-device)
- [Security](#security)
- [Building](#building)
- [Not done](#not-done)
<!-- toc:end -->

## The apps

| Package | Program | Toolkit | Needs |
| --- | --- | --- | --- |
| `mydm-agent-gnome` | `mydm-gnome` | GTK 4 and libadwaita | GTK 4.8, libadwaita 1.2: Debian 12, Ubuntu 24.04, Fedora, RHEL 10 family |
| `mydm-agent-kde` | `mydm-kde` | Qt 6 and Kirigami | Kirigami for Qt 6, so Plasma 6: Debian 13, Ubuntu 26.04, Fedora 40, openSUSE Tumbleweed |
| `mydm-agent-xfce` | `mydm-xfce` | GTK 4 | GTK 4.8 |

The code is in [`ui/mdm-linux`](../../ui/mdm-linux/README.md). An app runs as the person, holds no secret and changes nothing itself: the store asks the agent over its local socket, and the MyDM window shows and switches what `mydm-tray --info-json` and `--info-action` offer. The icon sets come from the tray too (`mydm-tray --icon-pack <set>`), which keeps each package under 1 MB instead of 8. The history (`store_history`, contract §72) and **Restart now** (`restart_now`) are requests to the agent like the others; its answer `others` makes the app ask a second time.

The tray, the applications menu and the notifications all go through `mydm-tray`. It starts the app that fits `XDG_CURRENT_DESKTOP` (`src/native.rs`). Without one, or when the app ends at once because a library is missing, it opens the page in the browser or in the WebKitGTK window as before. Cinnamon, MATE and other desktops use the Xfce or GNOME app where an admin installed one.

## One package per desktop

Each package depends on `mydm-agent-desktop` and on its desktop's libraries. It can't be one package: libadwaita, Kirigami and GTK would then come to every desktop. The agent installs without recommended packages, so whatever an app can't do without has to be a real dependency. That includes librsvg's image loader for the GNOME app: with GTK before 4.20 (Ubuntu 24.04, Debian 12, RHEL 9 and 10), icons of the theme show the "missing image" sign without it.

Package keys are `<deb|rpm>-desktop-<gnome|kde|xfce>_<x86_64|aarch64>`, files are `mydm-agent-<desktop>-<version>-linux-<arch>.<deb|rpm>`. SUSE takes the rpm key. There is no 32-bit build, since none of these desktops is offered there any more. The underscore form was chosen for older parts: a server from before accepts the key in a signed release, install scripts and agents from before don't look at it.

## How they reach a device

The running agent installs them (`agent/mdm-agent/src/desktop_app.rs`), not `install.sh` and not the agent update:

1. At the hourly release check, when no newer agent is offered, the agent looks at the signed release of its own version.
2. It looks for the desktops people can sign in to here: the session files in `/usr/share/wayland-sessions` and `/usr/share/xsessions`.
3. For each one whose app is missing or older it downloads the package and checks size and SHA-256 against the signed release.
4. The distribution's package manager installs them one after the other, with the libraries they need, in a systemd unit of its own (`mydm-desktop-app`). It never removes a package to make room (`apt-get --no-remove`).

Reasons and limits:

- **Apart from the agent update.** These packages need libraries a distribution may not have. A refusal must not hold up an agent update or roll it back, so it is only written to `/var/lib/mydm/update/update.log`.
- **Three tries per version**, a day apart: a busy or offline package manager gets another chance, one without the libraries isn't asked for ever.
- **Only with the desktop add-on.** `install.sh --desktop no` declines the apps too.
- **When devices may update** (`mdm.update_schedule@1`) counts here as well.
- **Unenrolling** removes the packages with the agent.

An existing device therefore moves without a manual step: the update to the release that brings the apps installs agent and tray as always, and the new agent adds the app at its next check.

## Security

The agent installs these packages as root, so they follow the rules of the agent's own update: only from an `agent_release@1` envelope signed with the offline release key, verified against the key manifest, with the hash checked before the package manager sees the file. The libraries come from the distribution's own repositories, whose signatures the package manager checks. App control protects the package names like the agent's. The owner approved this way of installing them on 26 Dec 2026.

## Building

`agent/packaging/build-linux-apps.sh` runs at the end of `build-linux.sh`, in the same `rust:1-bookworm` container. The programs link glibc, GTK and Qt, so they are built against Debian 12's development files, the oldest supported desktop, unpacked into a folder per architecture. `DESKTOP_APPS=0` leaves them out of a lab build. A release needs them: `index-make --complete` asks for every file in `schema/agents/variants.json`.

The programs may ask for glibc 2.34 at most, which is what RHEL 9 has. Built packages were installed, started and removed on Debian 12 and 13, Rocky Linux 9 and 10, openSUSE Tumbleweed and Ubuntu 24.04 and 26.04 (26 Dec 2026). KDE's is refused where the distribution has no Kirigami for Qt 6: Debian 12, Ubuntu 24.04, and Rocky Linux without EPEL.

## Not done

- A GNOME Shell extension, so that GNOME shows a menu without the AppIndicator extension.
- Image-based systems (Bazzite, Silverblue): the static agent has no desktop add-on, so no app either.
