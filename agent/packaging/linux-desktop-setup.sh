#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: installs the desktop, the virtual screen and a browser inside linux-desktop.Containerfile's image.
set -eu
DESKTOP=$1
. /etc/os-release
case "$ID" in
  ubuntu|debian)
    export DEBIAN_FRONTEND=noninteractive
    rm -f /etc/dpkg/dpkg.cfg.d/excludes # keep icons, translations and docs out of the minimised image's filter
    case "$DESKTOP" in
      gnome) pkgs="gnome-shell gjs gnome-shell-extension-appindicator gnome-session-bin gnome-settings-daemon ubuntu-session yaru-theme-icon yaru-theme-gtk yaru-theme-gnome-shell gnome-shell-extension-ubuntu-dock nautilus zenity" ;;
      kde) pkgs="plasma-workspace plasma-desktop kwin-x11 breeze breeze-icon-theme plasma-integration kde-config-gtk-style dolphin kdialog" ;;
      cinnamon) pkgs="cinnamon cinnamon-core nemo xapp-sn-watcher yaru-theme-icon yaru-theme-gtk zenity" ;;
      xfce) pkgs="xfce4-session xfce4-panel xfdesktop4 xfwm4 xfce4-notifyd xfce4-settings thunar elementary-xfce-icon-theme zenity" ;;
      *) echo "unknown desktop $DESKTOP" >&2; exit 1 ;;
    esac
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends ca-certificates curl gnupg
    # The tray opens its pages in Edge or Chromium; Ubuntu's own Chromium is a snap, which a container can't run.
    curl -fsS https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor -o /usr/share/keyrings/microsoft.gpg
    echo "deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft.gpg] https://packages.microsoft.com/repos/edge stable main" > /etc/apt/sources.list.d/microsoft-edge.list
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus dbus-user-session dbus-x11 libpam-systemd \
      libpam-pwquality cracklib-runtime wamerican polkitd upower sudo nftables chrony dconf-cli socat xvfb at-spi2-core librsvg2-common adwaita-icon-theme-full xdotool wmctrl imagemagick \
      python3 fonts-dejavu-core fonts-ubuntu fonts-noto-core x11-utils x11-xserver-utils microsoft-edge-stable $pkgs
    ;;
  rocky)
    dnf -y -q install epel-release dnf-plugins-core
    dnf config-manager --set-enabled crb
    dnf -y -q install systemd procps-ng dbus-x11 sudo nftables chrony dconf socat xorg-x11-server-Xvfb xdotool wmctrl ImageMagick python3 \
      gnome-shell gnome-session-xsession gnome-settings-daemon gnome-shell-extension-appindicator gnome-shell-extension-window-list \
      nautilus zenity dejavu-sans-fonts google-noto-sans-fonts xorg-x11-utils xorg-x11-server-utils chromium
    ;;
esac
useradd -m -s /bin/bash -c "Alex Tan" lab
# A container gives the browser no sandbox of its own; --test-type hides its warning bar about that.
browser=$(command -v microsoft-edge-stable || command -v chromium-browser)
printf '#!/bin/sh\nexec %s --no-sandbox --test-type --no-first-run --no-default-browser-check --disable-gpu --password-store=basic "$@"\n' "$browser" > /usr/local/bin/microsoft-edge
chmod +x /usr/local/bin/microsoft-edge
# No console logins, screen locks or network managers are needed here.
systemctl mask getty.target console-getty.service systemd-networkd.service NetworkManager.service gdm.service gdm3.service sddm.service lightdm.service systemd-resolved.service 2>/dev/null || true
systemctl set-default multi-user.target
