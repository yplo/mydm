# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: an Ubuntu 24.04 desktop on a virtual screen (Xvfb) for trying and screenshotting mdm-tray on
# Linux without a desktop VM. DESKTOP picks it: xfce (panel status tray), kde (Plasma), gnome (GNOME
# Shell, with the AppIndicator extension installed but switched on only when asked; GNOME Shell needs
# logind on the system bus, so tray-desktop.sh starts python-dbusmock's logind stand-in).
# Run with agent/packaging/tray-desktop.sh (see agent/README.md).
FROM docker.io/library/ubuntu:24.04
ARG DESKTOP=xfce
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq \
 && case "$DESKTOP" in \
      xfce)  pkgs="xfce4-session xfce4-panel xfdesktop4 xfwm4 xfce4-notifyd xfce4-settings elementary-xfce-icon-theme" ;; \
      kde)   pkgs="plasma-workspace plasma-desktop kwin-x11 breeze breeze-icon-theme plasma-integration kde-config-gtk-style kdialog" ;; \
      gnome) pkgs="gnome-shell gjs gnome-shell-extension-appindicator gnome-session-bin gnome-settings-daemon yaru-theme-icon yaru-theme-gtk yaru-theme-gnome-shell zenity python3-dbusmock dbus-daemon" ;; \
      *) echo "unknown DESKTOP $DESKTOP" >&2; exit 1 ;; \
    esac \
 && apt-get install -y -qq --no-install-recommends xvfb dbus-x11 at-spi2-core adwaita-icon-theme-full \
      xdotool imagemagick python3 fonts-dejavu-core $pkgs \
 && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash lab
USER lab
WORKDIR /home/lab
