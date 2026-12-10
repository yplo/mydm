# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: a Linux "PC" for the guides' pictures: systemd as PID 1, a desktop on a virtual screen and a
# browser for the tray's pages, ready for the real agent packages (server/deploy/lab-linux-tour.py).
#   BASE     docker.io/library/ubuntu:24.04 (default) or docker.io/rockylinux/rockylinux:9
#   DESKTOP  gnome | kde | cinnamon | xfce on Ubuntu, gnome on Rocky
ARG BASE=docker.io/library/ubuntu:24.04
FROM ${BASE}
ARG DESKTOP=gnome
COPY linux-desktop-setup.sh /usr/local/sbin/
RUN sh /usr/local/sbin/linux-desktop-setup.sh "$DESKTOP"
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
