# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# A throwaway Rocky Linux 9 "machine" with systemd as PID 1, for the container deployment test
# (deploy/container-test.sh), like systemd-test.Containerfile for Debian.
FROM docker.io/rockylinux/rockylinux:9
RUN dnf -y -q install systemd procps-ng && dnf clean all
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/sbin/init"]
