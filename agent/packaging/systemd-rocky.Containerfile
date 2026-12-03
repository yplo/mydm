# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-2.1-only
# A throwaway Rocky Linux 9 "machine" with systemd as PID 1, for the container deployment test
# (deploy/container-test.sh), like systemd-test.Containerfile for Debian.
FROM docker.io/rockylinux/rockylinux:9
RUN dnf -y -q install systemd procps-ng && dnf clean all
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/sbin/init"]
