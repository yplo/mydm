# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# A throwaway Linux "machine" with systemd as PID 1, for testing the one-line install and the
# agent service without a VM:
#   podman build -f agent/packaging/systemd-test.Containerfile -t mydm/systemd-debian .
#   podman run -d --name mdm-it --systemd=always mydm/systemd-debian
ARG BASE=docker.io/library/debian:bookworm
FROM ${BASE}
RUN apt-get update -qq && apt-get install -y -qq systemd systemd-sysv curl ca-certificates libpam-pwquality \
    && apt-get clean && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
