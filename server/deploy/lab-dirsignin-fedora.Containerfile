# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: a Fedora device with systemd and sshd for lab-linux-dirsignin-test.py (SSSD's idp
# provider and Fedora's Himmelblau, which Ubuntu 24.04 lacks). Built and started by
# lab-dirsignin-run.sh fedora-up; the test reaches it as lab@127.0.0.1 on port 2224.
FROM registry.fedoraproject.org/fedora:45
RUN dnf -y install systemd openssh-server sudo python3 authselect passwd util-linux util-linux-script procps-ng \
        iproute ca-certificates curl findutils && dnf clean all \
 && useradd -m lab && echo 'lab ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/lab && chmod 0440 /etc/sudoers.d/lab \
 && mkdir -p /home/lab/.ssh && chmod 0700 /home/lab/.ssh \
 && systemctl enable sshd \
 && authselect select local --force
COPY vm_ed25519.pub /home/lab/.ssh/authorized_keys
RUN chown -R lab:lab /home/lab/.ssh && chmod 0600 /home/lab/.ssh/authorized_keys
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
