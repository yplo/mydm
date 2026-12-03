# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
SUMMARY = "Minimal image with the MyDM agent (lab and reference image)"
DESCRIPTION = "core-image-minimal plus mydm-agent, an SSH server for the lab test \
(server/deploy/lab-yocto-test.sh) and the build information the agent reports. Product images \
only need IMAGE_INSTALL:append = \" mydm-agent\"."
LICENSE = "MIT"

require recipes-core/images/core-image-minimal.bb

IMAGE_INSTALL:append = " mydm-agent mydm-agent-enroll os-release"
IMAGE_FEATURES:append = " ssh-server-dropbear"

# /etc/buildinfo: distro and layer revisions, reported in the agent's `image` section.
inherit image-buildinfo
