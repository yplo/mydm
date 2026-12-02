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
