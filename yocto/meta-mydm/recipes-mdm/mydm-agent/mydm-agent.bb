# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-2.1-only
SUMMARY = "MyDM device management agent"
DESCRIPTION = "Enrolls the device with a MyDM server, applies signed policies, runs signed \
commands and reports inventory. The same static (musl) binary the MDM ships for every Linux \
distribution, with a service for systemd or SysV init and enrollment from a provisioning file."
HOMEPAGE = "https://github.com/yplo/mydm"
SECTION = "admin"
LICENSE = "LGPL-2.1-only"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/LGPL-2.1-only;md5=1a6d268fd218675ffea8be556788b780"

# ---- Which agent goes into the image (yocto/README.md) ----
# The static binary from `sh agent/packaging/build.sh linux` (agent/dist/mydm-agent-<version>-<arch>; mdm-agent-<version>-<arch> before 2 Dec 2026, set
# MDM_AGENT_FILE for those),
# the package the MDM lists as flavour static-<arch>. Its SHA-256 is required and checked.
MDM_AGENT_VERSION ??= "0.0.0"
MDM_AGENT_SHA256 ??= ""
MDM_AGENT_ARCH = "${TARGET_ARCH}"
MDM_AGENT_DIST ??= "${MYDM_LAYERDIR}/../../agent/dist"
MDM_AGENT_FILE ??= "mydm-agent-${MDM_AGENT_VERSION}-${MDM_AGENT_ARCH}"
# Or fetch it, e.g. "https://files.example/mydm-agent-0.3.1-x86_64;downloadfilename=${MDM_AGENT_FILE}".
MDM_AGENT_URI ??= "file://${MDM_AGENT_FILE}"

# ---- Device settings ----
# The agent's state (enrollment, device key, held policy). On a read-only root file system
# this must be a persistent, writable partition, e.g. "/data/mdm".
MDM_STATE_DIR ??= "${localstatedir}/lib/mdm"
# Optional enrollment baked into the image, in the separate package ${PN}-enroll. The token is
# a secret: it ends up in the build's logs, sstate and package feeds. Prefer a token per batch
# with a short expiry, or put mydm-enroll.conf on the boot partition at the factory instead.
MDM_SERVER ??= ""
MDM_CA_SHA256 ??= ""
MDM_ENROLL_TOKEN ??= ""

PV = "${MDM_AGENT_VERSION}"
FILESEXTRAPATHS:prepend = "${MDM_AGENT_DIST}:"
SRC_URI = "${MDM_AGENT_URI} \
           file://mdm-provision \
           file://mydm-agent.init \
           file://mydm-agent.service \
           file://mdm-provision.service \
           file://agent.conf \
"
SRC_URI[sha256sum] = "${MDM_AGENT_SHA256}"

# Before styhead files land in WORKDIR, since then in UNPACKDIR.
MDM_UNPACK = "${@d.getVar('UNPACKDIR') or d.getVar('WORKDIR')}"
S = "${MDM_UNPACK}"

COMPATIBLE_HOST = "(x86_64|aarch64).*-linux.*"

inherit update-rc.d systemd

INITSCRIPT_NAME = "mydm-agent"
INITSCRIPT_PARAMS = "defaults 95 05"
SYSTEMD_SERVICE:${PN} = "mydm-agent.service mdm-provision.service"

do_configure[noexec] = "1"
do_compile[noexec] = "1"

do_install() {
    bin="${MDM_UNPACK}/${MDM_AGENT_FILE}"
    [ -f "$bin" ] || bbfatal "no agent binary $bin: build it with 'sh agent/packaging/build.sh linux' or set MDM_AGENT_URI"
    [ -n "${MDM_AGENT_SHA256}" ] || bbfatal "set MDM_AGENT_SHA256 to the SHA-256 of ${MDM_AGENT_FILE}"
    echo "${MDM_AGENT_SHA256}  $bin" | sha256sum -c - >/dev/null || \
        bbfatal "${MDM_AGENT_FILE} does not match MDM_AGENT_SHA256"

    install -D -m 0755 "$bin" ${D}${bindir}/mydm-agent
    # The name up to 2 Dec 2026, for scripts and habits (AGENTS.md "Names on devices").
    ln -s mydm-agent ${D}${bindir}/mdm-agent
    install -D -m 0755 ${MDM_UNPACK}/mdm-provision ${D}${sbindir}/mdm-provision
    install -d -m 0755 ${D}${sysconfdir}/mydm
    sed -e 's#@STATE_DIR@#${MDM_STATE_DIR}#' ${MDM_UNPACK}/agent.conf > ${D}${sysconfdir}/mydm/agent.conf
    chmod 0644 ${D}${sysconfdir}/mydm/agent.conf

    # The marker that tells the agent it is part of the image: no self-update (the image's OTA
    # updates it), no self-removal on unenroll, and the `image` inventory section.
    install -d -m 0755 ${D}${nonarch_libdir}/mdm
    {
        echo "# Written by meta-mydm (mydm-agent recipe); read by mydm-agent."
        echo "build_system=yocto"
        echo "machine=${MACHINE}"
        echo "distro_id=${DISTRO}"
        echo "layer=meta-mydm ${LAYERVERSION_mydm}"
        echo "state_dir=${MDM_STATE_DIR}"
    } > ${D}${nonarch_libdir}/mdm/built-in

    # `mydm-agent status` and the other commands use /var/lib/mdm unless told otherwise:
    # point it at the state directory when that is somewhere else.
    if [ "${MDM_STATE_DIR}" != "${localstatedir}/lib/mdm" ]; then
        install -d ${D}${localstatedir}/lib
        ln -s ${MDM_STATE_DIR} ${D}${localstatedir}/lib/mdm
    else
        install -d -m 0700 ${D}${localstatedir}/lib/mdm
    fi

    if ${@bb.utils.contains('DISTRO_FEATURES', 'systemd', 'true', 'false', d)}; then
        install -D -m 0644 ${MDM_UNPACK}/mydm-agent.service ${D}${systemd_system_unitdir}/mydm-agent.service
        install -D -m 0644 ${MDM_UNPACK}/mdm-provision.service ${D}${systemd_system_unitdir}/mdm-provision.service
    fi
    if ${@bb.utils.contains('DISTRO_FEATURES', 'sysvinit', 'true', 'false', d)}; then
        install -D -m 0755 ${MDM_UNPACK}/mydm-agent.init ${D}${sysconfdir}/init.d/mydm-agent
    fi

    if [ -n "${MDM_SERVER}" ]; then
        umask 077
        {
            echo "server=${MDM_SERVER}"
            echo "token=${MDM_ENROLL_TOKEN}"
            echo "ca_sha256=${MDM_CA_SHA256}"
        } > ${D}${sysconfdir}/mydm/enroll.conf
        chmod 0600 ${D}${sysconfdir}/mydm/enroll.conf
    fi
}

# The recipe and its packages were mdm-agent and mdm-agent-enroll up to 2 Dec 2026.
RPROVIDES:${PN} += "mdm-agent"
RREPLACES:${PN} += "mdm-agent"
RCONFLICTS:${PN} += "mdm-agent"
RPROVIDES:${PN}-enroll += "mdm-agent-enroll"
RREPLACES:${PN}-enroll += "mdm-agent-enroll"
RCONFLICTS:${PN}-enroll += "mdm-agent-enroll"

PACKAGES =+ "${PN}-enroll"
FILES:${PN}-enroll = "${sysconfdir}/mydm/enroll.conf"
ALLOW_EMPTY:${PN}-enroll = "1"
RDEPENDS:${PN}-enroll = "${PN}"

FILES:${PN} += "${nonarch_libdir}/mdm ${localstatedir}/lib/mdm ${systemd_system_unitdir}"
CONFFILES:${PN} = "${sysconfdir}/mydm/agent.conf"
RRECOMMENDS:${PN} = "os-release"

# The marker names the machine.
PACKAGE_ARCH = "${MACHINE_ARCH}"

# A static, already stripped Rust binary built outside this build.
INHIBIT_PACKAGE_STRIP = "1"
INHIBIT_PACKAGE_DEBUGSPLIT = "1"
INSANE_SKIP:${PN} += "already-stripped ldflags"
