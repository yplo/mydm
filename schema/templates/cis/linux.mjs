// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// CIS controls for Linux: Ubuntu 24.04 LTS (CIS benchmark v2.0.0) and 26.04 LTS, the Red Hat family
// (CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0; also AlmaLinux 9), Rocky Linux 9 and 10.
//
// Targets: `us`/`uw` Ubuntu 24.04 server/workstation, `rs`/`rw` RHEL 9, `ubuntu2604s`/`w`, `rocky9s`/`w`
// and `rocky10s`/`w`, each `[number, level]`. The numbers and levels come from linux-numbers.mjs. The
// numbers given with the controls here are those of the first versions (Ubuntu 24.04 v1.0.0, RHEL 9
// v2.0.0) and now only say which family (`u`, `r`) a check is written for; controls that came later
// name their families with `newer`. Enforcement goes through linux.sysctl@1 (kernel parameters),
// desktop.password@1 (pam_pwquality, pam_pwhistory, pam_faillock, login.defs), linux.systemd_unit@1
// (one setting per service) and, for workstations, desktop.screen_lock@1. Everything else (kernel
// modules, mounts, SSH, sudo, file permissions, audit rules) is tested and reported only: MyDM has no
// setting type that edits those files yet.

import { assemble, control } from "./lib.mjs";
import { NUMBERS } from "./linux-numbers.mjs";

const SYSCTL = "linux.sysctl@1";
const PASSWORD = "desktop.password@1";
const SCREEN = "desktop.screen_lock@1";
const UNIT = "linux.systemd_unit@1";

/** Refs: CIS numbers for Ubuntu and RHEL (null = not in that benchmark), levels server/workstation. */
function lx(u, r, server, workstation = server) {
  const out = {};
  for (const [d, id] of [
    ["u", u],
    ["r", r],
  ]) {
    if (!id) continue;
    if (server) out[`${d}s`] = [id, server];
    if (workstation) out[`${d}w`] = [id, workstation];
  }
  return out;
}

/**
 * A control that Ubuntu 24.04 v1.0.0 and RHEL 9 v2.0.0 didn't have (or tested differently): it gets
 * its numbers only from linux-numbers.mjs, for the families named (`"u"`, `"r"` or `"ur"`).
 */
const newer = (families, c) => ({ ...c, families });

const kmod = (name, u, r, s, w, severity = "medium") =>
  control(`kmod-${name}`, lx(u, r, s, w), `The ${name} kernel module can't be loaded`, { type: "kernel_module", name, expect: { loadable: false } }, null, severity);

const mount = (id, refs, title, path, expect) => control(id, refs, title, { type: "mount", path, expect }, null);

const sysctl = (key, value, u, r, title, severity = "medium") =>
  control(`sysctl-${key}`, lx(u, r, 1), title, { type: "sysctl", key, expect: { op: "equals", value } }, { type: SYSCTL, value: { values: { [key]: value } } }, severity);

/** A systemd unit's full name: a bare name is a service. */
const unitName = (unit) => (/\.(service|socket|timer|path)$/.test(unit) ? unit : `${unit}.service`);

/**
 * One linux.systemd_unit@1 setting per unit (id = its full name, so a group can override one
 * service). A unit that isn't installed is compliant. The fix lives in its own setting, so the rule
 * has no remediation (remediations are keyed by setting type); the template's settings enforce it.
 */
const unitFix = (unit, startup, state) => ({ type: UNIT, setting: unitName(unit), value: { name: unitName(unit), startup, state, absent: "ok" } });

const notRunning = (id, unit, u, r, s, w, title) =>
  control(id, lx(u, r, s, w), title, { type: "service", name: unit, expect: { state: "stopped", start: "disabled", absent_ok: true } }, unitFix(unit, "disabled", "stopped"));

/** Firewalls stay without a fix: turning one on by itself can cut off remote access. */
const running = (id, unit, u, r, s, w, title, severity = "medium", fix = null) =>
  control(id, lx(u, r, s, w), title, { type: "service", name: unit, expect: { state: "running", start: "automatic" } }, fix, severity);
const keptOn = (id, unit, u, r, s, w, title) => running(id, unit, u, r, s, w, title, "medium", unitFix(unit, "enabled", "running"));

const pkg = (id, name, installed, u, r, s, w, title, severity = "medium") => control(id, lx(u, r, s, w), title, { type: "package", name, installed }, null, severity);

const file = (id, refs, title, path, expect, fix = null, severity = "medium") => control(id, refs, title, { type: "file", path, expect }, fix, severity);

const SSHD = "/etc/ssh/sshd_config";
const ssh = (id, u, r, s, w, title, expect, severity = "medium") => file(`ssh-${id}`, lx(u, r, s, w), title, SSHD, { exists: true, ...expect }, null, severity);
const sshLine = (key, valueRe) => ({ pattern: `(?i)^\\s*${key}\\s+${valueRe}\\s*$` });

// --- 1.1 File systems -------------------------------------------------------------------------

const filesystems = [
  kmod("cramfs", "1.1.1.1", "1.1.1.1", 1, 1),
  kmod("freevxfs", "1.1.1.2", "1.1.1.2", 1, 1),
  kmod("hfs", "1.1.1.3", "1.1.1.3", 1, 1),
  kmod("hfsplus", "1.1.1.4", "1.1.1.4", 1, 1),
  kmod("jffs2", "1.1.1.5", "1.1.1.5", 1, 1),
  kmod("squashfs", "1.1.1.7", "1.1.1.6", 2, 2, "low"),
  kmod("udf", "1.1.1.8", "1.1.1.7", 2, 2, "low"),
  kmod("usb-storage", "1.1.1.9", "1.1.1.8", 1, 2),
];

// Separate partitions and their options. /tmp and /dev/shm are Level 1. For the optional
// partitions (/home, /var, /var/tmp, /var/log, /var/log/audit) CIS puts the separate partition in
// Level 2 and its options in Level 1 "if the partition exists"; MyDM's mount check has no "only if
// mounted", so their option rules are in Level 2 here too, or every Level 1 device without those
// partitions would fail them.
const partitions = [
  ["tmp", "/tmp", "1.1.2.1", 1, ["nodev", "nosuid", "noexec"]],
  ["dev-shm", "/dev/shm", "1.1.2.2", 1, ["nodev", "nosuid", "noexec"]],
  ["home", "/home", "1.1.2.3", 2, ["nodev", "nosuid"]],
  ["var", "/var", "1.1.2.4", 2, ["nodev", "nosuid"]],
  ["var-tmp", "/var/tmp", "1.1.2.5", 2, ["nodev", "nosuid", "noexec"]],
  ["var-log", "/var/log", "1.1.2.6", 2, ["nodev", "nosuid", "noexec"]],
  ["var-log-audit", "/var/log/audit", "1.1.2.7", 2, ["nodev", "nosuid", "noexec"]],
].flatMap(([id, path, n, level, options]) => [
  mount(`mount-${id}`, lx(`${n}.1`, `${n}.1`, level), `${path} is a separate file system`, path, { mounted: true }),
  ...options.map((o, i) => mount(`mount-${id}-${o}`, lx(`${n}.${i + 2}`, `${n}.${i + 2}`, level), `${path} is mounted with ${o}`, path, { options: [o] })),
]);

// --- 1.3 to 1.7 Access control, boot, process hardening, banners, desktop -----------------------

const system = [
  pkg("apparmor-installed", "apparmor", true, "1.3.1.1", null, 1, 1, "AppArmor is installed", "high"),
  file("selinux-not-disabled", lx(null, "1.3.1.4", 1), "SELinux is not disabled", "/etc/selinux/config", { exists: true, pattern: "^\\s*SELINUX\\s*=\\s*(enforcing|permissive)\\s*$" }, null, "high"),
  file("selinux-enforcing", lx(null, "1.3.1.5", 2), "SELinux is enforcing", "/etc/selinux/config", { exists: true, pattern: "^\\s*SELINUX\\s*=\\s*enforcing\\s*$" }, null, "high"),
  file("grub-config-permissions", lx("1.4.2", null, 1), "Only root can read the boot loader configuration", "/boot/grub/grub.cfg", { exists: true, mode_max: "0600", owner: "root" }),
  sysctl("kernel.randomize_va_space", 2, "1.5.1", "1.5.1", "Address space layout randomization is on", "high"),
  control("sysctl-kernel.yama.ptrace_scope", lx("1.5.2", "1.5.2", 1), "ptrace is limited to a process's own descendants", { type: "sysctl", key: "kernel.yama.ptrace_scope", expect: { op: "one_of", values: [1, 2, 3] } }, { type: SYSCTL, value: { values: { "kernel.yama.ptrace_scope": 1 } } }),
  sysctl("fs.suid_dumpable", 0, "1.5.3", "1.5.3", "setuid programs don't write core dumps"),
  notRunning("apport-off", "apport", "1.5.5", null, 1, 1, "Apport crash reporting is off"),
  ...[
    ["issue", "/etc/issue", "1.6.5"],
    ["issue-net", "/etc/issue.net", "1.6.6"],
  ].map(([id, path, n]) => file(`banner-${id}-permissions`, lx(n, n, 1), `${path} is owned by root and not writable by others`, path, { exists: true, mode_max: "0644", owner: "root" }, null, "low")),
  // Workstations: the screen locks after 15 minutes (GNOME, through a locked dconf database).
  control("gdm-idle-lock", lx("1.7.4", "1.8.4", null, 1), "The desktop locks after at most 15 minutes idle", null, { type: SCREEN, value: { idle_lock_secs: 900 } }),
];

// --- 2 Services -------------------------------------------------------------------------------

const services = [
  notRunning("svc-autofs", "autofs", "2.1.1", "2.1.1", 1, 2, "autofs is not in use"),
  notRunning("svc-avahi", "avahi-daemon", "2.1.2", "2.1.2", 1, 2, "Avahi is not in use"),
  notRunning("svc-dhcp-server", "isc-dhcp-server", "2.1.3", null, 1, 1, "No DHCP server is running"),
  notRunning("svc-dhcp-server", "dhcpd", null, "2.1.3", 1, 1, "No DHCP server is running"),
  notRunning("svc-dns-server", "named", "2.1.4", "2.1.4", 1, 1, "No DNS server is running"),
  notRunning("svc-dnsmasq", "dnsmasq", "2.1.5", "2.1.5", 1, 1, "dnsmasq is not in use"),
  notRunning("svc-ftp-server", "vsftpd", "2.1.6", "2.1.7", 1, 1, "No FTP server is running"),
  notRunning("svc-ldap-server", "slapd", "2.1.7", null, 1, 1, "No LDAP server is running"),
  notRunning("svc-mail-access", "dovecot", "2.1.8", "2.1.8", 1, 1, "No IMAP or POP3 server is running"),
  notRunning("svc-nfs-server", "nfs-server", "2.1.9", "2.1.9", 1, 1, "No NFS server is running"),
  notRunning("svc-nis-server", "ypserv", "2.1.10", "2.1.10", 1, 1, "No NIS server is running"),
  notRunning("svc-cups", "cups", "2.1.11", "2.1.11", 1, 2, "The print server (CUPS) is not in use"),
  notRunning("svc-rpcbind", "rpcbind", "2.1.12", "2.1.12", 1, 1, "rpcbind is not in use"),
  notRunning("svc-rsync", "rsync", "2.1.13", null, 1, 1, "The rsync daemon is not in use"),
  notRunning("svc-rsync", "rsyncd", null, "2.1.13", 1, 1, "The rsync daemon is not in use"),
  notRunning("svc-samba", "smbd", "2.1.14", null, 1, 1, "No Samba file server is running"),
  notRunning("svc-samba", "smb", null, "2.1.6", 1, 1, "No Samba file server is running"),
  notRunning("svc-snmp", "snmpd", "2.1.15", "2.1.14", 1, 1, "No SNMP agent is running"),
  notRunning("svc-telnet-server", "telnet.socket", null, "2.1.15", 1, 1, "No telnet server is running"),
  notRunning("svc-tftp-server", "tftpd-hpa", "2.1.16", null, 1, 1, "No TFTP server is running"),
  notRunning("svc-tftp-server", "tftp.socket", null, "2.1.16", 1, 1, "No TFTP server is running"),
  notRunning("svc-web-proxy", "squid", "2.1.17", "2.1.17", 1, 1, "No web proxy (squid) is running"),
  notRunning("svc-apache", "apache2", "2.1.18", null, 1, 1, "No Apache web server is running"),
  notRunning("svc-apache", "httpd", null, "2.1.18", 1, 1, "No Apache web server is running"),
  notRunning("svc-nginx", "nginx", "2.1.18", "2.1.18", 1, 1, "No nginx web server is running"),
  notRunning("svc-xinetd", "xinetd", "2.1.19", "2.1.19", 1, 1, "xinetd is not in use"),
  pkg("pkg-x-server", "xserver-common", false, "2.1.20", null, 2, null, "No X Window System server is installed on servers"),
  pkg("pkg-x-server", "xorg-x11-server-common", false, null, "2.1.20", 2, null, "No X Window System server is installed on servers"),
  pkg("pkg-nis-client", "nis", false, "2.2.1", null, 1, 1, "The NIS client is not installed"),
  pkg("pkg-rsh-client", "rsh-client", false, "2.2.2", null, 1, 1, "The rsh client is not installed", "high"),
  pkg("pkg-talk-client", "talk", false, "2.2.3", null, 1, 1, "The talk client is not installed"),
  pkg("pkg-telnet-client", "telnet", false, "2.2.4", "2.2.4", 1, 1, "The telnet client is not installed", "high"),
  pkg("pkg-inetutils-telnet", "inetutils-telnet", false, "2.2.4", null, 1, 1, "The inetutils telnet client is not installed", "high"),
  pkg("pkg-ldap-client", "ldap-utils", false, "2.2.5", null, 2, 2, "The LDAP client tools are not installed", "low"),
  pkg("pkg-ldap-client", "openldap-clients", false, null, "2.2.2", 2, 2, "The LDAP client tools are not installed", "low"),
  pkg("pkg-ftp-client", "ftp", false, "2.2.6", "2.2.1", 1, 1, "The FTP client is not installed"),
  pkg("pkg-tftp-client", "tftp", false, null, "2.2.5", 1, 1, "The TFTP client is not installed"),
  pkg("pkg-chrony", "chrony", true, null, "2.3.1", 1, 1, "chrony is installed for time synchronization"),
  keptOn("svc-cron", "cron", "2.4.1.1", null, 1, 1, "The cron daemon is on"),
  keptOn("svc-cron", "crond", null, "2.4.1.1", 1, 1, "The cron daemon is on"),
  ...[
    ["crontab", "/etc/crontab", "2.4.1.2", "0600"],
    ["cron-hourly", "/etc/cron.hourly", "2.4.1.3", "0700"],
    ["cron-daily", "/etc/cron.daily", "2.4.1.4", "0700"],
    ["cron-weekly", "/etc/cron.weekly", "2.4.1.5", "0700"],
    ["cron-monthly", "/etc/cron.monthly", "2.4.1.6", "0700"],
    ["cron-d", "/etc/cron.d", "2.4.1.7", "0700"],
  ].map(([id, path, n, mode]) => file(`${id}-permissions`, lx(n, n, 1), `${path} is only accessible to root`, path, { exists: true, mode_max: mode, owner: "root" })),
];

// --- 3 Network --------------------------------------------------------------------------------

const network = [
  notRunning("svc-bluetooth", "bluetooth", "3.1.3", "3.1.3", 1, 2, "Bluetooth is not in use"),
  kmod("dccp", "3.2.1", "3.2.1", 2, 2),
  kmod("tipc", "3.2.2", "3.2.2", 2, 2),
  kmod("rds", "3.2.3", "3.2.3", 2, 2),
  kmod("sctp", "3.2.4", "3.2.4", 2, 2),
  sysctl("net.ipv4.ip_forward", 0, "3.3.1", "3.3.1", "IPv4 forwarding is off (not on routers or container hosts)"),
  sysctl("net.ipv6.conf.all.forwarding", 0, "3.3.1", "3.3.1", "IPv6 forwarding is off"),
  sysctl("net.ipv4.conf.all.send_redirects", 0, "3.3.2", "3.3.2", "ICMP redirects are not sent"),
  sysctl("net.ipv4.conf.default.send_redirects", 0, "3.3.2", "3.3.2", "ICMP redirects are not sent by new interfaces"),
  sysctl("net.ipv4.icmp_ignore_bogus_error_responses", 1, "3.3.3", "3.3.3", "Bogus ICMP error responses are ignored", "low"),
  sysctl("net.ipv4.icmp_echo_ignore_broadcasts", 1, "3.3.4", "3.3.4", "Broadcast ICMP echo requests are ignored"),
  sysctl("net.ipv4.conf.all.accept_redirects", 0, "3.3.5", "3.3.5", "IPv4 ICMP redirects are not accepted"),
  sysctl("net.ipv4.conf.default.accept_redirects", 0, "3.3.5", "3.3.5", "IPv4 ICMP redirects are not accepted by new interfaces"),
  sysctl("net.ipv6.conf.all.accept_redirects", 0, "3.3.5", "3.3.5", "IPv6 ICMP redirects are not accepted"),
  sysctl("net.ipv6.conf.default.accept_redirects", 0, "3.3.5", "3.3.5", "IPv6 ICMP redirects are not accepted by new interfaces"),
  sysctl("net.ipv4.conf.all.secure_redirects", 0, "3.3.6", "3.3.6", "Secure ICMP redirects are not accepted"),
  sysctl("net.ipv4.conf.default.secure_redirects", 0, "3.3.6", "3.3.6", "Secure ICMP redirects are not accepted by new interfaces"),
  sysctl("net.ipv4.conf.all.rp_filter", 1, "3.3.7", "3.3.7", "Reverse path filtering is on"),
  sysctl("net.ipv4.conf.default.rp_filter", 1, "3.3.7", "3.3.7", "Reverse path filtering is on for new interfaces"),
  sysctl("net.ipv4.conf.all.accept_source_route", 0, "3.3.8", "3.3.8", "IPv4 source-routed packets are refused"),
  sysctl("net.ipv4.conf.default.accept_source_route", 0, "3.3.8", "3.3.8", "IPv4 source-routed packets are refused by new interfaces"),
  sysctl("net.ipv6.conf.all.accept_source_route", 0, "3.3.8", "3.3.8", "IPv6 source-routed packets are refused"),
  sysctl("net.ipv6.conf.default.accept_source_route", 0, "3.3.8", "3.3.8", "IPv6 source-routed packets are refused by new interfaces"),
  sysctl("net.ipv4.conf.all.log_martians", 1, "3.3.9", "3.3.9", "Packets with impossible addresses are logged", "low"),
  sysctl("net.ipv4.conf.default.log_martians", 1, "3.3.9", "3.3.9", "Packets with impossible addresses are logged on new interfaces", "low"),
  sysctl("net.ipv4.tcp_syncookies", 1, "3.3.10", "3.3.10", "TCP SYN cookies are on"),
  sysctl("net.ipv6.conf.all.accept_ra", 0, "3.3.11", "3.3.11", "IPv6 router advertisements are not accepted"),
  sysctl("net.ipv6.conf.default.accept_ra", 0, "3.3.11", "3.3.11", "IPv6 router advertisements are not accepted by new interfaces"),
  pkg("pkg-ufw", "ufw", true, "4.1.1", null, 1, 1, "ufw is installed", "high"),
  running("svc-ufw", "ufw", "4.1.3", null, 1, 1, "The ufw firewall is on", "high"),
  running("svc-firewalld", "firewalld", null, "4.2.1", 1, 1, "firewalld is on", "high"),
];

// --- 5.1 SSH server (main configuration file; drop-ins in sshd_config.d are not read) ---------

const sshServer = [
  file("ssh-config-permissions", lx("5.1.1", "5.1.1", 1), "sshd_config is only accessible to root", SSHD, { exists: true, mode_max: "0600", owner: "root" }),
  ssh("weak-ciphers", "5.1.6", "5.1.4", 1, 1, "SSH offers no weak ciphers", { no_pattern: "(?i)^\\s*Ciphers\\s+.*(3des-cbc|aes128-cbc|aes192-cbc|aes256-cbc|rijndael-cbc@lysator\\.liu\\.se)" }, "high"),
  ssh("weak-kex", "5.1.12", "5.1.5", 1, 1, "SSH offers no weak key exchange algorithms", { no_pattern: "(?i)^\\s*KexAlgorithms\\s+.*(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)" }, "high"),
  ssh("weak-macs", "5.1.15", "5.1.6", 1, 1, "SSH offers no weak MACs", { no_pattern: "(?i)^\\s*MACs\\s+.*(hmac-md5|hmac-ripemd160|hmac-sha1-96|umac-64)" }, "high"),
  ssh("access", "5.1.4", "5.1.7", 1, 1, "SSH access is limited to listed users or groups", { pattern: "(?i)^\\s*(AllowUsers|AllowGroups|DenyUsers|DenyGroups)\\s+\\S+" }),
  ssh("banner", "5.1.5", "5.1.8", 1, 1, "SSH shows a warning banner", { pattern: "(?i)^\\s*Banner\\s+/\\S+" }, "low"),
  ssh("client-alive-interval", "5.1.7", "5.1.9", 1, 1, "Idle SSH sessions are checked (ClientAliveInterval)", sshLine("ClientAliveInterval", "[1-9][0-9]*")),
  ssh("client-alive-count", "5.1.7", "5.1.9", 1, 1, "Unresponsive SSH clients are dropped (ClientAliveCountMax)", sshLine("ClientAliveCountMax", "[1-9][0-9]*")),
  ssh("disable-forwarding", "5.1.8", "5.1.10", 2, 2, "SSH forwarding is off", sshLine("DisableForwarding", "yes")),
  ssh("gssapi", "5.1.9", "5.1.11", 2, 2, "SSH GSSAPI authentication is off", sshLine("GSSAPIAuthentication", "no")),
  ssh("hostbased", "5.1.10", "5.1.12", 1, 1, "SSH host-based authentication is off", sshLine("HostbasedAuthentication", "no")),
  ssh("ignore-rhosts", "5.1.11", "5.1.13", 1, 1, "SSH ignores .rhosts files", sshLine("IgnoreRhosts", "yes")),
  ssh("login-grace", "5.1.13", "5.1.14", 1, 1, "SSH sign-in must finish within a minute", sshLine("LoginGraceTime", "([1-9]|[1-5][0-9]|60)s?|1m")),
  ssh("log-level", "5.1.14", "5.1.15", 1, 1, "SSH logs at INFO or VERBOSE", sshLine("LogLevel", "(INFO|VERBOSE)"), "low"),
  ssh("max-auth-tries", "5.1.16", "5.1.16", 1, 1, "SSH allows at most 4 password attempts per connection", sshLine("MaxAuthTries", "[1-4]")),
  ssh("max-startups", "5.1.18", "5.1.17", 1, 1, "SSH limits unauthenticated connections (MaxStartups 10:30:60 or stricter)", sshLine("MaxStartups", "([1-9]|10):([1-9]|[12][0-9]|30):([1-9]|[1-5][0-9]|60)")),
  ssh("max-sessions", "5.1.17", "5.1.18", 1, 1, "SSH allows at most 10 sessions per connection", sshLine("MaxSessions", "([1-9]|10)"), "low"),
  ssh("empty-passwords", "5.1.19", "5.1.19", 1, 1, "SSH refuses empty passwords", sshLine("PermitEmptyPasswords", "no"), "high"),
  ssh("root-login", "5.1.20", "5.1.20", 1, 1, "SSH refuses root sign-in", sshLine("PermitRootLogin", "no"), "high"),
  ssh("user-environment", "5.1.21", "5.1.21", 1, 1, "SSH ignores user environment files", sshLine("PermitUserEnvironment", "no")),
  ssh("use-pam", "5.1.22", "5.1.22", 1, 1, "SSH uses PAM", sshLine("UsePAM", "yes")),
];

// --- 5.2 to 5.4 sudo, PAM, accounts -----------------------------------------------------------

const SUDOERS = "/etc/sudoers";
const accounts = [
  pkg("pkg-sudo", "sudo", true, "5.2.1", "5.2.1", 1, 1, "sudo is installed"),
  file("sudo-use-pty", lx("5.2.2", "5.2.2", 1), "sudo runs commands in a pseudo terminal", SUDOERS, { exists: true, pattern: "^\\s*Defaults\\s+([^#\\n]*,)?\\s*use_pty" }),
  file("sudo-log-file", lx("5.2.3", "5.2.3", 1), "sudo writes its own log file", SUDOERS, { exists: true, pattern: "^\\s*Defaults\\s+([^#\\n]*,)?\\s*logfile\\s*=" }, null, "low"),
  file("sudo-password", lx("5.2.4", "5.2.4", 2), "sudo always asks for the password (no NOPASSWD in /etc/sudoers)", SUDOERS, { exists: true, no_pattern: "^[^#]*NOPASSWD" }),
  file("sudo-reauth", lx("5.2.5", "5.2.5", 1), "sudo re-authentication is not turned off", SUDOERS, { exists: true, no_pattern: "^[^#]*!authenticate" }),
  file("sudo-timeout", lx("5.2.6", "5.2.6", 1), "sudo credentials expire within 15 minutes", SUDOERS, { exists: true, no_pattern: "^[^#]*timestamp_timeout\\s*=\\s*(-[0-9]+|1[6-9]|[2-9][0-9]|[0-9]{3,})" }),
  file("su-restricted", lx("5.2.7", "5.2.7", 1), "su is limited to a group (pam_wheel)", "/etc/pam.d/su", { exists: true, pattern: "^\\s*auth\\s+(required|requisite)\\s+pam_wheel\\.so\\b.*\\buse_uid\\b" }),
  pkg("pkg-pwquality", "libpam-pwquality", true, "5.3.1.3", null, 1, 1, "pam_pwquality is installed"),
  pkg("pkg-pwquality", "libpwquality", true, null, "5.3.1.3", 1, 1, "pam_pwquality is installed"),
  file(
    "pam-faillock-deny",
    lx("5.3.3.1.1", "5.3.3.1.1", 1),
    "Accounts lock after at most 5 failed sign-ins",
    "/etc/security/faillock.conf",
    { exists: true, pattern: "^\\s*deny\\s*=\\s*[1-5]\\s*$" },
    { type: PASSWORD, value: { lockout_threshold: 5 } },
    "high",
  ),
  file(
    "pam-faillock-unlock",
    lx("5.3.3.1.2", "5.3.3.1.2", 1),
    "Locked accounts stay locked for at least 15 minutes",
    "/etc/security/faillock.conf",
    { exists: true, pattern: "^\\s*unlock_time\\s*=\\s*(0|9[0-9]{2}|[1-9][0-9]{3,})\\s*$" },
    { type: PASSWORD, value: { lockout_minutes: 15 } },
  ),
  file(
    "pam-pwquality-minlen",
    lx("5.3.3.2.2", "5.3.3.2.2", 1),
    "Passwords are at least 14 characters (MyDM's pwquality drop-in)",
    "/etc/security/pwquality.conf.d/90-mydm.conf",
    { exists: true, pattern: "^\\s*minlen\\s*=\\s*(1[4-9]|[2-9][0-9])\\s*$" },
    { type: PASSWORD, value: { min_length: 14 } },
    "high",
  ),
  file(
    "pam-pwquality-complexity",
    lx("5.3.3.2.3", "5.3.3.2.3", 1),
    "Passwords mix at least three character classes (MyDM's pwquality drop-in)",
    "/etc/security/pwquality.conf.d/90-mydm.conf",
    { exists: true, pattern: "^\\s*minclass\\s*=\\s*[34]\\s*$" },
    { type: PASSWORD, value: { complexity: true } },
  ),
  file(
    "pam-pwhistory",
    lx("5.3.3.3.1", "5.3.3.3.1", 1),
    "The last 24 passwords can't be reused",
    "/etc/security/pwhistory.conf",
    { exists: true, pattern: "^\\s*remember\\s*=\\s*(2[4-9]|[3-9][0-9]|[1-9][0-9]{2,})\\s*$" },
    { type: PASSWORD, value: { history: 24 } },
  ),
  file(
    "login-defs-max-days",
    lx("5.4.1.1", "5.4.1.1", 1),
    "Passwords expire after at most 365 days",
    "/etc/login.defs",
    { exists: true, pattern: "^\\s*PASS_MAX_DAYS\\s+([1-9]|[1-9][0-9]|[12][0-9]{2}|3[0-5][0-9]|36[0-5])\\s*$" },
    { type: PASSWORD, value: { max_age_days: 365 } },
  ),
  file(
    "login-defs-min-days",
    lx("5.4.1.2", "5.4.1.2", 1),
    "Passwords can be changed again only after a day",
    "/etc/login.defs",
    { exists: true, pattern: "^\\s*PASS_MIN_DAYS\\s+[1-9][0-9]*\\s*$" },
    { type: PASSWORD, value: { min_age_days: 1 } },
    "low",
  ),
  file("login-defs-warn-age", lx("5.4.1.3", "5.4.1.3", 1), "Users are warned at least 7 days before a password expires", "/etc/login.defs", { exists: true, pattern: "^\\s*PASS_WARN_AGE\\s+([7-9]|[1-9][0-9]+)\\s*$" }, null, "low"),
  file("useradd-inactive", lx("5.4.1.5", "5.4.1.5", 1), "Accounts are locked at most 45 days after their password expires", "/etc/default/useradd", { exists: true, pattern: "^\\s*INACTIVE\\s*=\\s*([0-9]|[1-3][0-9]|4[0-5])\\s*$" }, null, "low"),
  file("login-defs-umask", lx("5.4.3.3", "5.4.3.3", 1), "The default umask is 027 or stricter", "/etc/login.defs", { exists: true, pattern: "^\\s*UMASK\\s+0?[0-7][2367]7\\s*$" }, null, "low"),
];

// --- 6 Logging and auditing -------------------------------------------------------------------

const logging = [
  // journald is a static unit (started by systemd itself, never "enabled"): only its state counts.
  control("svc-journald", lx("6.1.1.1", "6.2.1.1", 1), "systemd-journald is running", { type: "service", name: "systemd-journald", expect: { state: "running" } }, null, "low"),
  pkg("pkg-auditd", "auditd", true, "6.2.1.1", null, 2, 2, "auditd is installed"),
  pkg("pkg-auditd", "audit", true, null, "6.3.1.1", 2, 2, "auditd is installed"),
  keptOn("svc-auditd", "auditd", "6.2.1.2", "6.3.1.2", 2, 2, "auditd is on"),
  file("audit-at-boot", lx("6.2.1.3", "6.3.1.3", 2), "Processes started before auditd are audited (audit=1 at boot)", "/proc/cmdline", { exists: true, pattern: "(^|\\s)audit=1(\\s|$)" }),
  pkg("pkg-aide", "aide", true, "6.3.1", "6.1.1", 1, 1, "AIDE file integrity checking is installed"),
];

// --- 7 System files and accounts --------------------------------------------------------------

const files = [
  ["passwd", "/etc/passwd", "7.1.1", "0644"],
  ["passwd-backup", "/etc/passwd-", "7.1.2", "0644"],
  ["group", "/etc/group", "7.1.3", "0644"],
  ["group-backup", "/etc/group-", "7.1.4", "0644"],
  ["shadow", "/etc/shadow", "7.1.5", "0640"],
  ["shadow-backup", "/etc/shadow-", "7.1.6", "0640"],
  ["gshadow", "/etc/gshadow", "7.1.7", "0640"],
  ["gshadow-backup", "/etc/gshadow-", "7.1.8", "0640"],
  ["shells", "/etc/shells", "7.1.9", "0644"],
].map(([id, path, n, mode]) => file(`${id}-permissions`, lx(n, n, 1), `${path} is owned by root with mode ${mode} or stricter`, path, { exists: true, mode_max: mode, owner: "root" }, null, path.includes("shadow") ? "high" : "medium"));

const userChecks = [
  file("shadowed-passwords", lx("7.2.1", "7.2.1", 1), "Every account keeps its password hash in /etc/shadow", "/etc/passwd", { exists: true, no_pattern: "^[^:]+:([^x:][^:]*|x[^:]+)?:" }, null, "high"),
  file("no-empty-passwords", lx("7.2.2", "7.2.2", 1), "No account has an empty password", "/etc/shadow", { exists: true, no_pattern: "^[^:]+::" }, null, "high"),
];

// --- Added with the later benchmarks -------------------------------------------------------------

const PWQUALITY = "/etc/security/pwquality.conf";
const AUDIT_RULES = "/etc/audit/audit.rules"; // what augenrules makes of /etc/audit/rules.d
/** An audit rule watching `path`, in the old (`-w`) or the new (`-F path=`) syntax. */
const auditWatch = (id, path) =>
  file(`audit-rule-${id}`, {}, `Changes to ${path} are audited`, AUDIT_RULES, { exists: true, pattern: `^\\s*-(w\\s+${path}\\s|a\\s+(always,exit|exit,always)\\s.*-F\\s+path=${path}(\\s|$))` });

const newerControls = [
  ...["overlay", "firewire-core", "atm", "can"].map((m) => newer("ur", kmod(m))),
  newer("u", sysctl("kernel.apparmor_restrict_unprivileged_unconfined", 1, null, null, "Unprivileged programs can't switch to the unconfined AppArmor profile")),
  newer("r", file("selinux-policy", {}, "SELinux uses the targeted or a stricter policy", "/etc/selinux/config", { exists: true, pattern: "^\\s*SELINUXTYPE\\s*=\\s*(targeted|mls)\\s*$" })),
  newer("r", pkg("pkg-mcstrans", "mcstrans", false, null, null, null, null, "The SELinux label translation service is not installed", "low")),
  newer("r", pkg("pkg-setroubleshoot", "setroubleshoot", false, null, null, null, null, "SETroubleshoot is not installed on servers", "low")),
  newer("r", file("pkg-gpgcheck", {}, "dnf checks package signatures", "/etc/dnf/dnf.conf", { exists: true, pattern: "(?i)^\\s*gpgcheck\\s*=\\s*(1|true|yes)\\s*$" }, null, "high")),
  newer("r", file("crypto-policy-not-legacy", {}, "The system-wide crypto policy is not LEGACY", "/etc/crypto-policies/config", { exists: true, no_pattern: "^\\s*LEGACY" }, null, "high")),
  newer("r", file("grub-config-permissions", {}, "Only root can read the boot loader configuration", "/boot/grub2/grub.cfg", { exists: true, mode_max: "0700", owner: "root" })),
  newer("ur", sysctl("fs.protected_hardlinks", 1, null, null, "Hard links to other users' files are refused")),
  newer("ur", sysctl("fs.protected_symlinks", 1, null, null, "Symbolic links in shared folders are followed only when safe")),
  newer("ur", sysctl("kernel.dmesg_restrict", 1, null, null, "Only administrators can read the kernel log")),
  newer("ur", control("sysctl-kernel.kptr_restrict", {}, "Kernel addresses are hidden from users", { type: "sysctl", key: "kernel.kptr_restrict", expect: { op: "one_of", values: [1, 2] } }, { type: SYSCTL, value: { values: { "kernel.kptr_restrict": 1 } } })),
  newer("u", pkg("pkg-prelink", "prelink", false, null, null, null, null, "prelink is not installed", "low")),
  newer("r", pkg("gdm-absent", "gdm", false, null, null, null, null, "The GNOME display manager is not installed on servers")),
  newer("r", notRunning("svc-cockpit", "cockpit.socket", null, null, null, null, "The Cockpit web console is not in use")),
  newer("u", notRunning("svc-kea", "kea-dhcp4-server", null, null, null, null, "No Kea DHCP server is running")),
  newer("r", notRunning("svc-kea", "kea-dhcp4", null, null, null, null, "No Kea DHCP server is running")),
  newer("u", pkg("pkg-telnet-server", "inetutils-telnetd", false, null, null, null, null, "No telnet server is installed", "high")),
  // Not on the Red Hat family: it has no /etc/cron.yearly, and a file check fails when the path is missing.
  newer("u", file("cron-yearly-permissions", {}, "/etc/cron.yearly is only accessible to root", "/etc/cron.yearly", { exists: true, mode_max: "0700", owner: "root" })),
  newer("ur", sysctl("net.ipv4.conf.all.forwarding", 0, null, null, "IPv4 forwarding is off on every interface")),
  newer("ur", sysctl("net.ipv4.conf.default.forwarding", 0, null, null, "IPv4 forwarding is off on new interfaces")),
  newer("ur", sysctl("net.ipv4.conf.all.route_localnet", 0, null, null, "Loopback addresses are never routed")),
  newer("ur", sysctl("net.ipv4.conf.default.route_localnet", 0, null, null, "Loopback addresses are never routed on new interfaces")),
  newer("ur", sysctl("net.ipv6.conf.default.forwarding", 0, null, null, "IPv6 forwarding is off on new interfaces")),
  newer("r", pkg("pkg-firewalld", "firewalld", true, null, null, null, null, "firewalld is installed", "high")),
  newer("ur", file("pam-pwquality-difok", {}, "A new password differs from the old one in at least 2 characters", PWQUALITY, { exists: true, pattern: "^\\s*difok\\s*=\\s*([2-9]|[1-9][0-9]+)\\s*$" }, null, "low")),
  newer("ur", file("pam-pwquality-maxrepeat", {}, "Passwords repeat a character at most 3 times in a row", PWQUALITY, { exists: true, pattern: "^\\s*maxrepeat\\s*=\\s*[1-3]\\s*$" }, null, "low")),
  newer("ur", file("pam-pwquality-maxsequence", {}, "Passwords hold sequences of at most 3 characters", PWQUALITY, { exists: true, pattern: "^\\s*maxsequence\\s*=\\s*[1-3]\\s*$" }, null, "low")),
  newer("ur", file("login-defs-hash", {}, "New passwords are hashed with yescrypt or SHA-512", "/etc/login.defs", { exists: true, pattern: "(?i)^\\s*ENCRYPT_METHOD\\s+(SHA512|YESCRYPT)\\s*$" }, null, "high")),
  // Regular expressions here have no look-ahead, so "any name but root" is spelled out.
  newer("ur", file("uid0-root-only", {}, "root is the only account with UID 0", "/etc/passwd", { exists: true, no_pattern: "^(r|ro|roo|root[^:]+|[^r:][^:]*|r[^o:][^:]*|ro[^o:][^:]*|roo[^t:][^:]*):[^:]*:0+:" }, null, "high")),
  newer("ur", file("shells-no-nologin", {}, "nologin is not listed as a login shell", "/etc/shells", { exists: true, no_pattern: "/nologin\\s*$" }, null, "low")),
  newer("ur", file("audit-backlog", {}, "The audit queue holds at least 8192 events at boot", "/proc/cmdline", { exists: true, pattern: "(^|\\s)audit_backlog_limit=(819[2-9]|8[2-9][0-9]{2}|9[0-9]{3}|[1-9][0-9]{4,})(\\s|$)" }, null, "low")),
  newer("ur", file("auditd-keep-logs", {}, "Audit logs are never deleted automatically", "/etc/audit/auditd.conf", { exists: true, pattern: "(?i)^\\s*max_log_file_action\\s*=\\s*keep_logs\\s*$" })),
  ...[
    ["sudoers", "/etc/sudoers"],
    ["group", "/etc/group"],
    ["passwd", "/etc/passwd"],
    ["shadow", "/etc/shadow"],
    ["opasswd", "/etc/security/opasswd"],
  ].map(([id, path]) => newer("ur", auditWatch(id, path))),
  newer("ur", file("audit-rule-immutable", {}, "Audit rules can't be changed until the next restart", AUDIT_RULES, { exists: true, pattern: "^\\s*-e\\s+2\\s*$" })),
];

/** Sets the targets of every benchmark: its number table decides what is in and at which level. */
function withNumbers(controls) {
  const used = new Set();
  const out = controls.map((c) => {
    const families = c.families ?? ["u", "r"].filter((f) => c.refs[`${f}s`] || c.refs[`${f}w`]).join("");
    const refs = {};
    for (const [target, table] of Object.entries(NUMBERS)) {
      const n = table[c.id];
      if (!n || !families.includes(target.startsWith("u") ? "u" : "r")) continue;
      const [cis, server, workstation] = n;
      if (server) refs[`${target}s`] = [cis, server];
      if (workstation) refs[`${target}w`] = [cis, workstation];
      used.add(`${target}/${c.id}`);
    }
    return { ...c, refs };
  });
  const stray = Object.entries(NUMBERS).flatMap(([t, table]) => Object.keys(table).map((id) => `${t}/${id}`)).filter((k) => !used.has(k));
  if (stray.length) throw new Error(`linux-numbers.mjs names controls that don't exist: ${stray.join(", ")}`);
  return out;
}

const ALL = withNumbers([...filesystems, ...partitions, ...system, ...services, ...network, ...sshServer, ...accounts, ...logging, ...files, ...userChecks, ...newerControls]);

const SETTING_IDS = { [SYSCTL]: "cis-sysctl", [PASSWORD]: "cis-password", [SCREEN]: "cis-screen-lock" };

export function linuxTemplates() {
  const out = [];
  for (const [d, distro, title, version, slug, intro] of [
    ["u", "Ubuntu 24.04", "CIS Ubuntu Linux 24.04 LTS Benchmark", "v2.0.0", "ubuntu", "Ubuntu 24.04 LTS"],
    ["r", "RHEL 9 family", "CIS Red Hat Enterprise Linux 9 Benchmark", "v3.0.0", "rhel9", "Red Hat Enterprise Linux 9 and AlmaLinux 9"],
    ["ubuntu2604", "Ubuntu 26.04", "CIS Ubuntu Linux 26.04 LTS Benchmark", "v1.0.0", "ubuntu2604", "Ubuntu 26.04 LTS"],
    ["rocky9", "Rocky Linux 9", "CIS Rocky Linux 9 Benchmark", "v3.0.0", "rocky9", "Rocky Linux 9"],
    ["rocky10", "Rocky Linux 10", "CIS Rocky Linux 10 Benchmark", "v1.0.0", "rocky10", "Rocky Linux 10"],
  ]) {
    for (const [p, profile] of [
      ["s", "Server"],
      ["w", "Workstation"],
    ]) {
      for (const level of [1, 2]) {
        out.push(
          assemble({
            id: `cis-${slug}-${profile.toLowerCase()}-l${level}`,
            name: `${distro} ${profile.toLowerCase()} hardening (CIS Level ${level} aligned)`,
            intro:
              `Hardening for ${intro} ${profile === "Server" ? "servers" : "desktops"} following CIS Level ${level} ${profile}` +
              (level === 2 ? " (all of Level 1 plus it, including auditd, separate partitions and more kernel modules off)" : "") +
              `: kernel network parameters and password, history and lockout rules are enforced; the cron daemon${level === 2 ? " and auditd are" : " is"} kept on, and services the benchmark doesn't want are turned off where they are installed; kernel modules, partitions, SSH, sudo, the firewall, file permissions and logging are tested.${serviceNote(p === "w", level === 2)} IPv4 forwarding is turned off, which breaks container hosts and routers: there, remove net.ipv4.ip_forward and the net.ipv4.conf forwarding values from the kernel parameters setting and turn their rules off by tailoring.`,
            platform: "linux",
            benchmark: { title, version, profile: `Level ${level} - ${profile}` },
            target: `${d}${p}`,
            level,
            controls: ALL,
            settingIds: SETTING_IDS,
          }),
        );
      }
    }
  }
  return out;
}

/** What an admin must know before the service settings arrive where one of the services is needed. */
export const serviceNote = (workstation, cups) =>
  (workstation
    ? ` A desktop that needs one of these services${cups ? ", such as printing (cups.service)," : ""} loses it`
    : " A server that needs one of these services (web, DNS, file, mail, NFS) loses it") +
  " as soon as the policy arrives: first remove that service's setting from the policy and turn its rule off by tailoring.";

/** Every Linux control, for the framework templates (schema/templates/frameworks). */
export { ALL as linuxControls };
