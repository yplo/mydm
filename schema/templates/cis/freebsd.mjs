// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// CIS controls for FreeBSD (CIS FreeBSD 14 Benchmark v1.0.1, which has no server and workstation
// profiles, only Level 1 and Level 2). The only target is `f`.
//
// Enforcement goes through freebsd.sysctl@1 (kernel parameters), freebsd.rc_conf@1 (rc.conf and
// services) and desktop.password@1 (login.conf). Everything else (mounts, SSH, sudo, PAM, file
// permissions, audit classes) is tested and reported only: MyDM has no setting that edits those files.
//
// Where FreeBSD's own tools make the benchmark's value impossible to keep, the check asks for what the
// system can hold and says so here: master.passwd is tested for 0600, not 0000, because pwd_mkdb
// writes it again as 0600 at every account change.

import { assemble, control } from "./lib.mjs";

const SYSCTL = "freebsd.sysctl@1";
const RC = "freebsd.rc_conf@1";
const PASSWORD = "desktop.password@1";

const f = (number, level = 1) => ({ f: [number, level] });

const sysctl = (key, value, number, title, severity = "medium") =>
  control(`sysctl-${key}`, f(number), title, { type: "sysctl", key, expect: { op: "equals", value } }, { type: SYSCTL, value: { values: { [key]: value } } }, severity);

/**
 * The rc.conf part that turns a service on or off. `rcvar` is the variable its script reads where
 * that isn't `<name>_enable` (nfsd reads nfs_server_enable): the setting writes `<name>_enable` for a
 * service, so the script's own variable is set beside it.
 */
const rc = (name, enable, rcvar = null, variables = {}) => {
  const vars = { ...(rcvar ? { [rcvar]: enable } : {}), ...variables };
  return { type: RC, value: { ...(Object.keys(vars).length ? { variables: vars } : {}), services: { [name]: { enable } } } };
};

const notRunning = (id, name, number, title, rcvar = null) =>
  control(id, f(number), title, { type: "service", name, expect: { state: "stopped", start: "disabled", absent_ok: true } }, rc(name, false, rcvar));

const keptOn = (id, name, number, level, title, variables = {}) =>
  control(id, f(number, level), title, { type: "service", name, expect: { state: "running", start: "automatic" } }, rc(name, true, null, variables));

const file = (id, number, level, title, path, expect, fix = null, severity = "medium") => control(id, f(number, level), title, { type: "file", path, expect: { exists: true, ...expect } }, fix, severity);

// `loadable` would look for the .ko file, which every FreeBSD system has: only loaded modules count.
const kmod = (name, number, level, severity = "medium") => control(`kmod-${name}`, f(number, level), `The ${name} kernel module isn't loaded`, { type: "kernel_module", name, expect: { loaded: false } }, null, severity);

// --- 1 File systems, updates, boot, processes ----------------------------------------------------

// As in the Linux lists: options of partitions that are optional at Level 1 are tested at Level 2,
// since the mount check has no "only if mounted".
const partitions = [
  ["tmp", "/tmp", "1.1.2.1", 1, ["nosuid", "noexec"]],
  ["home", "/home", "1.1.2.2", 2, ["nosuid"]],
  ["var", "/var", "1.1.2.3", 2, ["nosuid"]],
  ["var-tmp", "/var/tmp", "1.1.2.4", 2, ["nosuid", "noexec"]],
  ["var-log", "/var/log", "1.1.2.5", 2, ["nosuid", "noexec"]],
  ["var-audit", "/var/audit", "1.1.2.6", 2, ["nosuid", "noexec"]],
].flatMap(([id, path, n, level, options]) => [
  control(`mount-${id}`, f(`${n}.1`, level), `${path} is a separate file system`, { type: "mount", path, expect: { mounted: true } }),
  ...options.map((o, i) => control(`mount-${id}-${o}`, f(`${n}.${i + 2}`, level), `${path} is mounted with ${o}`, { type: "mount", path, expect: { options: [o] } })),
]);

const system = [
  kmod("ext2fs", "1.1.1.1", 1, "low"),
  kmod("msdosfs", "1.1.1.2", 1, "low"),
  kmod("zfs", "1.1.1.3", 1, "low"),
  ...partitions,
  file("update-key", "1.2.1", 1, "freebsd-update checks the update server's key", "/etc/freebsd-update.conf", { pattern: "^\\s*KeyPrint\\s+[0-9a-f]{64}\\s*$" }, null, "high"),
  file("pkg-signatures", "1.2.2", 1, "pkg checks the signature of FreeBSD's repository", "/etc/pkg/FreeBSD.conf", { pattern: '^\\s*signature_type\\s*:\\s*"fingerprints"' }, null, "high"),
  file("loader-password", "1.3.1", 1, "The boot loader asks for a password", "/boot/loader.conf", { pattern: '^\\s*(password|bootlock_password)\\s*=\\s*"[^"]+"' }),
  file("loader-permissions", "1.3.2", 1, "Only root can read the boot loader configuration", "/boot/loader.conf", { mode_max: "0600", owner: "root" }),
  sysctl("kern.elf64.aslr.enable", 1, "1.4.1", "Address space layout randomization is on", "high"),
  control("savecore-off", f("1.4.2"), "Kernel crash dumps aren't saved at boot", { type: "service", name: "savecore", expect: { start: "disabled", absent_ok: true } }, rc("savecore", false), "low"),
  file("dumpdev-off", "1.4.3", 1, "The system has no crash dump device", "/etc/rc.conf", { pattern: '^\\s*dumpdev="?NO"?\\s*$' }, { type: RC, value: { variables: { dumpdev: "NO" } } }, "low"),
  file("motd-permissions", "1.6.4", 1, "/etc/motd is owned by root and not writable by others", "/etc/motd", { mode_max: "0644", owner: "root" }, null, "low"),
];

// --- 2 Services ----------------------------------------------------------------------------------

const services = [
  keptOn("svc-ntpd", "ntpd", "2.1.1", 1, "The clock is kept right by ntpd", { ntpd_sync_on_start: true }),
  notRunning("svc-autofs", "automountd", "2.2.1", "autofs is not in use", "autofs_enable"),
  notRunning("svc-ftp-server", "ftpd", "2.2.2", "No FTP server is running"),
  notRunning("svc-dovecot", "dovecot", "2.2.3", "No IMAP or POP3 server (Dovecot) is running"),
  notRunning("svc-cyrus-imapd", "cyrus_imapd", "2.2.3", "No IMAP or POP3 server (Cyrus) is running"),
  notRunning("svc-nfs-server", "nfsd", "2.2.4", "No NFS server is running", "nfs_server_enable"),
  notRunning("svc-nis-server", "ypserv", "2.2.5", "No NIS server is running", "nis_server_enable"),
  notRunning("svc-rpcbind", "rpcbind", "2.2.6", "rpcbind is not in use"),
  notRunning("svc-snmp", "snmpd", "2.2.7", "No SNMP agent (net-snmp) is running"),
  notRunning("svc-bsnmpd", "bsnmpd", "2.2.7", "No SNMP agent (bsnmpd) is running"),
  file("svc-telnet-server", "2.2.8", 1, "inetd starts no telnet server", "/etc/inetd.conf", { no_pattern: "^\\s*telnet\\s" }, null, "high"),
  file("svc-tftp-server", "2.2.9", 1, "inetd starts no TFTP server", "/etc/inetd.conf", { no_pattern: "^\\s*tftp\\s" }),
  notRunning("svc-web-proxy", "squid", "2.2.10", "No web proxy (squid) is running"),
  // Report-only: "NO" instead of FreeBSD's default "NONE" would start sendmail's local queue runner.
  control("mta-local-only", f("2.2.11"), "sendmail doesn't listen on the network", { type: "service", name: "sendmail", expect: { state: "stopped", start: "disabled", absent_ok: true } }),
];

// --- 3 Network -----------------------------------------------------------------------------------

const network = [
  kmod("sctp", "3.2.1", 2),
  sysctl("net.inet.ip.forwarding", 0, "3.3.1", "IPv4 packets are not forwarded"),
  sysctl("net.inet6.ip6.forwarding", 0, "3.3.1", "IPv6 packets are not forwarded"),
  sysctl("net.inet.ip.redirect", 0, "3.3.2", "ICMP redirects are not sent"),
  sysctl("net.inet6.ip6.redirect", 0, "3.3.2", "IPv6 redirects are not sent"),
  sysctl("net.inet.icmp.bmcastecho", 0, "3.3.3", "Broadcast pings are ignored"),
  sysctl("net.inet.icmp.tstamprepl", 0, "3.3.3", "ICMP timestamp requests are ignored", "low"),
  sysctl("net.inet.icmp.drop_redirect", 1, "3.3.4", "ICMP redirects are not accepted"),
  sysctl("net.inet6.icmp6.rediraccept", 0, "3.3.4", "IPv6 redirects are not accepted"),
  sysctl("net.inet.ip.accept_sourceroute", 0, "3.3.5", "Source-routed packets are not accepted"),
  sysctl("net.inet.tcp.syncookies", 1, "3.3.6", "TCP SYN cookies are on"),
  sysctl("net.inet6.ip6.accept_rtadv", 0, "3.3.7", "IPv6 router advertisements are not accepted by default"),
  control("svc-ipfw", f("3.4.1.1"), "The ipfw firewall is on", { type: "service", name: "ipfw", expect: { start: "automatic" } }, null, "high"),
];

// --- 4 cron, SSH, sudo, passwords, accounts --------------------------------------------------------

const SSHD = "/etc/ssh/sshd_config";
const ssh = (id, number, title, expect, severity = "medium") => file(`ssh-${id}`, number, 1, title, SSHD, expect, null, severity);
const sshLine = (key, valueRe) => ({ pattern: `(?i)^\\s*${key}\\s+(${valueRe})\\s*$` });

const sshServer = [
  ssh("config-permissions", "4.2.1", "sshd_config is only accessible to root", { mode_max: "0600", owner: "root" }),
  ...["ecdsa", "ed25519", "rsa"].flatMap((k) => [
    file(`ssh-${k}-key-permissions`, "4.2.2", 1, `The SSH host key (${k}) is only accessible to root`, `/etc/ssh/ssh_host_${k}_key`, { mode_max: "0600", owner: "root" }, null, "high"),
    file(`ssh-${k}-public-key-permissions`, "4.2.3", 1, `Only root can change the SSH public host key (${k})`, `/etc/ssh/ssh_host_${k}_key.pub`, { mode_max: "0644", owner: "root" }),
  ]),
  ssh("access", "4.2.4", "SSH access is limited to listed users or groups", { pattern: "(?i)^\\s*(AllowUsers|AllowGroups|DenyUsers|DenyGroups)\\s+\\S+" }),
  ssh("banner", "4.2.5", "SSH shows a warning banner", { pattern: "(?i)^\\s*Banner\\s+/\\S+" }, "low"),
  ssh("weak-ciphers", "4.2.6", "SSH offers no weak ciphers", { no_pattern: "(?i)^\\s*Ciphers\\s+.*(3des-cbc|aes128-cbc|aes192-cbc|aes256-cbc|rijndael-cbc@lysator\\.liu\\.se)" }, "high"),
  ssh("client-alive-interval", "4.2.7", "Idle SSH sessions are checked (ClientAliveInterval)", sshLine("ClientAliveInterval", "[1-9][0-9]*")),
  ssh("client-alive-count", "4.2.7", "Unresponsive SSH clients are dropped (ClientAliveCountMax)", sshLine("ClientAliveCountMax", "[1-9][0-9]*")),
  ssh("disable-forwarding", "4.2.8", "SSH forwarding is off", sshLine("DisableForwarding", "yes")),
  ssh("hostbased", "4.2.9", "SSH host-based authentication is off", sshLine("HostbasedAuthentication", "no")),
  ssh("ignore-rhosts", "4.2.10", "SSH ignores .rhosts files", sshLine("IgnoreRhosts", "yes")),
  ssh("weak-kex", "4.2.11", "SSH offers no weak key exchange algorithms", { no_pattern: "(?i)^\\s*KexAlgorithms\\s+.*(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)" }, "high"),
  ssh("login-grace", "4.2.12", "SSH sign-in must finish within a minute", sshLine("LoginGraceTime", "([1-9]|[1-5][0-9]|60)s?|1m")),
  ssh("log-level", "4.2.13", "SSH logs at INFO or VERBOSE", sshLine("LogLevel", "INFO|VERBOSE"), "low"),
  ssh("weak-macs", "4.2.14", "SSH offers no weak MACs", { no_pattern: "(?i)^\\s*MACs\\s+.*(hmac-md5|hmac-ripemd160|hmac-sha1-96|umac-64)" }, "high"),
  ssh("max-auth-tries", "4.2.15", "SSH allows at most 4 password attempts per connection", sshLine("MaxAuthTries", "[1-4]")),
  ssh("max-sessions", "4.2.16", "SSH allows at most 10 sessions per connection", sshLine("MaxSessions", "[1-9]|10"), "low"),
  ssh("max-startups", "4.2.17", "SSH limits unauthenticated connections (MaxStartups 10:30:60 or stricter)", sshLine("MaxStartups", "([1-9]|10):([1-9]|[12][0-9]|30):([1-9]|[1-5][0-9]|60)")),
  ssh("empty-passwords", "4.2.18", "SSH refuses empty passwords", sshLine("PermitEmptyPasswords", "no"), "high"),
  ssh("root-login", "4.2.19", "SSH refuses root sign-in", sshLine("PermitRootLogin", "no"), "high"),
  ssh("user-environment", "4.2.20", "SSH ignores user environment files", sshLine("PermitUserEnvironment", "no")),
  ssh("use-pam", "4.2.21", "SSH uses PAM", sshLine("UsePAM", "yes")),
];

const SUDOERS = "/usr/local/etc/sudoers";
const LOGIN_CONF = "/etc/login.conf";
/** A field of a login.conf class, on a line that isn't a comment. */
const cap = (name, valueRe) => ({ pattern: `^[^#]*:${name}=(${valueRe}):` });

const accounts = [
  file("crontab-permissions", "4.1.1.1", 1, "/etc/crontab is only accessible to root", "/etc/crontab", { mode_max: "0600", owner: "root" }),
  file("cron-d-permissions", "4.1.1.2", 1, "/etc/cron.d is only accessible to root", "/etc/cron.d", { mode_max: "0700", owner: "root" }),
  file("cron-allow", "4.1.1.3", 1, "Only listed users may use crontab (/var/cron/allow)", "/var/cron/allow", { mode_max: "0640", owner: "root" }),
  file("at-allow", "4.1.2.1", 1, "Only listed users may use at (/var/at/at.allow)", "/var/at/at.allow", { mode_max: "0640", owner: "root" }),
  control("pkg-sudo", f("4.3.1"), "sudo is installed", { type: "package", name: "sudo", installed: true }),
  file("sudo-use-pty", "4.3.2", 1, "sudo runs commands in a pseudo terminal", SUDOERS, { pattern: "^\\s*Defaults\\s+([^#\\n]*,)?\\s*use_pty" }),
  file("sudo-log-file", "4.3.3", 1, "sudo writes its own log file", SUDOERS, { pattern: "^\\s*Defaults\\s+([^#\\n]*,)?\\s*logfile\\s*=" }, null, "low"),
  file("sudo-password", "4.3.4", 2, "sudo always asks for the password (no NOPASSWD in sudoers)", SUDOERS, { no_pattern: "^[^#]*NOPASSWD" }),
  file("sudo-reauth", "4.3.5", 1, "sudo re-authentication is not turned off", SUDOERS, { no_pattern: "^[^#]*!authenticate" }),
  file("sudo-timeout", "4.3.6", 1, "sudo credentials expire within 15 minutes", SUDOERS, { no_pattern: "^[^#]*timestamp_timeout\\s*=\\s*(-[0-9]+|1[6-9]|[2-9][0-9]|[0-9]{3,})" }),
  file("su-restricted", "4.3.7", 1, "su is limited to a group (pam_group)", "/etc/pam.d/su", { pattern: "^\\s*auth\\s+(required|requisite)\\s+pam_group\\.so\\b.*\\bgroup=" }),
  file("pam-passwdqc-minlen", "4.4.1.1.1", 1, "passwd asks for 14 characters or more (pam_passwdqc)", "/etc/pam.d/passwd", { pattern: "^\\s*password\\s+(required|requisite)\\s+pam_passwdqc\\.so\\b.*\\bmin(len)?=disabled,(1[4-9]|[2-9][0-9]|disabled)," }, null, "high"),
  file("pam-passwdqc-root", "4.4.1.1.2", 1, "The password rules count for root too (pam_passwdqc)", "/etc/pam.d/passwd", { pattern: "^\\s*password\\s+(required|requisite)\\s+pam_passwdqc\\.so\\b.*\\benforce=everyone\\b" }),
  ...["system", "sshd"].map((s) => file(`pam-nullok-${s}`, "4.4.1.2.1", 1, `Empty passwords are refused (/etc/pam.d/${s})`, `/etc/pam.d/${s}`, { no_pattern: "^[^#]*pam_unix\\.so\\b.*\\bnullok\\b" }, null, "high")),
  file("login-conf-hash", "4.5.1.1", 1, "New passwords are hashed with SHA-512", LOGIN_CONF, cap("passwd_format", "sha512"), null, "high"),
  file("login-conf-max-age", "4.5.1.2", 1, "Passwords expire after at most 365 days", LOGIN_CONF, cap("passwordtime", "([1-9]|[1-9][0-9]|[12][0-9]{2}|3[0-5][0-9]|36[0-5])d"), { type: PASSWORD, value: { max_age_days: 365 } }),
  file("login-conf-warn", "4.5.1.3", 1, "People are warned 7 days before their password expires", LOGIN_CONF, cap("warnpassword", "([7-9]|[1-9][0-9]+)d"), null, "low"),
  file("root-group", "4.5.2.1", 1, "root's group is GID 0", "/etc/passwd", { pattern: "^root:[^:]*:0:0:" }),
  file("login-conf-umask", "4.5.3.2", 1, "New files are not readable by others (umask 027 or stricter)", LOGIN_CONF, cap("umask", "0?[0-7]?[2367]7")),
  file("shells-no-nologin", "4.5.3.1", 2, "nologin is not listed as a login shell", "/etc/shells", { no_pattern: "/nologin\\s*$" }, null, "low"),
];

// --- 5 Logging and auditing ------------------------------------------------------------------------

const AUDIT = "/etc/security/audit_control";
const auditClass = (cls, number, title) => file(`audit-class-${cls}`, number, 2, title, AUDIT, { pattern: `^flags:([^#]*,)?(${cls}|all)(,.*)?\\s*$` });
const auditConfig = [
  ["control", "0600"],
  ["user", "0600"],
  ["event", "0444"],
  ["class", "0444"],
  ["warn", "0500"],
];

const logging = [
  keptOn("svc-syslogd", "syslogd", "5.1.1.2", 1, "syslogd is on"),
  file("newsyslog-modes", "5.1.1.3", 1, "Rotated logs are made with mode 0644 or stricter", "/etc/newsyslog.conf", { no_pattern: "^/\\S+\\s+(\\S*:\\S*\\s+)?0?([1357][0-7][0-7]|[0-7][1-35-7][0-7]|[0-7][0-7][1-35-7])\\s" }),
  file("syslog-configured", "5.1.1.4", 1, "syslogd writes logs under /var/log", "/etc/syslog.conf", { pattern: "^[^#\\s]\\S*\\s+/var/log/" }),
  file("syslog-remote", "5.1.1.5", 1, "syslogd sends logs to a log server", "/etc/syslog.conf", { pattern: "^[^#\\s]\\S*\\s+@\\S+" }, null, "low"),
  // Without syslogd_flags in rc.conf FreeBSD's default -s holds; only flags without it fail.
  file("syslog-no-remote-input", "5.1.1.6", 1, "syslogd takes no logs from the network", "/etc/rc.conf", { no_pattern: '^\\s*syslogd_flags="?([^-"]|-[^s"])*"?\\s*$' }),
  file("newsyslog-configured", "5.1.2", 1, "newsyslog rotates the system log", "/etc/newsyslog.conf", { pattern: "^/var/log/messages\\s" }),
  control("pkg-aide", f("5.3.1"), "AIDE is installed to watch for changed files", { type: "package", name: "aide", installed: true }),
  keptOn("svc-auditd", "auditd", "5.2.1.1", 2, "The audit daemon is on"),
  file("audit-file-size", "5.2.2.1", 2, "The size of audit logs is set", AUDIT, { pattern: "^filesz:[1-9][0-9]*[BKMG]?\\s*$" }, null, "low"),
  file("audit-keep-logs", "5.2.2.2", 2, "Audit logs are never deleted automatically", AUDIT, { no_pattern: "^expire-after:" }),
  auditClass("aa", "5.2.3.1", "Authentication and authorization are audited (class aa)"),
  auditClass("fa", "5.2.3.2", "Reading file attributes is audited (class fa)"),
  auditClass("fc", "5.2.3.2", "Creating files is audited (class fc)"),
  auditClass("fr", "5.2.3.2", "Reading files is audited (class fr)"),
  auditClass("fw", "5.2.3.2", "Writing files is audited (class fw)"),
  auditClass("pc", "5.2.3.3", "Process actions are audited (class pc)"),
  auditClass("fm", "5.2.3.4", "Changes of file permissions are audited (class fm)"),
  auditClass("ad", "5.2.3.5", "Administrative actions such as mounts and account changes are audited (class ad)"),
  auditClass("lo", "5.2.3.6", "Sign-ins and sign-outs are audited (class lo)"),
  auditClass("fd", "5.2.3.7", "Deleting files is audited (class fd)"),
  file("audit-dir-permissions", "5.2.4.1", 2, "Only root and the audit group can read the audit logs", "/var/audit", { mode_max: "0750" }),
  file("audit-dir-group", "5.2.4.4", 2, "The audit logs belong to the audit group", "/var/audit", { group: "audit" }),
  ...auditConfig.flatMap(([n, mode]) => [
    file(`audit-${n}-permissions`, "5.2.4.5", 2, `audit_${n} has mode ${mode} or stricter`, `/etc/security/audit_${n}`, { mode_max: mode }),
    file(`audit-${n}-owner`, "5.2.4.6", 2, `audit_${n} belongs to root`, `/etc/security/audit_${n}`, { owner: "root" }),
    file(`audit-${n}-group`, "5.2.4.7", 2, `audit_${n} belongs to the group wheel`, `/etc/security/audit_${n}`, { group: "wheel" }),
  ]),
  ...["audit", "auditd", "auditreduce", "praudit"].flatMap((n) => [
    file(`tool-${n}-permissions`, "5.2.4.8", 2, `Nobody can change the program ${n}`, `/usr/sbin/${n}`, { mode_max: "0555" }),
    file(`tool-${n}-owner`, "5.2.4.9", 2, `The program ${n} belongs to root`, `/usr/sbin/${n}`, { owner: "root" }),
    file(`tool-${n}-group`, "5.2.4.10", 2, `The program ${n} belongs to the group wheel`, `/usr/sbin/${n}`, { group: "wheel" }),
  ]),
];

// --- 6 Account files -------------------------------------------------------------------------------

const files = [
  file("passwd-permissions", "6.1.1", 1, "Only root can change /etc/passwd", "/etc/passwd", { mode_max: "0644", owner: "root" }, null, "high"),
  file("group-permissions", "6.1.2", 1, "Only root can change /etc/group", "/etc/group", { mode_max: "0644", owner: "root" }, null, "high"),
  file("master-passwd-permissions", "6.1.3", 1, "Only root can read /etc/master.passwd", "/etc/master.passwd", { mode_max: "0600", owner: "root" }, null, "high"),
  file("shells-permissions", "6.1.4", 1, "Only root can change /etc/shells", "/etc/shells", { mode_max: "0644", owner: "root" }),
  file("shadowed-passwords", "6.2.1", 1, "No password hashes are in /etc/passwd", "/etc/passwd", { no_pattern: "^[^:#]+:[^*:]" }, null, "high"),
  file("no-empty-passwords", "6.2.2", 1, "No account has an empty password", "/etc/master.passwd", { no_pattern: "^[^:#]+::" }, null, "high"),
  // Regular expressions here have no look-ahead, so "any name but root" is spelled out.
  file("uid0-root-only", "6.2.9", 1, "root is the only account with UID 0 (FreeBSD's toor counts)", "/etc/passwd", { no_pattern: "^(r|ro|roo|root[^:]+|[^r:#][^:]*|r[^o:][^:]*|ro[^o:][^:]*|roo[^t:][^:]*):[^:]*:0+:" }, null, "high"),
];

const ALL = [...system, ...services, ...network, ...accounts, ...sshServer, ...logging, ...files];

const SETTING_IDS = { [SYSCTL]: "cis-sysctl", [RC]: "cis-rc-conf", [PASSWORD]: "cis-password" };

/** What an admin must know before the settings arrive; also for the framework templates. */
export const freebsdNotes =
  "Services the template turns off (NFS, NIS, rpcbind, FTP, IMAP, SNMP, squid, autofs) stop as soon as the policy arrives, and IP forwarding is turned off, which breaks routers, VPN gateways and jail or bhyve hosts that route: first remove those values from the policy and turn their rules off by tailoring.";

export function freebsdTemplates() {
  return [1, 2].map((level) =>
    assemble({
      id: `cis-freebsd14-l${level}`,
      name: `FreeBSD 14 hardening (CIS Level ${level} aligned)`,
      intro:
        `Hardening for FreeBSD 14 following CIS Level ${level}` +
        (level === 2 ? " (all of Level 1 plus separate partitions and auditing)" : "") +
        `: kernel network parameters, services, crash dumps and password age are enforced, and ntpd${level === 2 ? ", syslogd and auditd are" : " and syslogd are"} kept on; partitions, SSH, sudo, PAM, file permissions and ${level === 2 ? "audit classes" : "logging"} are tested. ${freebsdNotes} CIS asks for the ipfw firewall: where you use pf, turn that rule off. The rules for the zfs and msdosfs modules fail on systems that start from ZFS or mount their EFI partition. There is no CIS benchmark for FreeBSD 15; this template runs there too.`,
      platform: "freebsd",
      benchmark: { title: "CIS FreeBSD 14 Benchmark", version: "v1.0.1", profile: `Level ${level}` },
      target: "f",
      level,
      controls: ALL,
      settingIds: SETTING_IDS,
    }),
  );
}

/** Every FreeBSD control, for the framework templates (schema/templates/frameworks). */
export { ALL as freebsdControls };
