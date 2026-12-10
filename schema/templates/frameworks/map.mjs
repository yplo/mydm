// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Which NIST SP 800-53 Rev. 5 controls and PCI DSS 4.0 requirements each control of ../cis helps
// meet. A line is [platform, rule ids (a regular expression over the whole id), NIST, PCI]; the first
// line that matches a control counts, and an empty list leaves it out of that framework's templates.
// NIST: only controls of the Moderate baseline (SP 800-53B). PCI DSS: the numbers are the same in
// 4.0 and 4.0.1. This is MyDM's own mapping; neither NIST nor the PCI SSC publishes one for devices.
// Checked on 7 Dec 2026: every NIST number against NIST's OSCAL catalogue of the Moderate baseline (5.2.0),
// every PCI number against ComplianceAsCode's pcidss_4 control file, and what the lines mean against
// the 800-53 references of DISA's Windows 11 STIG (MITRE's profile) and ComplianceAsCode's Linux rules, for
// the settings those cover. Where they name a control outside the Moderate baseline (SC-3, SC-11,
// CM-5(1)) or only CM-6, the line keeps the Moderate control that fits the setting.

const W = "windows";
const L = "linux";

export const MAP = [
  // --- Windows: passwords, lockout, accounts ---
  [W, "password-length|password-complexity", "IA-5(1)", "8.3.6"],
  [W, "password-history|password-min-age", "IA-5(1)", "8.3.7"],
  [W, "password-max-age", "IA-5", "8.3.9"],
  [W, "password-no-reversible|so-no-lm-hash|at-wdigest", "IA-5(1)", "8.3.2"],
  [W, "lockout-.*", "AC-7", "8.3.4"],
  [W, "so-guest-off", "AC-2 IA-8", "2.2.2 8.2.2"],
  [W, "so-rename-(admin|guest)", "", "2.2.2"],
  [W, "so-blank-passwords", "IA-5", "8.3.1"],
  [W, "so-inactivity-lock|user-screensaver-.*", "AC-11", "8.2.8"],
  [W, "at-wake-password-.*", "AC-11 IA-11", "8.2.8"],
  [W, "mss-screensaver-grace|so-smartcard-removal", "AC-11", "8.2.8"],
  [W, "at-rdp-idle", "AC-12 SC-10", "8.2.8"],
  [W, "so-smb-server-idle", "AC-12 SC-10", "8.2.8"],
  [W, "so-(smb-server-logoff|logoff-hours)", "AC-12", ""],
  [W, "so-logon-(text|title)", "AC-8", ""],
  [W, "mss-autologon|at-auto-restart-signon", "IA-2", "8.3.1"],
  [W, "so-hide-last-user|at-enum-.*|at-account-details", "CM-6 CM-7", ""],
  [W, "at-password-reveal", "IA-6", ""],
  [W, "at-(rdp-no-saved-passwords|winrm-runas)", "IA-5 IA-11", "8.3.2"],
  [W, "at-security-questions|so-no-stored-credentials", "IA-5", "8.3.2"],
  [W, "at-rdp-prompt-password", "IA-2 IA-11", "8.3.1"],
  // --- Windows: least privilege ---
  [W, "ur-(audit|security-log)", "AU-9 AC-6", "10.3.2 7.2.2"],
  [W, "ur-(systemtime|timezone)", "AC-6 AC-6(10)", "10.6.3"],
  [W, "ur-deny-(batch|service|local|network|rdp)", "AC-3 AC-6", "7.2.2"],
  [W, "ur-(network|local|rdp)-logon", "AC-3 AC-6", "7.2.2"],
  [W, "ur-.*", "AC-6 AC-6(10)", "7.2.5"],
  [W, "so-uac-.*|at-uac-remote-local", "AC-6", "2.2.6 7.2.2"],
  [W, "at-installer-(elevated|user-control)|user-installer-elevated", "AC-6(10) CM-11", "7.2.2"],
  [W, "so-printer-drivers|at-print-driver-admins|at-point-print-.*", "AC-6(10) CM-11", "2.2.6"],
  [W, "at-nonadmin-appx", "CM-11", "2.2.6"],
  [W, "so-(strong-object-permissions|remote-sam|remote-registry-.*)", "AC-3", "7.3.1"],
  [W, "so-(anonymous-.*|everyone-anonymous|null-.*)", "AC-3 SC-4", "7.3.1 2.2.6"],
  [W, "so-classic-sharing|at-insecure-guest", "AC-3 IA-2", "7.3.1 2.2.6"],
  // --- Windows: authentication and encryption on the network ---
  [W, "so-kerberos-types", "IA-7 SC-13", "8.3.2"],
  [W, "so-ntlm-.*-sec", "CM-6 SC-8", "8.3.2"],
  [W, "so-(ntlmv2-only|machine-id-ntlm|pku2u)", "CM-6 IA-2", "8.3.2"],
  [W, "so-(secure-channel-.*|strong-session-key|ldap-signing)", "SC-8 SC-8(1)", "8.3.2"],
  [W, "so-machine-password-(change|age)", "IA-5", ""],
  [W, "so-smb-client-plaintext", "SC-8 IA-5(1)", "8.3.2"],
  [W, "so-smb-.*sign.*|so-smb-spn-validation", "SC-8 SC-8(1) SC-23", "2.2.6"],
  [W, "at-hardened-.*", "SC-8 SC-23", "2.2.6"],
  [W, "at-rdp-(tls|encryption|secure-rpc)", "AC-17(2) SC-8(1)", "2.2.7"],
  [W, "at-rdp-nla|at-credssp-oracle", "AC-17 IA-2", "2.2.7"],
  [W, "at-winrm-(client|service)-(basic|digest|unencrypted)", "AC-17(2) MA-4 SC-8(1)", "2.2.7"],
  [W, "at-rpc-(epmap-auth|unauth-clients)", "AC-3 IA-3", "2.2.6"],
  [W, "at-rpc-print-privacy", "SC-8", "2.2.6"],
  [W, "at-rdp-no-(com|drives|lpt|pnp)", "AC-17 CM-7", ""],
  [W, "at-(offer|solicited)-assistance", "AC-17 CM-7", "2.2.4"],
  // --- Windows: firewall ---
  [W, "fw-.*-(on|inbound)", "SC-7 SC-7(5)", "1.2.1 1.5.1"],
  [W, "fw-public-local-.*", "SC-7", "1.5.1"],
  [W, "fw-.*-log-.*", "AU-12 SI-4", "10.2.1"],
  // --- Windows: auditing ---
  [W, "audit-logon", "AU-2 AU-12 AC-17(1)", "10.2.1.4"],
  [W, "audit-(credential-validation|account-lockout|other-logon)", "AU-2 AU-12", "10.2.1.4"],
  [W, "audit-logoff", "AU-2 AU-12 AC-17(1)", "10.2.1"],
  [W, "audit-group-membership", "AU-2 AU-12", "10.2.1"],
  [W, "audit-(special-logon|sensitive-privilege)", "AU-2 AU-12 AC-6(9)", "10.2.1.2"],
  [W, "audit-(app-group-mgmt|security-group-mgmt|user-account-mgmt)", "AU-12 AC-2(4) AC-6(9)", "10.2.1.5"],
  [W, "audit-(policy-change|authn-policy-change|authz-policy-change|other-policy-change|firewall-rule-change)", "AU-12 AC-6(9)", "10.2.1.2 10.2.1.6"],
  [W, "audit-security-extension", "AU-12 AC-6(9)", "10.2.1.7"],
  [W, "audit-.*", "AU-2 AU-12", "10.2.1"],
  [W, "so-audit-subcategories", "AU-12", "10.2.1"],
  [W, "at-process-cmdline|at-ps-script-block-logging", "AU-3 AU-3(1)", "10.2.2"],
  [W, "at-log-.*-size", "AU-4", "10.5.1"],
  [W, "at-log-.*-retention", "AU-5", ""],
  [W, "mss-security-log-warning", "AU-4 AU-5", ""],
  // --- Windows: malware and exploit protection ---
  [W, "at-realtime|at-behavior-monitoring|at-script-scanning|at-scan-downloads", "SI-3", "5.3.2"],
  [W, "at-scan-packed|at-pua|at-asr-.*", "SI-3", "5.2.2"],
  [W, "at-scan-removable", "SI-3", "5.3.3"],
  [W, "at-scan-email", "SI-3", "5.3.2"],
  [W, "user-attachment-av|user-zone-info", "SI-3 SC-18", "5.3.2"],
  [W, "at-maps-local-override|at-exploit-protection-lock", "SI-3 CM-6", "5.3.5"],
  [W, "at-network-protection|at-smartscreen(-block)?", "SI-3 SC-7", "5.4.1"],
  [W, "at-autorun|at-autoplay-.*", "CM-7 CM-7(2)", "5.3.3"],
  [W, "at-sehop|at-explorer-(dep|heap)", "SI-16", "2.2.6"],
  [W, "mss-safe-dll-search|at-cert-padding", "SI-7", "2.2.6"],
  [W, "at-early-launch", "SI-3 SI-7", "5.2.2"],
  // --- Windows: only what is needed ---
  [W, "at-smb1-(client|server)", "CM-7", "2.2.4 2.2.5"],
  [W, "svc-(computer-browser|iis-admin|infrared|ftp|rpc-locator|remote-registry|routing|simple-tcp|snmp|sac|ssdp|upnp|web-management|wmp-sharing|mobile-hotspot|www|xbox-.*)", "CM-7", "2.2.4"],
  [W, "mss-name-release", "SC-5", "2.2.6"],
  [W, "at-(mdns-llmnr|netbt-pnode)|at-spooler-remote", "CM-7 SC-7", "2.2.4"],
  [W, "at-(network-bridge|ics)", "SC-7 CM-7", "1.5.1"],
  [W, "mss-(ipv4|ipv6)-source-routing|mss-icmp-redirect", "SC-7 CM-6", "2.2.6"],
  [W, "at-wifi-sense", "AC-18", "1.5.1"],
  [W, "at-lock-camera", "CM-7", ""],
  [W, "at-registry-policy-(bg|reapply)", "CM-6", "2.2.6"],
  // Windows Update keys are MyDM's own update settings' business: reported only.
  [W, "at-wu-automatic", "SI-2", "6.3.3"],

  // --- Linux: passwords, lockout, accounts ---
  [L, "pam-pwquality-.*|pkg-pwquality", "IA-5(1)", "8.3.6"],
  [L, "pam-pwhistory|login-defs-min-days", "IA-5(1)", "8.3.7"],
  [L, "login-defs-max-days", "IA-5", "8.3.9"],
  [L, "pam-faillock-.*", "AC-7", "8.3.4"],
  [L, "ssh-max-auth-tries", "AC-7", "2.2.6"],
  [L, "useradd-inactive", "AC-2(3)", "8.2.6"],
  [L, "shadowed-passwords", "IA-5(1)", "8.3.2"],
  [L, "g?shadow(-backup)?-permissions", "AC-3 IA-5", "8.3.2"],
  [L, "no-empty-passwords|ssh-empty-passwords", "IA-5", "8.3.1"],
  [L, "gdm-idle-lock", "AC-11", "8.2.8"],
  [L, "ssh-client-alive-.*", "AC-12 SC-10", "8.2.8"],
  [L, "ssh-banner", "AC-8", ""],
  [L, "login-defs-hash", "IA-5(1) SC-13", "8.3.2"],
  [L, "uid0-root-only", "AC-6(5) IA-2", "8.2.1"],
  // --- Linux: least privilege and file permissions ---
  [L, "ssh-root-login", "AC-6(2) IA-2", "2.2.6 8.2.2"],
  [L, "ssh-access", "AC-3 AC-17", "7.2.2"],
  [L, "ssh-(hostbased|ignore-rhosts|use-pam)", "IA-2 AC-17", "8.3.1"],
  [L, "ssh-user-environment|ssh-config-permissions", "CM-6 AC-3", "2.2.6"],
  [L, "ssh-weak-.*", "AC-17(2) SC-8(1) SC-13", "2.2.7"],
  [L, "ssh-log-level", "AU-12 AC-17(1)", "10.2.1"],
  [L, "ssh-(login-grace|max-startups)", "SC-5", "2.2.6"],
  [L, "pkg-sudo|su-restricted", "AC-6 AC-6(2)", "7.2.2"],
  [L, "sudo-log-file", "AC-6(9) AU-12", "10.2.1.2"],
  [L, "sudo-(password|reauth|timeout)", "IA-11 AC-6", "7.2.2"],
  [L, "sudo-use-pty", "AC-6", "2.2.6"],
  [L, "(passwd|group)(-backup)?-permissions|shells-permissions|cron.*-permissions|grub-config-permissions|login-defs-umask", "AC-3 AC-6", "2.2.6"],
  [L, "apparmor-installed|selinux-.*", "AC-3 AC-6", "7.3.1"],
  [L, "sysctl-kernel\\.apparmor_restrict_unprivileged_unconfined|sysctl-fs\\.protected_(hardlinks|symlinks)", "AC-3 AC-6", "2.2.6"],
  // --- Linux: auditing, time, integrity ---
  [L, "pkg-auditd|svc-auditd|audit-at-boot", "AU-2 AU-12", "10.2.1"],
  [L, "audit-backlog", "AU-12", "10.7.2"],
  [L, "auditd-keep-logs", "AU-11", "10.5.1"],
  [L, "audit-rule-sudoers", "AU-12 AC-6(9)", "10.2.1.5"],
  [L, "audit-rule-(group|passwd|shadow|opasswd)", "AU-12 AC-2(4)", "10.2.1.5"],
  [L, "audit-rule-immutable", "AU-9", "10.3.2"],
  [L, "svc-journald", "AU-12", "10.2.1"],
  [L, "mount-var-log-audit", "AU-4 AU-9", ""],
  [L, "pkg-chrony", "AU-8", "10.6.1"],
  [L, "pkg-aide", "SI-7 SI-7(1)", "11.5.2"],
  [L, "pkg-prelink", "SI-7", "11.5.2"],
  [L, "pkg-gpgcheck", "SI-7", "6.3.3"],
  [L, "sysctl-.*log_martians", "AU-12 SI-4", "10.2.1"],
  // --- Linux: firewall, network and kernel ---
  [L, "pkg-(ufw|nftables)|svc-(ufw|firewalld)", "SC-7 SC-7(5)", "1.2.1 1.5.1"],
  [L, "pkg-firewalld", "SC-7 SC-7(5)", "1.2.1 1.5.1"],
  [L, "crypto-policy-not-legacy", "SC-8(1) SC-13", "2.2.7"],
  [L, "sysctl-net\\.ipv[46].*(forward|forwarding)", "CM-7 SC-7", "2.2.6"],
  [L, "sysctl-net\\.ipv4\\.(tcp_syncookies|icmp_.*)", "SC-5", "2.2.6"],
  [L, "sysctl-net\\..*rp_filter", "CM-6 SC-7", "1.4.3"],
  [L, "sysctl-net\\..*", "CM-6 SC-7", "2.2.6"],
  [L, "sysctl-kernel\\.randomize_va_space", "SI-16", "2.2.6"],
  [L, "sysctl-kernel\\.yama\\.ptrace_scope|sysctl-fs\\.suid_dumpable", "AC-6 SC-4", "2.2.6"],
  [L, "sysctl-kernel\\.(dmesg|kptr)_restrict", "AC-6 SC-4", "2.2.6"],
  [L, "mount-(tmp|dev-shm)(-.*)?", "CM-6", "2.2.6"],
  // --- Linux: only what is needed ---
  [L, "kmod-usb-storage", "MP-7", ""],
  [L, "kmod-(cramfs|freevxfs|hfs|hfsplus|jffs2|dccp|tipc|rds|sctp)", "CM-7", "2.2.4"],
  [L, "kmod-(firewire-core|atm|can)|svc-(kea|cockpit)|pkg-(mcstrans|setroubleshoot)", "CM-7", "2.2.4"],
  [L, "pkg-telnet-server", "CM-7", "2.2.4 2.2.5"],
  [L, "pkg-(rsh-client|telnet-client|inetutils-telnet|ftp-client|tftp-client)|svc-(ftp-server|telnet-server|tftp-server)", "CM-7", "2.2.4 2.2.5"],
  [L, "pkg-(nis-client|talk-client)|svc-(autofs|avahi|dhcp-server|dns-server|dnsmasq|ldap-server|mail-access|nfs-server|nis-server|cups|rpcbind|rsync|samba|snmp|web-proxy|apache|nginx|xinetd)|apport-off", "CM-7", "2.2.4"],
];

const compiled = MAP.map(([platform, re, nist, pci]) => ({ platform, re: new RegExp(`^(?:${re})$`), nist: nist.split(" ").filter(Boolean), pci: pci.split(" ").filter(Boolean), used: false }));

/** The controls of a framework (`nist` or `pci`) a rule helps meet; empty: not in its templates. */
export function controlsFor(platform, ruleId, framework) {
  const m = compiled.find((x) => x.platform === platform && x.re.test(ruleId));
  if (m) m.used = true;
  return m ? m[framework] : [];
}

/** Lines no control matched (a renamed rule id): the build fails on them. */
export const unusedLines = () => compiled.filter((x) => !x.used).map((x) => `${x.platform}: ${x.re.source}`);
