#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Builds the NIST SP 800-53 Rev. 5, PCI DSS 4.0 and DISA STIG templates
// (schema/templates/nist-800-53r5-*.json, pci-dss-4-*.json and stig-*.json;
// docs/design/compliance-configuration.md, "NIST, PCI DSS and DISA STIG templates") from the control
// lists in ../cis, the mapping in map.mjs and, for the STIGs, stig.mjs and stig-rules.mjs.
//
//   node schema/templates/frameworks/build.mjs           write the templates
//   node schema/templates/frameworks/build.mjs --check   fail if a written template is out of date (CI)
//
// The checks and fixes are the CIS controls' own, so a rule means the same in every template. PCI DSS
// states its own numbers for passwords and lockout: PCI_VALUES replaces check and fix there. NIST
// leaves the numbers to the organization, so its templates keep the CIS values. A STIG names every
// value itself: stig.mjs holds where they differ from CIS and the rules only the STIG has.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { windowsControls } from "../cis/windows.mjs";
import { linuxControls, serviceNote } from "../cis/linux.mjs";
import { androidProfile, testedText } from "../cis/android.mjs";
import { freebsdControls, freebsdNotes } from "../cis/freebsd.mjs";
import { controlsFor, unusedLines } from "./map.mjs";
import { STIG_TARGETS, stigControls } from "./stig.mjs";

const out = join(dirname(fileURLToPath(import.meta.url)), "..");

const FRAMEWORKS = {
  nist: {
    key: "nist_800_53r5",
    slug: "nist-800-53r5",
    label: "NIST SP 800-53 Rev. 5",
    benchmark: { title: "NIST SP 800-53", version: "Rev. 5", profile: "Moderate baseline, device controls" },
    about:
      "Covers the controls of the NIST SP 800-53 Rev. 5 Moderate baseline that a setting or a check on the device can help meet. NIST leaves values such as password length to your organization; this template uses the CIS Benchmark values, so change them to your own.",
    not: "Not produced, certified or endorsed by NIST.",
  },
  pci: {
    key: "pci_dss_4",
    slug: "pci-dss-4",
    label: "PCI DSS 4.0",
    benchmark: { title: "PCI DSS", version: "4.0 and 4.0.1", profile: "Device requirements" },
    about:
      "Covers the PCI DSS 4.0 requirements (same numbers in 4.0.1) that a setting or a check on the device can help meet, with the values the standard names: passwords of at least 12 characters, the last 4 not reused, changed every 90 days, lockout after 10 failed sign-ins for 30 minutes and a lock after 15 minutes idle.",
    not: "Not produced, certified or endorsed by the PCI Security Standards Council.",
  },
};

const account = (key, expect, value) => ({ check: { type: "security_policy", section: "System Access", key, expect }, fix: { type: "windows.security_policy@1", value: { account: { [key]: value } } } });
const pam = (path, pattern, value) => ({ check: { type: "file", path, expect: { exists: true, pattern } }, fix: { type: "desktop.password@1", value } });

/** Where PCI DSS names a number: title, check and fix instead of the CIS control's. */
const PCI_VALUES = {
  windows: {
    "password-length": { title: "Passwords are at least 12 characters", ...account("MinimumPasswordLength", { op: "at_least", value: 12 }, 12) },
    "password-history": { title: "The last 4 passwords can't be reused", ...account("PasswordHistorySize", { op: "at_least", value: 4 }, 4) },
    "password-max-age": { title: "Passwords expire after at most 90 days", ...account("MaximumPasswordAge", { op: "between", min: 1, max: 90 }, 90) },
    "lockout-threshold": { title: "Accounts lock after 1 to 10 failed sign-ins", ...account("LockoutBadCount", { op: "between", min: 1, max: 10 }, 10) },
    "lockout-duration": { title: "Locked accounts stay locked for at least 30 minutes", ...account("LockoutDuration", { op: "at_least", value: 30 }, 30) },
  },
  linux: {
    "pam-pwquality-minlen": { title: "Passwords are at least 12 characters (MyDM's pwquality drop-in)", ...pam("/etc/security/pwquality.conf.d/90-mydm.conf", "^\\s*minlen\\s*=\\s*(1[2-9]|[2-9][0-9])\\s*$", { min_length: 12 }) },
    "pam-pwhistory": { title: "The last 4 passwords can't be reused", ...pam("/etc/security/pwhistory.conf", "^\\s*remember\\s*=\\s*([4-9]|[1-9][0-9]+)\\s*$", { history: 4 }) },
    "login-defs-max-days": { title: "Passwords expire after at most 90 days", ...pam("/etc/login.defs", "^\\s*PASS_MAX_DAYS\\s+([1-9]|[1-8][0-9]|90)\\s*$", { max_age_days: 90 }) },
    "pam-faillock-deny": { title: "Accounts lock after at most 10 failed sign-ins", ...pam("/etc/security/faillock.conf", "^\\s*deny\\s*=\\s*([1-9]|10)\\s*$", { lockout_threshold: 10 }) },
    "pam-faillock-unlock": { title: "Locked accounts stay locked for at least 30 minutes", ...pam("/etc/security/faillock.conf", "^\\s*unlock_time\\s*=\\s*(0|1[89][0-9]{2}|[2-9][0-9]{3}|[1-9][0-9]{4,})\\s*$", { lockout_minutes: 30 }) },
  },
  freebsd: {
    "login-conf-max-age": { title: "Passwords expire after at most 90 days", check: { type: "file", path: "/etc/login.conf", expect: { exists: true, pattern: "^[^#]*:passwordtime=([1-9]|[1-8][0-9]|90)d:" } }, fix: { type: "desktop.password@1", value: { max_age_days: 90 } } },
    "pam-passwdqc-minlen": { title: "passwd asks for 12 characters or more (pam_passwdqc)", check: { type: "file", path: "/etc/pam.d/passwd", expect: { exists: true, pattern: "^\\s*password\\s+(required|requisite)\\s+pam_passwdqc\\.so\\b.*\\bmin(len)?=disabled,(1[2-9]|[2-9][0-9]|disabled)," } }, fix: null },
  },
};

/** Desktop targets: the column of the CIS control list whose checks fit that system. */
const DESKTOPS = [
  { slug: "windows11", name: "Windows 11", systems: "Windows 11 PCs", platform: "windows", target: "w", controls: windowsControls },
  { slug: "windows-server", name: "Windows Server", systems: "Windows Server 2022 and 2025 member servers (not domain controllers)", platform: "windows", target: "s", controls: windowsControls },
  { slug: "ubuntu-server", name: "Ubuntu 24.04 server", systems: "Ubuntu 24.04 LTS servers", platform: "linux", target: "us", controls: linuxControls },
  { slug: "ubuntu-workstation", name: "Ubuntu 24.04 workstation", systems: "Ubuntu 24.04 LTS desktops", platform: "linux", target: "uw", controls: linuxControls },
  { slug: "rhel9-server", name: "RHEL 9 family server", systems: "Red Hat Enterprise Linux 9, Rocky Linux 9 and AlmaLinux 9 servers", platform: "linux", target: "rs", controls: linuxControls },
  { slug: "rhel9-workstation", name: "RHEL 9 family workstation", systems: "Red Hat Enterprise Linux 9, Rocky Linux 9 and AlmaLinux 9 desktops", platform: "linux", target: "rw", controls: linuxControls },
  { slug: "freebsd14", name: "FreeBSD 14", systems: "FreeBSD 14 systems (it runs on FreeBSD 15 too)", platform: "freebsd", target: "f", controls: freebsdControls },
];

const SETTING_NAMES = {
  "windows.security_policy@1": "security",
  "windows.group_policy@1": "admin-templates",
  "linux.sysctl@1": "sysctl",
  "freebsd.sysctl@1": "sysctl",
  "freebsd.rc_conf@1": "rc-conf",
  "desktop.password@1": "password",
  "desktop.screen_lock@1": "screen-lock",
  "windows.remove_apps@1": "remove-apps",
};

/** Objects merge, lists append, equal values stay; two different values are a mistake in the lists. */
function merge(a, b, path) {
  if (Array.isArray(a) && Array.isArray(b)) return [...a, ...b];
  if (a && b && typeof a === "object" && typeof b === "object") {
    const o = { ...a };
    for (const [k, v] of Object.entries(b)) o[k] = k in o ? merge(o[k], v, `${path}.${k}`) : v;
    return o;
  }
  if (a !== b) throw new Error(`conflicting values at ${path}: ${JSON.stringify(a)} and ${JSON.stringify(b)}`);
  return a;
}

/**
 * Rules of MyDM's own beside the CIS controls, per platform: `[control, references by framework]`.
 * Anti-malware counts whichever product protects the PC (docs/design/third-party-antivirus.md). Linux
 * has no such rule: PCI DSS 5.2.3 and NIST leave it to you whether such a system needs a product.
 */
const OWN = {
  windows: [[{ id: "antimalware-on", title: "Anti-malware protection is on and up to date (Microsoft Defender or another product)", severity: "high", check: { type: "antimalware", expect: { enabled: true, signatures_current: true } } }, { nist: ["SI-3"], pci: ["5.2.1", "5.3.1", "5.3.2"] }]],
};

/** A type that also runs elsewhere (desktop.*, mdm.*) is limited to the template's own platform. */
const only = (type, platform) => (type.startsWith(`${platform}.`) ? {} : { platforms: [platform] });

/**
 * Rules and settings of one template. `list`: `[control, references]` pairs; `fw` starts the setting
 * ids and `key` is the framework the references name.
 */
function collect(id, fw, key, platform, list) {
  const rules = [];
  const fixes = new Map();
  const met = new Set();
  let enforced = 0;
  let untested = 0;
  for (const [c, refs] of list) {
    refs.forEach((r) => met.add(r));
    if (c.fix) {
      // CIS's own setting ids ("cis-user") become this framework's; service settings keep the service name.
      const sid = c.fix.setting ? c.fix.setting.replace(/^cis-/, `${fw}-`) : `${fw}-${SETTING_NAMES[c.fix.type]}`;
      const at = `${c.fix.type}#${sid}`;
      const prev = fixes.get(at);
      fixes.set(at, { type: c.fix.type, id: sid, ...only(c.fix.type, platform), value: prev ? merge(prev.value, c.fix.value, `${id}:${at}`) : c.fix.value });
    }
    if (!c.check) {
      untested++;
      continue;
    }
    if (c.fix) enforced++;
    const rule = { id: c.id, title: c.title, reference: refs[0], severity: c.severity, check: c.check };
    if (c.fix && !c.fix.setting) rule.remediation = { setting_type: c.fix.type, value: c.fix.value };
    rule.references = refs.map((r) => ({ framework: key, id: r }));
    rules.push(rule);
  }
  return { rules, fixes, met, enforced, untested };
}

const profileSetting = (fw, platform, profile) => ({ type: "desktop.compliance_profile@1", id: fw, ...only("desktop.compliance_profile@1", platform), value: { mode: "audit", check_interval_hours: 24, profile } });
const untestedText = (n) => (n ? ` ${n} more ${n === 1 ? "value is" : "values are"} enforced without a test.` : "");

function desktop(fw, f, d) {
  const id = `${f.slug}-${d.slug}`;
  const name = `${d.name} (${f.label} aligned)`;
  const list = d.controls
    .map((base) => [{ ...base, ...(fw === "pci" ? PCI_VALUES[d.platform][base.id] : {}) }, controlsFor(d.platform, base.id, fw)])
    .filter(([c, refs]) => c.refs[d.target] && refs.length)
    .concat((OWN[d.platform] ?? []).map(([c, refs]) => [c, refs[fw]]));
  const { rules, fixes, met, enforced, untested } = collect(id, fw, f.key, d.platform, list);
  const profile = { id, version: 1, name, benchmark: f.benchmark, rules };
  return {
    template_format: 1,
    id,
    name,
    description:
      `For ${d.systems}. ${f.about} ${rules.length} checks for ${met.size} ${fw === "nist" ? "controls" : "requirements"} are reported on the Compliance page: ${enforced} enforced by the settings of this policy, ${rules.length - enforced} report-only (no MyDM setting changes them).` +
      untestedText(untested) +
      (d.platform === "linux" ? ` Services that aren't needed on most systems are turned off where they are installed.${serviceNote(d.target.endsWith("w"), true)}` : "") +
      (d.platform === "freebsd" ? ` ${freebsdNotes} FreeBSD has no lockout after failed sign-ins and no password history, so those requirements need another control.` : "") +
      ` Passing every check doesn't make you compliant: most of the standard is about processes, people and networks, and disk encryption, updates and malware protection products have their own policies in MyDM. ${f.not} Try it on a test group first.`,
    category: "Security",
    platforms: [d.platform],
    settings: [...fixes.values(), profileSetting(fw, d.platform, profile)],
  };
}

/** What each STIG template changes or asks for that an admin must know first. */
const STIG_NOTES = {
  windows11:
    "It turns on FIPS mode, Credential Guard with a UEFI lock (turning that off again later needs someone at the PC) and memory integrity, turns off the Secondary Logon service and removes the Copilot app. Sign-in banners, the startup PIN and unused Windows features are only tested. Antivirus, disk encryption, DoD certificates, domain groups and accounts are left to their own policies or to you.",
  rhel9:
    "It enforces kernel and network parameters, password length and password age, and keeps auditd on where it is installed; everything else is only tested. IPv4 and IPv6 forwarding is turned off, which breaks container hosts and routers: remove those values there. Put the SSH options in /etc/ssh/sshd_config.d/10-stig.conf, the file the checks read, so they win over Red Hat's own. GNOME, smart cards, AIDE rules, remote logging, scans of the whole disk and accounts are left to you.",
};
STIG_NOTES.rhel10 = `${STIG_NOTES.rhel9} FIPS mode on version 10 can only be chosen at installation.`;

function stig(t) {
  const id = `stig-${t.slug}`;
  const name = `${t.name} (DISA STIG aligned)`;
  const { controls, stig: s, total } = stigControls(t, t.platform === "windows" ? windowsControls : linuxControls);
  const { rules, fixes, met, enforced, untested } = collect(id, "stig", "stig", t.platform, controls.map((c) => [c, c.stig]));
  const profile = { id, version: 1, name, benchmark: { title: s.title, version: s.version, profile: "Device rules" }, rules };
  return {
    template_format: 1,
    id,
    name,
    description:
      `For ${t.systems}. Follows DISA's ${s.title} ${s.version} (${s.date}) with the values it names; severity high, medium and low are its categories I, II and III. ${rules.length} checks for ${met.size} of its ${total} rules: ${enforced} enforced by the settings of this policy, ${rules.length - enforced} report-only (no MyDM setting changes them).` +
      untestedText(untested) +
      ` ${STIG_NOTES[t.slug]} Titles and checks are MyDM's own, each names its STIG rule so you can look it up. Passing every check doesn't make you compliant. Not produced, certified or endorsed by DISA. It is strict and can lock people out: try it on a test group first.`,
    category: "Security",
    platforms: [t.platform],
    settings: [...fixes.values(), profileSetting("stig", t.platform, profile)],
  };
}

/** Android: each setting is enforced and reported by the agent, the description says which controls
 * it is for, and the profile tests what a phone can tell (../cis/android.mjs). A patch level is dated
 * before it ships, so PCI DSS's one month to install it is 60 days of age. */
const ANDROID_VALUES = { nist: { days: 90, seconds: 900, lockFix: true }, pci: { days: 60, seconds: 900, lockFix: true } };
const ANDROID = {
  nist: [
    ["android.password@1", "passcode", { passwordQuality: "COMPLEXITY_HIGH", passwordMinimumLength: 8, passwordHistoryLength: 10, maximumFailedPasswordsForWipe: 10 }, "a strong passcode of at least 8 characters and a wipe after 10 failed unlocks (IA-5(1), AC-7, AC-19)"],
    ["android.screen_lock@1", "screen-lock", { maximumTimeToLock: "900000", keyguardDisabledFeatures: ["UNREDACTED_NOTIFICATIONS", "TRUST_AGENTS"] }, "a lock after 15 minutes without notification content or Smart Lock (AC-11, AC-11(1))"],
    ["android.restrictions@1", "restrictions", { debuggingFeaturesAllowed: false, safeBootDisabled: true, usbFileTransferDisabled: true, mountPhysicalMediaDisabled: true }, "developer options, safe boot, USB file transfer and external storage off (CM-7, MP-7)"],
    ["android.system_update@1", "updates", { type: "AUTOMATIC" }, "automatic system updates (SI-2)"],
    ["mdm.disk_encryption@1", "encryption", { require_encryption: true }, "storage encryption checked (SC-28, SC-28(1))"],
  ],
  pci: [
    ["android.password@1", "passcode", { passwordQuality: "ALPHANUMERIC", passwordMinimumLength: 12, passwordHistoryLength: 4, passwordExpirationTimeout: "7776000s", maximumFailedPasswordsForWipe: 10 }, "a passcode of at least 12 characters with letters and digits (8.3.6), the last 4 not reused (8.3.7), changed every 90 days (8.3.9), and a wipe after 10 failed unlocks, since Android has no 30-minute lockout (8.3.4)"],
    ["android.screen_lock@1", "screen-lock", { maximumTimeToLock: "900000", keyguardDisabledFeatures: ["TRUST_AGENTS"] }, "a lock after 15 minutes without Smart Lock (8.2.8)"],
    ["android.restrictions@1", "restrictions", { debuggingFeaturesAllowed: false, safeBootDisabled: true, usbFileTransferDisabled: true }, "developer options, safe boot and USB file transfer off (2.2.4, 2.2.6)"],
    ["android.system_update@1", "updates", { type: "AUTOMATIC" }, "automatic system updates (6.3.3)"],
  ],
};

function android(fw, f) {
  const id = `${f.slug}-android`;
  const name = `Android (${f.label} aligned)`;
  const profile = androidProfile({ id, setting: fw, name, benchmark: f.benchmark, by: fw, key: f.key, values: ANDROID_VALUES[fw] });
  return {
    template_format: 1,
    id,
    name,
    description: `For fully managed Android devices: ${ANDROID[fw].map((x) => x[3]).join("; ")}. The Android agent enforces and reports each setting, and ${testedText(profile)}. Passing doesn't make you compliant: most of the standard is about processes, people and networks. ${f.not} Try it on a test group first.`,
    category: "Security",
    platforms: ["android"],
    settings: [...ANDROID[fw].map(([type, sid, value]) => ({ type, id: `${fw}-${sid}`, ...only(type, "android"), value })), profile],
  };
}

const templates = [...Object.entries(FRAMEWORKS).flatMap(([fw, f]) => [...DESKTOPS.map((d) => desktop(fw, f, d)), android(fw, f)]), ...STIG_TARGETS.map(stig)];

const unused = unusedLines();
if (unused.length) throw new Error(`map.mjs lines that match no control:\n  ${unused.join("\n  ")}`);
for (const [platform, values] of Object.entries(PCI_VALUES)) {
  const list = { windows: windowsControls, linux: linuxControls, freebsd: freebsdControls }[platform];
  for (const id of Object.keys(values)) if (!list.some((c) => c.id === id)) throw new Error(`PCI_VALUES: no ${platform} control ${id}`);
}

const check = process.argv.includes("--check");
const stale = [];
for (const t of templates) {
  const file = join(out, `${t.id}.json`);
  const text = JSON.stringify(t, null, 2) + "\n";
  if (!check) writeFileSync(file, text);
  else if (!existsSync(file) || readFileSync(file, "utf8").replace(/\r\n/g, "\n") !== text) stale.push(file);
}
if (stale.length) {
  console.error(`Out of date (run node schema/templates/frameworks/build.mjs):\n  ${stale.join("\n  ")}`);
  process.exit(1);
}
if (!check) {
  for (const t of templates) {
    const rules = t.settings.find((s) => s.type.endsWith(".compliance_profile@1"))?.value.profile.rules ?? [];
    console.log(`${t.id}: ${rules.length} rules (${rules.filter((r) => r.remediation).length} with remediation), ${t.settings.length} settings`);
  }
}
