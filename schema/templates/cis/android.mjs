// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Android hardening aligned with the device-management recommendations of the CIS Google Android
// Benchmark: settings the Android agent enforces, and an audit profile (android.compliance_profile@1,
// docs/contracts/v1.md §55) with what a phone can test about itself. The NIST and PCI DSS templates
// (../frameworks/build.mjs) take their Android rules from the same list. The recommendation numbers
// and levels are those of benchmark 1.6.0 (checked 20 Dec 2026 against the item list of Tenable's
// audits of it); most of its items are choices in Google's apps that no agent can read.

export const PROFILE = "android.compliance_profile@1";

const is = (value) => ({ op: "equals", value });
const restriction = (name, on, fix) => ({ fact: `restriction:${name}`, expect: is(on), fix: fix && { setting_type: "android.restrictions@1", value: fix } });

/**
 * What a phone tests: rule id, title, severity, fact, expected value and, where a setting enforces
 * it whatever the template's other values are, the fix. `cis`: [number, level]; `nist` and `pci`:
 * the controls it helps meet. `days` is the oldest security patch, `seconds` the longest time to lock.
 */
const controls = ({ days, seconds, lockFix }) => [
  { id: "security-patch", title: `The security patch is at most ${days} days old`, severity: "high", fact: "os.patch_age_days", expect: { op: "at_most", value: days }, cis: ["1.1", 1], nist: ["SI-2"], pci: ["6.3.3"] },
  { id: "screen-lock", title: "A screen lock is set", severity: "high", fact: "screen_lock.set", expect: is("yes"), cis: ["1.2", 1], nist: ["AC-19"], pci: ["8.3.1"] },
  { id: "passcode-rules", title: "The screen lock meets the passcode rules", fact: "screen_lock.sufficient", expect: is("yes"), cis: ["1.2", 1], nist: ["IA-5(1)"], pci: ["8.3.6"] },
  {
    id: "screen-timeout",
    title: `The screen locks after ${seconds / 60} minutes or sooner`,
    fact: "screen_lock.timeout_seconds",
    expect: { op: "between", min: 1, max: seconds },
    fix: lockFix && { setting_type: "android.screen_lock@1", value: { maximumTimeToLock: `${seconds * 1000}` } },
    cis: ["1.20", 1],
    nist: ["AC-11"],
    pci: ["8.2.8"],
  },
  { id: "developer-options", title: "Developer options can't be used", ...restriction("debuggingFeaturesAllowed", "no", { debuggingFeaturesAllowed: false }), cis: ["1.9", 1], nist: ["CM-7"], pci: ["2.2.4"] },
  {
    id: "usb-debugging",
    title: "USB debugging is off",
    severity: "high",
    fact: "developer.usb_debugging",
    expect: is("off"),
    fix: { setting_type: "android.restrictions@1", value: { debuggingFeaturesAllowed: false } },
    cis: ["1.9", 1],
    nist: ["CM-7"],
    pci: ["2.2.4"],
  },
  { id: "verified-boot", title: "The phone started with the maker's own, unchanged system", severity: "high", fact: "boot.verified_state", expect: is("green"), cis: ["1.11", 1], nist: ["SI-7"], pci: ["2.2.6"] },
  { id: "bootloader-locked", title: "The bootloader is locked", severity: "high", fact: "boot.bootloader_locked", expect: is("yes"), cis: ["1.11", 1], nist: ["SI-7"], pci: ["2.2.6"] },
  { id: "no-added-users", title: "Nobody can add users", ...restriction("addUserDisabled", "yes"), cis: ["1.23", 1] },
  { id: "encryption", title: "The storage is encrypted", severity: "high", fact: "encryption", expect: { op: "one_of", values: ["file_based", "active"] }, nist: ["SC-28", "SC-28(1)"] },
  { id: "safe-boot", title: "Safe mode is off", ...restriction("safeBootDisabled", "yes", { safeBootDisabled: true }), nist: ["CM-7"], pci: ["2.2.6"] },
  { id: "usb-file-transfer", title: "Files can't be copied over USB", ...restriction("usbFileTransferDisabled", "yes", { usbFileTransferDisabled: true }), nist: ["CM-7"], pci: ["2.2.4"] },
  { id: "external-storage", title: "External storage can't be used", ...restriction("mountPhysicalMediaDisabled", "yes", { mountPhysicalMediaDisabled: true }), nist: ["MP-7"] },
];

/** The audit profile of one template. `by`: `cis`, `nist` or `pci`; `key`: the framework's name in references. */
export function androidProfile({ id, setting, name, benchmark, by, key, values }) {
  const rules = controls(values)
    .filter((c) => c[by])
    .map((c) => {
      const refs = by === "cis" ? [c.cis[0]] : c[by];
      return {
        id: c.id,
        title: c.title,
        reference: refs[0],
        ...(by === "cis" ? { level: c.cis[1] } : {}),
        severity: c.severity ?? "medium",
        check: { type: "android", fact: c.fact, expect: c.expect },
        ...(c.fix ? { remediation: c.fix } : {}),
        references: refs.map((r) => ({ framework: key, id: r })),
      };
    });
  return { type: PROFILE, id: setting, value: { mode: "audit", check_interval_hours: 24, profile: { id, version: 1, name, benchmark, rules } } };
}

/** What the profile does, for a template's description. */
export const testedText = (s) =>
  `${s.value.profile.rules.length} checks (security patches, screen lock, developer options, verified boot and more) are reported on the Compliance page; agents of older releases report that part as unsupported`;

const cisProfile = (id, name, level) =>
  androidProfile({
    id,
    setting: "cis",
    name,
    benchmark: { title: "CIS Google Android Benchmark", version: "1.6.0", profile: `Level ${level}` },
    by: "cis",
    key: "cis",
    // Level 2 locks sooner, so the rule both levels share names no fix: the template's own setting holds it.
    values: { days: 90, seconds: 120, lockFix: false },
  });

const L1 = [
  {
    type: "android.password@1",
    id: "cis-passcode",
    value: { passwordQuality: "COMPLEXITY_MEDIUM", passwordMinimumLength: 6, passwordHistoryLength: 5, maximumFailedPasswordsForWipe: 10 },
  },
  { type: "android.screen_lock@1", id: "cis-screen-lock", value: { maximumTimeToLock: "120000", keyguardDisabledFeatures: ["UNREDACTED_NOTIFICATIONS", "TRUST_AGENTS"] } },
  { type: "android.restrictions@1", id: "cis-restrictions", value: { debuggingFeaturesAllowed: false, safeBootDisabled: true, usbFileTransferDisabled: true } },
  { type: "android.system_update@1", id: "cis-updates", value: { type: "AUTOMATIC" } },
];

const L2 = [
  {
    type: "android.password@1",
    id: "cis-passcode",
    value: { passwordQuality: "COMPLEXITY_HIGH", passwordMinimumLength: 8, passwordHistoryLength: 10, maximumFailedPasswordsForWipe: 10 },
  },
  {
    type: "android.screen_lock@1",
    id: "cis-screen-lock",
    value: { maximumTimeToLock: "60000", keyguardDisabledFeatures: ["NOTIFICATIONS", "UNREDACTED_NOTIFICATIONS", "TRUST_AGENTS", "SHORTCUTS"] },
  },
  {
    type: "android.restrictions@1",
    id: "cis-restrictions",
    value: {
      debuggingFeaturesAllowed: false,
      safeBootDisabled: true,
      usbFileTransferDisabled: true,
      mountPhysicalMediaDisabled: true,
      screenCaptureDisabled: true,
      outgoingBeamDisabled: true,
      addUserDisabled: true,
    },
  },
  { type: "android.system_update@1", id: "cis-updates", value: { type: "AUTOMATIC" } },
];

export function androidTemplates() {
  const l1 = cisProfile("cis-android-l1", "Android hardening (CIS Level 1 aligned)", 1);
  const l2 = cisProfile("cis-android-l2", "Android hardening (CIS Level 2 aligned)", 2);
  return [
    {
      template_format: 1,
      id: "cis-android-l1",
      name: l1.value.profile.name,
      description:
        `Hardening for fully managed Android devices along the lines of the CIS Google Android Benchmark Level 1: a medium-complexity screen lock of at least 6 characters, the screen locks after 2 minutes, notification content and Smart Lock (trust agents) are off on the lock screen, the device is wiped after 10 failed unlocks, developer options and USB debugging are off, safe boot and USB file transfer are off, and system updates install automatically. Android agents enforce and report each setting, and ${testedText(l1)}. The benchmark's user-side items (Bluetooth when unused, app permissions, Play Protect) aren't covered. Written by MyDM; not produced, certified or endorsed by CIS.`,
      category: "Security",
      platforms: ["android"],
      settings: [...L1, l1],
    },
    {
      template_format: 1,
      id: "cis-android-l2",
      name: l2.value.profile.name,
      description:
        `Stricter Android hardening along the lines of CIS Level 2 (all of Level 1, tightened): a high-complexity screen lock of at least 8 characters, the screen locks after 1 minute, no notifications or lock-screen shortcuts, and screenshots, external storage, NFC beam and extra users are off. Expect users to notice; use it on high-security devices. ${testedText(l2).replace(/^./, (c) => c.toUpperCase())}; the items Level 2 adds are choices in Google's apps no agent can test. Written by MyDM; not produced, certified or endorsed by CIS.`,
      category: "Security",
      platforms: ["android"],
      settings: [...L2, l2],
    },
  ];
}
