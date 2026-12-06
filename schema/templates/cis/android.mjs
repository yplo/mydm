// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Android hardening aligned with the device-management recommendations of the CIS Google Android
// Benchmark. Android devices have no compliance profile (desktop.compliance_profile@1 is Windows
// and Linux only): every item here is a setting the Android agent enforces itself and reports per
// setting, so these templates are lists of settings without rules or recommendation numbers.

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
  return [
    {
      template_format: 1,
      id: "cis-android-l1",
      name: "Android hardening (CIS Level 1 aligned)",
      description:
        "Hardening for fully managed Android devices along the lines of the CIS Google Android Benchmark Level 1: a medium-complexity screen lock of at least 6 characters, the screen locks after 2 minutes, notification content and Smart Lock (trust agents) are off on the lock screen, the device is wiped after 10 failed unlocks, developer options and USB debugging are off, safe boot and USB file transfer are off, and system updates install automatically. Android agents enforce and report each setting; the benchmark's user-side items (Bluetooth when unused, app permissions, Play Protect) aren't covered. Written by MyDM; not produced, certified or endorsed by CIS.",
      category: "Security",
      platforms: ["android"],
      settings: L1,
    },
    {
      template_format: 1,
      id: "cis-android-l2",
      name: "Android hardening (CIS Level 2 aligned)",
      description:
        "Stricter Android hardening along the lines of CIS Level 2 (all of Level 1, tightened): a high-complexity screen lock of at least 8 characters, the screen locks after 1 minute, no notifications or lock-screen shortcuts, and screenshots, external storage, NFC beam and extra users are off. Expect users to notice; use it on high-security devices. Written by MyDM; not produced, certified or endorsed by CIS.",
      category: "Security",
      platforms: ["android"],
      settings: L2,
    },
  ];
}
