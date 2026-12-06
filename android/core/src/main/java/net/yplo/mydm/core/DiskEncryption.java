// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONObject;

/**
 * {@code mdm.disk_encryption@1} on Android (docs/contracts/v1.md §22): phones from Android 10 on
 * use file-based encryption whose credential-encrypted storage is unlocked by the screen lock, so
 * there is no separate pre-boot PIN. The setting is a check: storage is encrypted and a screen
 * lock (PIN, pattern or password) is set. {@code startup_unlock}, {@code require_tpm} and the
 * Windows-only fields don't apply and are noted in the detail. Mirrors
 * {@code mdm_core::disk_encryption} in its words; the decision is here so it is JVM-tested.
 */
public final class DiskEncryption {
    private DiskEncryption() {}

    /** DevicePolicyManager.ENCRYPTION_STATUS_* values. */
    public static final int UNSUPPORTED = 0;
    public static final int INACTIVE = 1;
    public static final int ACTIVATING = 2;
    public static final int ACTIVE = 3;
    public static final int ACTIVE_DEFAULT_KEY = 4;
    public static final int ACTIVE_PER_USER = 5;

    /** A setting state and detail, as the compliance report carries them. */
    public static final class Verdict {
        public final String state;
        public final String detail;

        Verdict(String state, String detail) {
            this.state = state;
            this.detail = detail;
        }
    }

    /**
     * @param value the setting's value
     * @param encryptionStatus DevicePolicyManager#getStorageEncryptionStatus()
     * @param secureLock KeyguardManager#isDeviceSecure()
     */
    public static Verdict check(JSONObject value, int encryptionStatus, boolean secureLock) {
        boolean require = value.optBoolean("require_encryption", true);
        String unlock = value.optString("startup_unlock", "tpm");
        String note = "tpm".equals(unlock) ? null
                : "startup unlock " + unlock + " does not apply: Android unlocks storage with the screen lock";
        if (!require) {
            return new Verdict("compliant", note);
        }
        switch (encryptionStatus) {
            case ACTIVE:
            case ACTIVE_PER_USER:
                if (secureLock) return new Verdict("compliant", note);
                return new Verdict("failed", "storage is encrypted, but no screen lock protects it; set a PIN, pattern or password");
            case ACTIVE_DEFAULT_KEY:
                return new Verdict("failed", "storage is encrypted with the default key; set a screen lock");
            case ACTIVATING:
                return new Verdict("pending", "encryption is in progress");
            case INACTIVE:
                return new Verdict("failed", "storage is not encrypted");
            case UNSUPPORTED:
            default:
                return new Verdict("failed", "this device does not support storage encryption");
        }
    }
}
