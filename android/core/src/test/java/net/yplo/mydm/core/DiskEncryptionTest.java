// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONObject;

import org.junit.Test;

public class DiskEncryptionTest {
    @Test
    public void encryptedWithScreenLockIsCompliant() {
        DiskEncryption.Verdict v = DiskEncryption.check(new JSONObject("{}"), DiskEncryption.ACTIVE_PER_USER, true);
        assertEquals("compliant", v.state);
        assertNull(v.detail);
    }

    @Test
    public void noScreenLockOrNoEncryptionFails() {
        assertEquals("failed", DiskEncryption.check(new JSONObject("{}"), DiskEncryption.ACTIVE_PER_USER, false).state);
        assertEquals("failed", DiskEncryption.check(new JSONObject("{}"), DiskEncryption.ACTIVE_DEFAULT_KEY, true).state);
        assertEquals("failed", DiskEncryption.check(new JSONObject("{}"), DiskEncryption.INACTIVE, true).state);
        assertEquals("pending", DiskEncryption.check(new JSONObject("{}"), DiskEncryption.ACTIVATING, true).state);
    }

    @Test
    public void startupPinIsNotedNotFailed() {
        DiskEncryption.Verdict v = DiskEncryption.check(new JSONObject("{\"startup_unlock\":\"tpm_pin\"}"),
                DiskEncryption.ACTIVE, true);
        assertEquals("compliant", v.state);
        assertTrue(v.detail.contains("screen lock"));
    }

    @Test
    public void notRequiredIsCompliant() {
        assertEquals("compliant", DiskEncryption.check(new JSONObject("{\"require_encryption\":false}"),
                DiskEncryption.INACTIVE, false).state);
    }
}
