// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONObject;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;

/** Same cases as mdm_core::arch's android_abis test. */
public class AbisTest {
    private static final String[] PHONE = {"arm64-v8a", "armeabi-v7a", "armeabi"};
    private static final String[] EMULATOR = {"x86_64", "x86"};

    @Test
    public void apksRunWhereOneOfTheirAbisIsSupported() {
        assertTrue(Abis.runsOn(PHONE, Collections.emptyList()));
        assertTrue(Abis.runsOn(PHONE, Arrays.asList("armeabi-v7a")));
        assertFalse(Abis.runsOn(EMULATOR, Arrays.asList("arm64-v8a")));
        assertTrue(Abis.runsOn(EMULATOR, Arrays.asList("arm64-v8a", "x86_64")));
        assertTrue("unknown ABIs are ignored", Abis.runsOn(EMULATOR, Arrays.asList("mips2077")));
        assertTrue("unknown device", Abis.runsOn(new String[0], Arrays.asList("arm64-v8a")));
    }

    @Test
    public void readsTheSettingAndExplains() {
        JSONObject v = new JSONObject("{\"packageName\":\"a\",\"mdm\":{\"abis\":[\"arm64-v8a\"]}}");
        assertEquals(Arrays.asList("arm64-v8a"), Abis.of(v));
        assertEquals("built for arm64-v8a; this device's processor runs x86_64, x86", Abis.mismatch(EMULATOR, v));
        assertNull(Abis.mismatch(PHONE, v));
        assertNull("older servers send no list", Abis.mismatch(EMULATOR, new JSONObject("{\"mdm\":{}}")));
    }
}
