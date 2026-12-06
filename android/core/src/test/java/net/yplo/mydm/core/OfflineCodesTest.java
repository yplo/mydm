// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.junit.Test;

import java.security.SecureRandom;

/** Break-glass codes and clock-free countdowns (docs/contracts/v1.md §27). */
public class OfflineCodesTest {
    @Test
    public void breakglassVectors() throws Exception {
        JSONObject v = VectorsTest.load("breakglass.json");
        JSONArray cases = v.getJSONArray("cases");
        for (int i = 0; i < cases.length(); i++) {
            JSONObject c = cases.getJSONObject(i);
            assertEquals(c.getString("normalised"), Unlock.breakglassNormalise(c.getString("typed")));
            assertEquals(c.getString("hash"), Unlock.breakglassHash(c.getString("device_id"), c.getString("action"), c.getString("normalised")));
            assertTrue(Unlock.breakglassVerify(c.getString("hash"), c.getString("device_id"), c.getString("action"), c.getString("typed")));
            assertFalse(Unlock.breakglassVerify(c.getString("hash"), "other", c.getString("action"), c.getString("typed")));
        }
        JSONArray bad = v.getJSONArray("invalid");
        for (int i = 0; i < bad.length(); i++) assertNull(Unlock.breakglassNormalise(bad.getString(i)));
        String fresh = Unlock.breakglassNew(new SecureRandom());
        assertEquals(fresh, Unlock.breakglassNormalise(fresh));
    }

    @Test
    public void countdownsIgnoreTheClock() {
        JSONObject c = OfflineTimer.start(60_000, "7", 1_000);
        assertEquals(60_000, OfflineTimer.left(c, "7", 1_000, false));
        assertEquals(30_000, OfflineTimer.left(c, "7", 31_000, false));
        assertEquals(0, OfflineTimer.left(c, "7", 100_000, false));
        // Another boot: a lockout carries on from what was saved, a pause ends.
        JSONObject saved = OfflineTimer.anchor(c, "7", 21_000, false);
        assertEquals(40_000, OfflineTimer.left(saved, "8", 5, false));
        assertEquals(0, OfflineTimer.left(saved, "8", 5, true));
        // Counted from when the new boot first looks.
        JSONObject again = OfflineTimer.anchor(saved, "8", 500, false);
        assertEquals(20_000, OfflineTimer.left(again, "8", 20_500, false));
        assertEquals(0, OfflineTimer.left(null, "8", 0, false));
    }
}
