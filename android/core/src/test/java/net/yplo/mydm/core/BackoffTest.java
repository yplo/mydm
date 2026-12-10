// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/** Backoff and busy answers agree with mdm-core on schema/test-vectors/backoff.json. */
public class BackoffTest {
    private static JSONObject vectors() throws Exception {
        Path p = Paths.get(System.getProperty("mdm.vectors", "../../schema/test-vectors"), "backoff.json");
        return new JSONObject(new String(Files.readAllBytes(p), StandardCharsets.UTF_8));
    }

    @Test
    public void agreesWithRust() throws Exception {
        JSONObject v = vectors();
        JSONArray delays = v.getJSONArray("delays");
        assertTrue(delays.length() > 50);
        for (int i = 0; i < delays.length(); i++) {
            JSONObject c = delays.getJSONObject(i);
            assertEquals("delay " + i, c.getLong("delay"),
                    Backoff.delay(c.getLong("start"), c.getLong("cap"), c.getInt("failures"), c.getDouble("unit")));
        }
        JSONArray busy = v.getJSONArray("busy");
        for (int i = 0; i < busy.length(); i++) {
            JSONObject c = busy.getJSONObject(i);
            assertEquals("busy " + i, c.getLong("wait"),
                    Backoff.afterBusy(c.getLong("retry_after"), c.getLong("backoff"), c.getDouble("unit")));
        }
    }

    @Test
    public void readsRetryAfter() {
        assertEquals(120, Backoff.parseRetryAfter(" 120 "));
        assertEquals(-1, Backoff.parseRetryAfter("Wed, 21 Oct 2026 07:28:00 GMT"));
        assertEquals(-1, Backoff.parseRetryAfter(null));
    }
}
