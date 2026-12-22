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

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;

/** Counting without contact agrees with mdm-core, and its lock is lost mode without location. */
public class ContactLossTest {
    @Test
    public void agreesWithRust() throws Exception {
        Path p = Paths.get(System.getProperty("mdm.vectors", "../../schema/test-vectors"), "contact-loss.json");
        JSONArray cases = new JSONObject(new String(Files.readAllBytes(p), StandardCharsets.UTF_8)).getJSONArray("cases");
        assertTrue(cases.length() > 5);
        for (int i = 0; i < cases.length(); i++) {
            JSONObject c = cases.getJSONObject(i);
            JSONObject s = c.getJSONObject("start");
            JSONObject st = ContactLoss.contact(s.getLong("wall"), s.getString("run"), s.getLong("mono"), s.getLong("wall"));
            JSONArray steps = c.getJSONArray("steps");
            for (int j = 0; j < steps.length(); j++) {
                JSONObject x = steps.getJSONObject(j);
                String at = c.getString("name") + ", step " + j;
                String run = x.getString("run");
                long mono = x.getLong("mono"), wall = x.getLong("wall");
                if ("contact".equals(x.getString("op"))) st = ContactLoss.contact(wall, run, mono, wall);
                if ("release".equals(x.getString("op"))) st.put("released", true);
                ContactLoss.Stage stage = ContactLoss.step(st, run, mono, wall, c.getJSONObject("value"));
                assertEquals(at, x.getString("stage"), stage.name().toLowerCase(Locale.ROOT));
                assertEquals(at, x.getLong("counted"), st.getLong("counted_secs"));
            }
        }
    }

    @Test
    public void theLockReportsNoLocation() {
        JSONObject st = new JSONObject();
        assertNull(LostMode.startContactLoss(st, "No contact since June", "+65 6123 4567", 1000));
        assertTrue(LostMode.active(st) && LostMode.contactLoss(st));
        assertFalse(LostMode.reportsLocation(st));
        // An admin's lost mode replaces it, with everything lost mode does.
        assertNull(LostMode.start(st, new JSONObject().put("message", "Lost"), "c1", 2000));
        assertFalse(LostMode.contactLoss(st));
        assertTrue(LostMode.reportsLocation(st));
        LostMode.stop(st, "admin");
        assertFalse(LostMode.reportsLocation(st));
        // A helpdesk number lost mode can't dial is left out, not refused.
        assertNull(LostMode.startContactLoss(st, "No contact", "4357 ext 2", 1000));
        assertNull(LostMode.phone(st));
    }
}
