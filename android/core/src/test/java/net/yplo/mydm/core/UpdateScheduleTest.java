// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;

/** Business hours and activity holds agree with mdm-core on schema/test-vectors/update-schedule.json. */
public class UpdateScheduleTest {
    private static JSONObject vectors() throws Exception {
        Path p = Paths.get(System.getProperty("mdm.vectors", "../../schema/test-vectors"), "update-schedule.json");
        return new JSONObject(new String(Files.readAllBytes(p), StandardCharsets.UTF_8));
    }

    @Test
    public void agreesWithTheRustDecision() throws Exception {
        JSONArray cases = vectors().getJSONArray("cases");
        assertTrue(cases.length() > 10);
        for (int i = 0; i < cases.length(); i++) {
            JSONObject c = cases.getJSONObject(i);
            UpdateSchedule s = c.isNull("setting") ? null : UpdateSchedule.from(c.getJSONObject("setting"));
            Long since = c.isNull("since") ? null : Instant.parse(c.getString("since")).toEpochMilli();
            JSONObject d = UpdateSchedule.decide(s, c.getString("kind"), c.getBoolean("security"), since,
                    Instant.parse(c.getString("now")).toEpochMilli(), c.getInt("local_minute"),
                    UpdateSchedule.Activity.from(c.getJSONObject("activity")));
            assertEquals("case " + i, c.getJSONObject("expected").toString(), sorted(d).toString());
        }
    }

    /** openjson keeps insertion order; the vectors are sorted by key. */
    private static JSONObject sorted(JSONObject o) {
        JSONObject out = new JSONObject();
        java.util.List<String> keys = new java.util.ArrayList<>();
        o.keys().forEachRemaining(keys::add);
        java.util.Collections.sort(keys);
        for (String k : keys) out.put(k, o.get(k));
        return out;
    }

    @Test
    public void holdsRememberThenForget() {
        UpdateSchedule s = UpdateSchedule.from(new JSONObject("{\"business_hours\":[{\"days\":[\"mon\"],\"start\":\"08:00\",\"end\":\"18:00\"}]}"));
        JSONObject holds = new JSONObject();
        long now = Instant.parse("2026-12-07T01:30:00Z").toEpochMilli();
        UpdateSchedule.Activity a = new UpdateSchedule.Activity();
        JSONObject d = UpdateSchedule.check(holds, s, "app", "x:2", false, now, 9 * 60 + 30, a);
        assertFalse(UpdateSchedule.goes(d));
        assertEquals(now, holds.getJSONObject("app:x:2").getLong("since"));
        assertTrue(UpdateSchedule.detail(d).startsWith("held: business hours (ends in 8 h 30 min;"));
        d = UpdateSchedule.check(holds, s, "app", "x:2", false, now + 73 * 3600_000L, 9 * 60 + 30, a);
        assertEquals("deadline", d.getString("decision"));
        assertEquals(0, holds.length());
    }
}
