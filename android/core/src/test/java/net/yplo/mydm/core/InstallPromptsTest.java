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
import java.nio.file.Paths;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.TreeMap;

/** Asking before updates and restarts agrees with mdm-core on schema/test-vectors/install-prompts.json. */
public class InstallPromptsTest {
    private static final long NOW = Instant.parse("2026-12-21T10:00:00Z").toEpochMilli();
    private static final long HOUR = 3600_000L;

    /** The vectors write times as text, the agent keeps milliseconds. */
    private static JSONObject state(JSONObject v) {
        JSONObject st = new JSONObject(v.toString());
        for (String k : new String[]{"first", "snoozed_at", "until", "countdown_at"}) {
            if (st.has(k)) st.put(k, Instant.parse(st.getString(k)).toEpochMilli());
        }
        return st;
    }

    private static Map<String, String> flat(JSONObject o) {
        Map<String, String> m = new TreeMap<>();
        o.keys().forEachRemaining(k -> m.put(k, String.valueOf(o.get(k))));
        return m;
    }

    @Test
    public void agreesWithTheRustDecision() throws Exception {
        JSONArray cases = new JSONObject(new String(Files.readAllBytes(Paths.get(
                System.getProperty("mdm.vectors", "../../schema/test-vectors"), "install-prompts.json")), StandardCharsets.UTF_8)).getJSONArray("cases");
        assertTrue(cases.length() > 20);
        for (int i = 0; i < cases.length(); i++) {
            JSONObject c = cases.getJSONObject(i);
            InstallPrompts p = InstallPrompts.from(c.getJSONObject("setting"));
            JSONObject st = state(c.getJSONObject("state"));
            String before = st.toString();
            long now = Instant.parse(c.getString("now")).toEpochMilli();
            JSONObject d = p.decide(c.getString("kind"), c.getString("item"), st, now, InstallPrompts.Facts.from(c.getJSONObject("facts")));
            assertEquals(c.getString("name"), flat(c.getJSONObject("expected")), flat(d));
            assertEquals(c.getString("name"), InstallPrompts.goes(d), p.detail(d) == null);
            JSONArray later = new JSONArray();
            p.later(st, now, c.getInt("minute_of_day")).forEach((k, v) ->
                    later.put(new JSONObject().put("later", k).put("until", Instant.ofEpochMilli(v).toString())));
            assertEquals(c.getString("name"), c.getJSONArray("later").toString(), later.toString());
            assertEquals("deciding changes nothing", before, st.toString());
        }
    }

    @Test
    public void aNewItemAfterNowIsAskedAboutAnew() {
        InstallPrompts p = InstallPrompts.from(new JSONObject());
        InstallPrompts.Facts busy = new InstallPrompts.Facts();
        busy.inUse = true;
        JSONObject st = new JSONObject();
        assertTrue(InstallPrompts.asked(st, NOW - 60 * HOUR));
        assertFalse(InstallPrompts.asked(st, NOW));
        InstallPrompts.snooze(st, NOW - 2 * HOUR, NOW - HOUR);
        assertEquals(2, p.decide("app", "app:a:2", st, NOW, busy).getInt("snoozes_left"));
        InstallPrompts.accept(st, Collections.singletonList("app:a:2"));
        InstallPrompts.retain(st, Arrays.asList("app:a:2", "app:b:3"));
        assertTrue(InstallPrompts.pastSchedule(st, "app:a:2"));
        assertFalse(InstallPrompts.pastSchedule(st, "app:b:3"));
        JSONObject d = p.decide("app", "app:b:3", st, NOW, busy);
        assertEquals(InstallPrompts.ASK, d.getString("decision"));
        assertEquals(3, d.getInt("snoozes_left"));
        assertEquals("2026-12-24T10:00:00Z", d.getString("deadline"));
        InstallPrompts.asked(st, NOW);
        InstallPrompts.retain(st, Collections.singletonList("app:b:3"));
        assertFalse(st.has("accepted"));
        assertTrue(st.has("first"));
        InstallPrompts.retain(st, Collections.emptyList());
        assertEquals("{}", st.toString());
    }
}
