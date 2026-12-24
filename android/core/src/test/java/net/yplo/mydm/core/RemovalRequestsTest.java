// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONObject;

import org.junit.Test;

import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;

/** Removal requests: who may ask when, and the notice before an approved unenroll. */
public class RemovalRequestsTest {
    private static final long NOW = Instant.parse("2026-12-15T10:00:00Z").toEpochMilli();

    private static JSONObject state(String rules, String answer) {
        JSONObject s = new JSONObject();
        if (rules != null) s.put("rules", new JSONObject(rules));
        if (answer != null) s.put("answer", new JSONObject(answer));
        return s;
    }

    private static JSONObject command(String id, long secs) {
        return new JSONObject().put("command_id", id).put("params", new JSONObject().put("notice_secs", secs));
    }

    @Test
    public void asksOnlyWhereThePolicyAndTheServerAllowIt() {
        assertFalse(RemovalRequests.canRequest(state(null, "{\"allowed\":false}"), NOW));
        assertFalse(RemovalRequests.canRequest(state("{\"allow\":false}", "{}"), NOW));
        // An older server never answered.
        assertFalse(RemovalRequests.canRequest(state("{}", null), NOW));
        assertTrue(RemovalRequests.refreshDue(state("{}", null)));
        assertFalse(RemovalRequests.refreshDue(state(null, null)));
        assertTrue(RemovalRequests.canRequest(state("{}", "{\"allowed\":true}"), NOW));
    }

    @Test
    public void oneRequestAtATimeAndAWaitAfterADecline() {
        JSONObject pending = state("{}", "{\"allowed\":true,\"request\":{\"state\":\"pending\"}}");
        assertFalse(RemovalRequests.canRequest(pending, NOW));
        assertTrue(RemovalRequests.refreshDue(pending));
        JSONObject declined = state("{}",
                "{\"request\":{\"state\":\"declined\"},\"ask_again_at\":\"2026-12-15T11:00:00Z\"}");
        assertFalse(RemovalRequests.canRequest(declined, NOW));
        assertFalse(RemovalRequests.refreshDue(declined));
        assertTrue(RemovalRequests.canRequest(declined, NOW + 3600_000L));
    }

    @Test
    public void theNoticeRunsOnceAndSurvivesARestart() {
        JSONObject s = new JSONObject();
        JSONObject c = command("a", 300);
        assertEquals(300, RemovalRequests.hold(s, c, "1", 1_000));
        assertEquals(200, RemovalRequests.hold(s, c, "1", 101_000));
        // After a restart it goes on with what was left.
        assertEquals(200, RemovalRequests.hold(s, c, "2", 5_000));
        assertEquals(0, RemovalRequests.hold(s, c, "2", 205_000));
        // Over stays over.
        assertEquals(0, RemovalRequests.hold(s, c, "3", 0));
    }

    @Test
    public void noNoticeWithoutOneAndNeverLongerThanAnHour() {
        assertEquals(0, RemovalRequests.hold(new JSONObject(), command("a", 0), "1", 0));
        assertEquals(0, RemovalRequests.hold(new JSONObject(), new JSONObject().put("command_id", "a"), "1", 0));
        assertEquals(3600, RemovalRequests.hold(new JSONObject(), command("a", 999_999), "1", 0));
    }

    @Test
    public void takingTheApprovalBackEndsTheNotice() {
        JSONObject s = new JSONObject();
        RemovalRequests.hold(s, command("a", 300), "1", 0);
        RemovalRequests.settle(s, Arrays.asList("b", "a"));
        assertTrue(RemovalRequests.leavingSecs(s, "1", 0) > 0);
        RemovalRequests.settle(s, Collections.<String>emptyList());
        assertEquals(0, RemovalRequests.leavingSecs(s, "1", 0));
    }
}
