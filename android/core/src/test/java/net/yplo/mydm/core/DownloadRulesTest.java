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

/** {@code mdm.download_rules@1} (contract §45): the decision table, the user pause and its limits. */
public class DownloadRulesTest {
    private static final long H = 3600_000L;
    private static final long D = 24 * H;
    private static final long MB = 1024L * 1024;
    private static final long T0 = 1_765_000_000_000L;

    private static DownloadRules rules(String json) {
        return DownloadRules.from(new JSONObject(json));
    }

    private static DownloadRules.Network net(boolean roaming, boolean metered) {
        return new DownloadRules.Network(roaming, metered);
    }

    @Test
    public void withoutTheSettingEverythingGoes() {
        assertNull(DownloadRules.from(null));
        assertEquals(DownloadRules.GO, DownloadRules.decide(null, net(true, true), new JSONObject(), T0, false, 900 * MB));
    }

    @Test
    public void defaultsPauseRoamingAndLimitMetered() {
        DownloadRules r = rules("{}");
        assertEquals("pause", r.roaming);
        assertEquals("limit", r.metered);
        assertEquals(50, r.meteredLimitMb);
        assertTrue(r.criticalOverridesPause);
        assertFalse(r.userPauseAllowed);
        JSONObject none = new JSONObject();
        assertEquals(DownloadRules.GO, DownloadRules.decide(r, net(false, false), none, T0, false, 900 * MB));
        assertEquals(DownloadRules.HELD_ROAMING, DownloadRules.decide(r, net(true, false), none, T0, false, MB));
        assertEquals(DownloadRules.GO, DownloadRules.decide(r, net(false, true), none, T0, false, 50 * MB));
        assertEquals(DownloadRules.HELD_METERED, DownloadRules.decide(r, net(false, true), none, T0, false, 50 * MB + 1));
        // Size not known: treated as over the limit on a metered network.
        assertEquals(DownloadRules.HELD_METERED, DownloadRules.decide(r, net(false, true), none, T0, false, -1));
        assertEquals(DownloadRules.GO, DownloadRules.decide(r, net(false, false), none, T0, false, -1));
    }

    @Test
    public void decisionTable() {
        DownloadRules allow = rules("{\"roaming\":\"allow\",\"metered\":\"allow\"}");
        DownloadRules pause = rules("{\"roaming\":\"pause\",\"metered\":\"pause\",\"critical_overrides_pause\":false}");
        JSONObject none = new JSONObject();
        assertEquals(DownloadRules.GO, DownloadRules.decide(allow, net(true, true), none, T0, false, 900 * MB));
        assertEquals(DownloadRules.HELD_METERED, DownloadRules.decide(pause, net(false, true), none, T0, false, 1));
        // Roaming is named first when both hold it back.
        assertEquals(DownloadRules.HELD_ROAMING, DownloadRules.decide(pause, net(true, true), none, T0, false, 1));
        // Critical without the override waits like the rest.
        assertEquals(DownloadRules.HELD_ROAMING, DownloadRules.decide(pause, net(true, true), none, T0, true, 1));
        // Critical with the override (the default) goes on roaming and metered.
        DownloadRules strict = rules("{\"roaming\":\"pause\",\"metered\":\"pause\"}");
        assertEquals(DownloadRules.GO, DownloadRules.decide(strict, net(true, true), none, T0, true, 900 * MB));
    }

    @Test
    public void userPauseHoldsEverythingButCritical() {
        DownloadRules r = rules("{\"roaming\":\"allow\",\"metered\":\"allow\",\"user_pause\":{\"allowed\":true,\"max_days\":3}}");
        JSONObject st = new JSONObject();
        assertNull(DownloadRules.cannotPause(r, st, T0, false));
        long until = DownloadRules.startPause(r, st, 7 * D, T0);
        assertEquals(T0 + 3 * D, until); // capped by max_days
        assertTrue(DownloadRules.pausedUntil(st, T0 + H) > 0);
        assertEquals(DownloadRules.HELD_USER_PAUSE, DownloadRules.decide(r, net(false, false), st, T0 + H, false, 1));
        assertEquals(DownloadRules.GO, DownloadRules.decide(r, net(false, false), st, T0 + H, true, 1));
        // Resume ends it at once.
        assertTrue(DownloadRules.resume(st));
        assertEquals(DownloadRules.GO, DownloadRules.decide(r, net(false, false), st, T0 + H, false, 1));
        assertFalse(DownloadRules.resume(st));
    }

    @Test
    public void pauseEndsByTrustedTime() {
        DownloadRules r = rules("{\"user_pause\":{\"allowed\":true}}");
        JSONObject st = new JSONObject();
        long until = DownloadRules.startPause(r, st, D, T0);
        // A clock moved back doesn't extend the pause: the latest time seen counts.
        DownloadRules.observe(st, T0 + 20 * H);
        assertTrue(DownloadRules.pausedUntil(st, T0 + 20 * H) > 0);
        assertTrue(DownloadRules.pausedUntil(st, T0 - 5 * D) > 0);
        DownloadRules.observe(st, T0 + 23 * H);
        // Moved forward past the end: it is over, and stays over when the clock goes back.
        assertEquals("expired", DownloadRules.expire(st, until + 1));
        assertEquals(0, DownloadRules.pausedUntil(st, T0 + H));
        assertNull(DownloadRules.expire(st, until + 2));
    }

    @Test
    public void reminderAnHourBeforeThePauseEnds() {
        DownloadRules r = rules("{\"user_pause\":{\"allowed\":true}}");
        JSONObject st = new JSONObject();
        assertEquals(0, DownloadRules.reminderAt(r, st, T0));
        assertFalse(DownloadRules.reminderDue(r, st, T0));
        long until = DownloadRules.startPause(r, st, D, T0);
        assertEquals(until - H, DownloadRules.reminderAt(r, st, T0));
        assertFalse(DownloadRules.reminderDue(r, st, until - H - 1));
        assertTrue(DownloadRules.reminderDue(r, st, until - H));
        assertTrue(DownloadRules.reminderDue(r, st, until - 1));
        // Shown once per pause.
        DownloadRules.reminded(st);
        assertFalse(DownloadRules.reminderDue(r, st, until - 1));
        assertEquals(0, DownloadRules.reminderAt(r, st, until - 1));
        // Over: nothing to remind of.
        DownloadRules.expire(st, until);
        assertFalse(DownloadRules.reminderDue(r, st, until + 1));
        // A new pause gets its own reminder.
        long next = DownloadRules.startPause(r, st, 3 * D, until + H);
        assertEquals(next - H, DownloadRules.reminderAt(r, st, until + H));
        assertTrue(DownloadRules.reminderDue(r, st, next - 30 * 60_000L));
    }

    @Test
    public void noReminderForAnHourPauseOrAfterResume() {
        DownloadRules r = rules("{\"user_pause\":{\"allowed\":true}}");
        JSONObject st = new JSONObject();
        // The person chose an hour a moment ago: no reminder right away.
        DownloadRules.startPause(r, st, H, T0);
        assertEquals(0, DownloadRules.reminderAt(r, st, T0));
        assertFalse(DownloadRules.reminderDue(r, st, T0 + 30 * 60_000L));
        assertTrue(DownloadRules.resume(st));
        DownloadRules.startPause(r, st, D, T0 + 2 * H);
        assertTrue(DownloadRules.resume(st));
        assertEquals(0, DownloadRules.reminderAt(r, st, T0 + 2 * H));
        assertFalse(DownloadRules.reminderDue(r, st, T0 + 2 * H + D - 1));
        // Nothing to mark without a pause.
        DownloadRules.reminded(st);
        assertFalse(st.has("reminded"));
    }

    @Test
    public void reminderFollowsTheTrustedTime() {
        DownloadRules r = rules("{\"user_pause\":{\"allowed\":true}}");
        JSONObject st = new JSONObject();
        long until = DownloadRules.startPause(r, st, D, T0);
        // The clock went back after the reminder time was seen: still due, by the latest time seen.
        DownloadRules.observe(st, until - 30 * 60_000L);
        assertTrue(DownloadRules.reminderDue(r, st, T0 + H));
        // A clock moved past the end: the pause is over, no reminder.
        JSONObject late = new JSONObject();
        long u2 = DownloadRules.startPause(r, late, D, T0);
        assertFalse(DownloadRules.reminderDue(r, late, u2 + H));
    }

    @Test
    public void reminderOnlyWhileThePauseHoldsSomethingBack() {
        DownloadRules r = rules("{\"user_pause\":{\"allowed\":true}}");
        JSONObject st = new JSONObject();
        long until = DownloadRules.startPause(r, st, D, T0);
        // The setting dropped: everything goes, so there is nothing to resume.
        assertEquals(DownloadRules.GO, DownloadRules.decide(null, net(false, false), st, until - H, false, 1));
        assertEquals(0, DownloadRules.reminderAt(null, st, until - H));
        assertFalse(DownloadRules.reminderDue(null, st, until - 1));
        // Pausing turned off: the running pause still holds downloads until its end, so it is reminded.
        DownloadRules off = rules("{\"user_pause\":{\"allowed\":false}}");
        assertEquals(DownloadRules.HELD_USER_PAUSE, DownloadRules.decide(off, net(false, false), st, until - H, false, 1));
        assertTrue(DownloadRules.reminderDue(off, st, until - H));
    }

    @Test
    public void askingForTheReminderNeverMovesTheSeenTime() {
        DownloadRules r = rules("{\"user_pause\":{\"allowed\":true}}");
        JSONObject st = new JSONObject();
        long until = DownloadRules.startPause(r, st, D, T0);
        long seen = st.optLong("seen");
        // A fast clock at the alarm: due, but the pause isn't cut short by it.
        assertFalse(DownloadRules.reminderDue(r, st, until + 5 * D));
        DownloadRules.reminderAt(r, st, until - H);
        DownloadRules.reminderDue(r, st, until - H);
        assertEquals(seen, st.optLong("seen"));
        assertTrue(DownloadRules.pausedUntil(st, T0 + H) > 0);
    }

    @Test
    public void pauseLimits() {
        DownloadRules off = rules("{\"user_pause\":{\"allowed\":false}}");
        assertEquals("not_allowed", DownloadRules.cannotPause(off, new JSONObject(), T0, false));
        assertEquals("not_allowed", DownloadRules.cannotPause(null, new JSONObject(), T0, false));
        DownloadRules r = rules("{\"user_pause\":{\"allowed\":true,\"per_month\":2,\"in_kiosk\":false}}");
        JSONObject st = new JSONObject();
        assertEquals("kiosk", DownloadRules.cannotPause(r, st, T0, true));
        DownloadRules.startPause(r, st, H, T0);
        DownloadRules.resume(st);
        DownloadRules.startPause(r, st, H, T0 + D);
        DownloadRules.resume(st);
        assertEquals("monthly_limit", DownloadRules.cannotPause(r, st, T0 + 2 * D, false));
        // A rolling 30 days: the first pause no longer counts after it.
        assertNull(DownloadRules.cannotPause(r, st, T0 + 30 * D + 1, false));
        DownloadRules unlimited = rules("{\"user_pause\":{\"allowed\":true,\"per_month\":0,\"in_kiosk\":true}}");
        JSONObject u = new JSONObject();
        for (int i = 0; i < 40; i++) {
            assertNull(DownloadRules.cannotPause(unlimited, u, T0 + i * H, true));
            DownloadRules.startPause(unlimited, u, H, T0 + i * H);
            DownloadRules.resume(u);
        }
        // Already paused: no second pause.
        DownloadRules.startPause(unlimited, u, H, T0 + 50 * H);
        assertEquals("paused", DownloadRules.cannotPause(unlimited, u, T0 + 50 * H, false));
    }

    @Test
    public void outOfRangeValuesAreClamped() {
        DownloadRules r = rules("{\"metered_limit_mb\":0,\"user_pause\":{\"allowed\":true,\"max_days\":30,\"per_month\":99}}");
        assertEquals(1, r.meteredLimitMb);
        assertEquals(7, r.maxDays);
        assertEquals(31, r.perMonth);
        assertEquals("pause", rules("{\"roaming\":\"sometimes\"}").roaming);
        assertEquals("limit", rules("{\"metered\":\"sometimes\"}").metered);
    }

    @Test
    public void theKioskOffersThePauseOnlyWithInKiosk() {
        DownloadRules no = rules("{\"user_pause\":{\"allowed\":true,\"in_kiosk\":false}}");
        DownloadRules yes = rules("{\"user_pause\":{\"allowed\":true,\"in_kiosk\":true}}");
        JSONObject st = new JSONObject();
        assertNull(DownloadRules.pauseControl(null, st, T0, false));
        assertEquals(DownloadRules.CONTROL_PAUSE, DownloadRules.pauseControl(no, st, T0, false));
        assertNull(DownloadRules.pauseControl(no, st, T0, true));
        assertEquals(DownloadRules.CONTROL_PAUSE, DownloadRules.pauseControl(yes, st, T0, true));
        // A running pause can always be ended, in a kiosk too.
        DownloadRules.startPause(no, st, D, T0);
        assertEquals(DownloadRules.CONTROL_RESUME, DownloadRules.pauseControl(no, st, T0 + H, true));
        DownloadRules.resume(st);
        // The month's pauses used up: said so, never offered.
        DownloadRules once = rules("{\"user_pause\":{\"allowed\":true,\"per_month\":1,\"in_kiosk\":true}}");
        assertEquals(DownloadRules.CONTROL_LIMIT, DownloadRules.pauseControl(once, st, T0 + 2 * H, true));
        assertNull(DownloadRules.pauseControl(rules("{\"user_pause\":{\"allowed\":false}}"), new JSONObject(), T0, false));
    }

    @Test
    public void aSuspendedKioskIsNoKiosk() {
        assertFalse(DownloadRules.kioskActive(null));
        assertTrue(DownloadRules.kioskActive(new JSONObject("{\"mode\":\"multi_app\"}")));
        assertFalse(DownloadRules.kioskActive(new JSONObject("{\"mode\":\"multi_app\",\"suspended\":true}")));
    }

    @Test
    public void theReminderOpensOnlyWhatTheKioskShows() {
        DownloadRules no = rules("{\"user_pause\":{\"allowed\":true,\"in_kiosk\":false}}");
        DownloadRules yes = rules("{\"user_pause\":{\"allowed\":true,\"in_kiosk\":true}}");
        assertEquals(DownloadRules.OPEN_STATUS, DownloadRules.reminderOpens(no, false, false, false));
        assertEquals(DownloadRules.OPEN_STORE, DownloadRules.reminderOpens(yes, true, true, true));
        assertEquals(DownloadRules.OPEN_STATUS, DownloadRules.reminderOpens(yes, true, false, true));
        assertEquals(DownloadRules.OPEN_STATUS, DownloadRules.reminderOpens(no, true, true, true));
        assertEquals(DownloadRules.OPEN_NOTHING, DownloadRules.reminderOpens(no, true, true, false));
        assertEquals(DownloadRules.OPEN_NOTHING, DownloadRules.reminderOpens(yes, true, false, false));
        // The setting gone while a pause runs: the kiosk's buttons still decide.
        assertEquals(DownloadRules.OPEN_NOTHING, DownloadRules.reminderOpens(null, true, true, false));
    }

    @Test
    public void theKioskHomeDecidesWhichButtonsThereAre() {
        DownloadRules yes = rules("{\"user_pause\":{\"allowed\":true,\"in_kiosk\":true}}");
        DownloadRules no = rules("{\"user_pause\":{\"allowed\":true,\"in_kiosk\":false}}");
        JSONObject ui = new JSONObject();
        JSONObject fork = new JSONObject("{\"mode\":\"multi_app\",\"home\":\"fork\"}");
        JSONObject basic = new JSONObject("{\"mode\":\"multi_app\",\"home\":\"basic\"}");
        JSONObject single = new JSONObject("{\"mode\":\"single_app\",\"home\":\"basic\"}");
        assertEquals(DownloadRules.OPEN_STATUS, DownloadRules.reminderOpens(no, null, ui));
        assertEquals(DownloadRules.OPEN_STATUS, DownloadRules.reminderOpens(no, new JSONObject("{\"suspended\":true}"), ui));
        assertEquals(DownloadRules.OPEN_STORE, DownloadRules.reminderOpens(yes, fork, ui));
        assertEquals(DownloadRules.OPEN_STATUS, DownloadRules.reminderOpens(no, fork, ui));
        assertEquals(DownloadRules.OPEN_STATUS, DownloadRules.reminderOpens(yes, fork, new JSONObject("{\"show_app_store\":false}")));
        assertEquals(DownloadRules.OPEN_NOTHING, DownloadRules.reminderOpens(no, fork, new JSONObject("{\"show_settings\":\"off\"}")));
        // The basic grid has an App store button and no Device settings.
        assertEquals(DownloadRules.OPEN_STORE, DownloadRules.reminderOpens(yes, basic, ui));
        assertEquals(DownloadRules.OPEN_NOTHING, DownloadRules.reminderOpens(no, basic, ui));
        // One app on screen and no buttons: the reminder only tells.
        assertEquals(DownloadRules.OPEN_NOTHING, DownloadRules.reminderOpens(yes, single, ui));
    }
}
