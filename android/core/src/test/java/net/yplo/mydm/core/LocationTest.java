// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.junit.Test;

import java.time.Instant;

/** Location reports and lost mode (contract §42): the setting, the queue, the report JSON, the lost-mode states. */
public class LocationTest {
    private static final long MIN = 60_000L;
    private static final long H = 60 * MIN;
    private static final long T0 = 1_765_000_000_000L;

    @Test
    public void settingDefaultsAndLimits() {
        assertNull(Location.Setting.from(null));
        assertNull(Location.Setting.from(new JSONObject().put("enabled", false)));
        Location.Setting s = Location.Setting.from(new JSONObject().put("enabled", true));
        assertEquals(15, s.intervalMinutes);
        assertEquals(100, s.minDistanceM);
        assertTrue(s.reportOnShutdown);
        assertEquals(5, s.lastGaspBatteryPercent);
        assertTrue(s.gps && s.network && s.wifi);
        assertTrue(s.showIndicator);
        Location.Setting c = Location.Setting.from(new JSONObject("{\"enabled\":true,\"interval_minutes\":1,\"min_distance_m\":99999,"
                + "\"last_gasp_battery_percent\":90,\"sources\":[\"wifi\"],\"report_on_shutdown\":false}"));
        assertEquals(5, c.intervalMinutes);
        assertEquals(10000, c.minDistanceM);
        assertEquals(50, c.lastGaspBatteryPercent);
        assertFalse(c.gps || c.network);
        assertTrue(c.wifi);
        assertFalse(c.reportOnShutdown);
    }

    @Test
    public void reportJson() {
        JSONObject r = Location.report(Instant.ofEpochMilli(T0), "scheduled")
                .position(1.3521, 103.8198, 12.5, null, "gps")
                .wifi("AA:BB:CC:DD:EE:FF", "\"Warehouse\"", new JSONArray().put("11:22:33:44:55:66"))
                .battery(40)
                .json();
        assertEquals("scheduled", r.getString("trigger"));
        assertEquals(Instant.ofEpochMilli(T0).toString(), r.getString("at"));
        assertEquals(1.3521, r.getDouble("lat"), 0);
        assertFalse(r.has("altitude_m"));
        assertEquals("aa:bb:cc:dd:ee:ff", r.getJSONObject("wifi").getString("bssid"));
        assertEquals("Warehouse", r.getJSONObject("wifi").getString("ssid")); // Android's quotes removed
        assertEquals(40, r.getInt("battery_percent"));
        // Wi-Fi only is a valid report; an unknown trigger is refused.
        JSONObject w = Location.report(Instant.ofEpochMilli(T0), "boot").wifi("aa:bb:cc:dd:ee:ff", null, null).json();
        assertFalse(w.has("lat"));
        try {
            Location.report(Instant.ofEpochMilli(T0), "whenever");
            throw new AssertionError("unknown trigger accepted");
        } catch (IllegalArgumentException expected) {
            // ok
        }
        assertEquals("cmd-1", Location.report(Instant.ofEpochMilli(T0), "command").command("cmd-1").json().getString("command_id"));
    }

    @Test
    public void queueKeepsTheNewest2000AndSendsOldestFirstInBatches() {
        JSONObject q = new JSONObject();
        for (int i = 0; i < 2100; i++) {
            Location.enqueue(q, Location.report(Instant.ofEpochMilli(T0 + i * MIN), "scheduled").json());
        }
        assertEquals(2000, Location.queued(q));
        JSONArray b = Location.batch(q);
        assertEquals(500, b.length());
        assertEquals(Instant.ofEpochMilli(T0 + 100 * MIN).toString(), b.getJSONObject(0).getString("at"));
        Location.sent(q, 500);
        assertEquals(1500, Location.queued(q));
        assertEquals(Instant.ofEpochMilli(T0 + 600 * MIN).toString(), Location.batch(q).getJSONObject(0).getString("at"));
        Location.sent(q, 5000);
        assertEquals(0, Location.queued(q));
        assertEquals(0, Location.batch(q).length());
    }

    @Test
    public void dueOnScheduleOrAfterMovement() {
        Location.Setting s = Location.Setting.from(new JSONObject("{\"enabled\":true,\"interval_minutes\":15,\"min_distance_m\":100}"));
        JSONObject st = new JSONObject();
        assertEquals("scheduled", Location.due(s, st, T0, 1.0, 103.0)); // never reported
        Location.reported(st, T0, 1.0, 103.0);
        assertNull(Location.due(s, st, T0 + 5 * MIN, 1.0, 103.0));
        // About 111 m north: movement.
        assertEquals("movement", Location.due(s, st, T0 + 5 * MIN, 1.001, 103.0));
        assertNull(Location.due(s, st, T0 + 5 * MIN, 1.0005, 103.0));
        assertEquals("scheduled", Location.due(s, st, T0 + 15 * MIN, 1.0, 103.0));
        // No fix now: only the schedule counts.
        assertNull(Location.due(s, st, T0 + 5 * MIN, Double.NaN, Double.NaN));
        // min_distance 0: movement reports off.
        Location.Setting still = Location.Setting.from(new JSONObject("{\"enabled\":true,\"min_distance_m\":0}"));
        assertNull(Location.due(still, st, T0 + 5 * MIN, 2.0, 104.0));
        assertTrue(Location.distanceM(1.0, 103.0, 1.001, 103.0) > 100);
    }

    @Test
    public void lostModeStartsChecksAndSurvivesReboot() {
        JSONObject st = new JSONObject();
        assertFalse(LostMode.active(st));
        assertEquals("message", LostMode.start(st, new JSONObject(), "c1", T0));
        assertEquals("message", LostMode.start(st, new JSONObject().put("message", new String(new char[201]).replace('\0', 'x')), "c1", T0));
        assertEquals("phone", LostMode.start(st, new JSONObject().put("message", "Lost").put("phone", "call me"), "c1", T0));
        assertEquals("wipe_after_hours", LostMode.start(st, new JSONObject().put("message", "Lost").put("wipe_after_hours", 721), "c1", T0));
        assertFalse(LostMode.active(st));
        assertNull(LostMode.start(st, new JSONObject().put("message", "Please return").put("phone", "+65 6123 4567")
                .put("play_sound", true).put("wipe_after_hours", 2), "c1", T0));
        assertTrue(LostMode.active(st));
        // A reboot: the state is read back from its file.
        JSONObject again = new JSONObject(st.toString());
        assertTrue(LostMode.active(again));
        assertEquals("Please return", LostMode.message(again));
        assertEquals("+65 6123 4567", LostMode.phone(again));
        assertTrue(LostMode.playSound(again));
        assertEquals(2 * MIN, LostMode.REPORT_EVERY_MS);
    }

    @Test
    public void commandsWhileLost() {
        JSONObject st = new JSONObject();
        assertTrue(LostMode.runsNow(st, "lock"));
        LostMode.start(st, new JSONObject().put("message", "Lost"), "c1", T0);
        for (String ok : new String[]{"stop_lost_mode", "wipe", "locate", "message", "start_lost_mode", "sync"}) {
            assertTrue(ok, LostMode.runsNow(st, ok));
        }
        for (String waits : new String[]{"lock", "reboot", "unenroll", "reset_password", "remove_work_profile"}) {
            assertFalse(waits, LostMode.runsNow(st, waits));
        }
    }

    @Test
    public void waitingCommandsRunAfterStop() {
        JSONObject st = new JSONObject();
        assertFalse(LostMode.hold(st, new JSONObject().put("command_id", "a").put("type", "lock")));
        LostMode.start(st, new JSONObject().put("message", "Lost"), "c1", T0);
        for (int i = 0; i < 60; i++) {
            assertTrue(LostMode.hold(st, new JSONObject().put("command_id", "w" + i).put("type", "reboot")));
        }
        assertTrue(LostMode.hold(st, new JSONObject().put("command_id", "w59").put("type", "reboot"))); // already held
        JSONObject was = LostMode.stop(st, "admin");
        JSONArray w = was.getJSONArray("waiting");
        assertEquals(LostMode.MAX_WAITING, w.length()); // the newest are kept
        assertEquals("w" + (60 - LostMode.MAX_WAITING), w.getJSONObject(0).getString("command_id"));
    }

    @Test
    public void stopAndOfflineExitRestore() {
        JSONObject st = new JSONObject();
        assertNull(LostMode.stop(st, "admin"));
        LostMode.start(st, new JSONObject().put("message", "Lost"), "c1", T0);
        LostMode.remember(st, "kiosk_was_on", true);
        JSONObject was = LostMode.stop(st, "offline_code");
        assertNotNull(was);
        assertTrue(was.getBoolean("kiosk_was_on"));
        assertEquals("offline_code", was.getString("ended_by"));
        assertFalse(LostMode.active(st));
        // A second start replaces the text but keeps the first start time (the wipe deadline).
        LostMode.start(st, new JSONObject().put("message", "One").put("wipe_after_hours", 1), "c2", T0);
        LostMode.start(st, new JSONObject().put("message", "Two").put("wipe_after_hours", 1), "c3", T0 + 30 * MIN);
        assertEquals("Two", LostMode.message(st));
        assertFalse(LostMode.wipeDue(st, T0 + 59 * MIN));
        assertTrue(LostMode.wipeDue(st, T0 + H));
    }

    @Test
    public void wipeDeadlineByTrustedTime() {
        JSONObject st = new JSONObject();
        LostMode.start(st, new JSONObject().put("message", "Lost").put("wipe_after_hours", 24), "c1", T0);
        LostMode.observe(st, T0 + 23 * H);
        // A clock moved back doesn't push the wipe out.
        assertFalse(LostMode.wipeDue(st, T0 - 100 * H));
        LostMode.observe(st, T0 + 24 * H);
        assertTrue(LostMode.wipeDue(st, T0 - 100 * H));
        // Never without wipe_after_hours.
        JSONObject never = new JSONObject();
        LostMode.start(never, new JSONObject().put("message", "Lost"), "c1", T0);
        assertFalse(LostMode.wipeDue(never, T0 + 1000 * H));
    }

    @Test
    public void sameNetworkIsNoChange() {
        JSONObject st = new JSONObject();
        assertTrue(Location.networkChanged(st, 101));
        Location.networkReported(st, 101);
        // Android calls a new listener at once for the network that is already there.
        assertFalse(Location.networkChanged(st, 101));
        assertFalse(Location.networkChanged(st, 0)); // none: nothing to report from
        assertTrue(Location.networkChanged(st, 102));
    }

    @Test
    public void lateAlarmIsNotPutOff() {
        long every = 2 * MIN;
        assertFalse(Location.alarmStands(new JSONObject(), 100 * MIN, every));
        JSONObject st = new JSONObject().put("alarm_at", 100 * MIN);
        assertTrue(Location.alarmStands(st, 99 * MIN, every));
        assertTrue(Location.alarmStands(st, 101 * MIN, every)); // due, not delivered yet
        assertFalse(Location.alarmStands(st, 102 * MIN, every)); // lost: set a new one
        assertFalse(Location.alarmStands(st, 10 * MIN, every)); // another boot, or a longer interval before
    }
}
