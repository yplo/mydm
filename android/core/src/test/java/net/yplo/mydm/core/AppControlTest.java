// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONObject;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import org.junit.Test;

/** Mirrors mdm_core::app_control's tests for Android packages. */
public class AppControlTest {
    static final String CERT = "ab".repeat(32);

    static JSONObject setting(String json) {
        return new JSONObject(json);
    }

    static Set<String> certs(String... c) {
        return new HashSet<>(Arrays.asList(c));
    }

    @Test
    public void blockBeatsAllowAndSystemAppsAlwaysRun() {
        JSONObject allow = setting("{\"mode\":\"enforce\",\"list_kind\":\"allow\",\"entries\":["
                + "{\"id\":\"a\",\"name\":\"Mail\",\"action\":\"allow\",\"match\":{\"kind\":\"android_package\",\"package\":\"com.mail\",\"signing_cert_sha256\":\"" + CERT.toUpperCase() + "\"}}]}");
        JSONObject block = setting("{\"mode\":\"audit\",\"list_kind\":\"block\",\"entries\":["
                + "{\"id\":\"b\",\"name\":\"Game\",\"action\":\"block\",\"match\":{\"kind\":\"android_package\",\"package\":\"com.game\"}}]}");
        AppControl.Effective e = AppControl.merge(Arrays.asList(allow, block), 0);
        assertEquals("enforce", e.mode);
        assertTrue(e.allowList);
        assertFalse(AppControl.decide(e, "com.mail", certs(CERT), false, false, false).block);
        assertTrue("another signer isn't the listed app", AppControl.decide(e, "com.mail", certs("cd".repeat(32)), false, false, false).block);
        AppControl.Verdict g = AppControl.decide(e, "com.game", certs(CERT), false, false, false);
        assertTrue(g.block);
        assertEquals("blocked", g.reason);
        assertEquals("not_listed", AppControl.decide(e, "com.other", certs(CERT), false, false, false).reason);
        assertEquals("built_in", AppControl.decide(e, "com.android.settings", certs(), true, false, false).reason);
        assertFalse(AppControl.decide(e, "net.yplo.mydm.agent", certs(), false, true, false).block);
        assertEquals("exception", AppControl.decide(e, "com.other", certs(), false, false, true).reason);
    }

    @Test
    public void unknownModesNeverEnforceAndBlockListsLeaveTheRest() {
        AppControl.Effective e = AppControl.merge(Collections.singletonList(setting("{\"mode\":\"lockdown\",\"list_kind\":\"allow\"}")), 0);
        assertEquals("off", e.mode);
        assertFalse(e.allowList);
        e = AppControl.merge(Collections.singletonList(setting("{\"mode\":\"enforce\",\"list_kind\":\"block\"}")), 0);
        assertEquals("unrestricted", AppControl.decide(e, "com.x", certs(), false, false, false).reason);
    }

    @Test
    public void policyTrainingEndsByItself() {
        JSONObject s = setting("{\"mode\":\"train\",\"training\":{\"duration_days\":7,\"then\":\"audit\",\"started_at\":\"2026-12-01T00:00:00Z\"}}");
        long start = java.time.Instant.parse("2026-12-01T00:00:00Z").toEpochMilli();
        assertEquals("train", AppControl.modeAt(s, start + 86_400_000L));
        assertEquals("audit", AppControl.modeAt(s, start + 8 * 86_400_000L));
        assertEquals(start + 7 * 86_400_000L, AppControl.merge(Collections.singletonList(s), start).trainingUntil);
    }

    @Test
    public void userMessagesAndDurationsMerge() {
        JSONObject a = setting("{\"mode\":\"enforce\",\"notify\":{\"user_style\":[\"dialog\"]},\"request_durations_minutes\":[60]}");
        JSONObject b = setting("{\"mode\":\"audit\",\"exceptions_allowed\":false}");
        AppControl.Effective e = AppControl.merge(Arrays.asList(a, b), 0);
        assertTrue(e.userStyles.contains("dialog") && e.userStyles.contains("notification"));
        assertFalse(e.exceptionsAllowed);
        assertTrue(e.durations.contains(60) && e.durations.contains(10080));
        assertEquals(AppControl.MINUTES_TRAIN_MIN, AppControl.clampTrainMinutes(5));
        assertEquals(0, AppControl.clampTrainMinutes(0));
    }
}
