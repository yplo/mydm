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

import java.util.List;

/** The kiosk home screen's decisions (docs/design/android-kiosk-launcher3.md). */
public class KioskHomeTest {
    private static final String SELF = "net.yplo.mydm.agent";

    private static JSONObject config(String... apps) {
        return new JSONObject().put("title", "Front desk").put("apps", new JSONArray(java.util.Arrays.asList(apps)));
    }

    @Test
    public void onlyTheListedAppsShowInTheirOrder() {
        JSONObject c = config("com.b", SELF, "com.a", "com.b", "");
        assertEquals(List.of("com.b", "com.a"), KioskHome.apps(c, SELF));
        assertTrue(KioskHome.allowed(c, "com.a", SELF));
        assertFalse(KioskHome.allowed(c, "com.c", SELF));
        assertFalse("the agent is never listed", KioskHome.allowed(c, SELF, SELF));
    }

    @Test
    public void noConfigurationShowsNothing() {
        assertFalse(KioskHome.allowed(null, "com.a", SELF));
        assertFalse(KioskHome.allowed(new JSONObject(), "com.a", SELF));
        assertEquals(List.of(), KioskHome.apps(null, SELF));
    }

    @Test
    public void iconsFillRowsThenPagesBelowTheTitleBar() {
        List<KioskHome.Cell> p = KioskHome.place(11, 4, 3, 1);
        assertEquals("0:0,1", p.get(0).toString());
        assertEquals("0:3,1", p.get(3).toString());
        assertEquals("0:0,2", p.get(4).toString());
        assertEquals("1:0,0", p.get(8).toString());
        assertEquals("1:2,0", p.get(10).toString());
        assertEquals(0, KioskHome.place(5, 0, 5, 1).size());
        // A title bar as tall as the page pushes every icon to the second page.
        assertEquals("1:0,0", KioskHome.place(1, 4, 1, 1).get(0).toString());
    }

    @Test
    public void threeCrashesInTenMinutesFallBack() {
        JSONObject r = KioskHome.crashed(null, "7", 1_000);
        r = KioskHome.crashed(r, "7", 2_000);
        assertFalse(KioskHome.fallBack(r));
        assertTrue(KioskHome.fallBack(KioskHome.crashed(r, "7", 3_000)));
    }

    @Test
    public void oldCrashesAndOtherBootsDoNotCount() {
        JSONObject r = KioskHome.crashed(null, "7", 0);
        r = KioskHome.crashed(r, "7", 60_000);
        assertFalse("the first crash is out of the window",
                KioskHome.fallBack(KioskHome.crashed(r, "7", KioskHome.CRASH_WINDOW_MS + 1)));
        assertFalse("a restart starts again", KioskHome.fallBack(KioskHome.crashed(r, "8", 70_000)));
        assertFalse("times ahead of now are dropped",
                KioskHome.fallBack(KioskHome.crashed(KioskHome.crashed(null, "7", 900_000), "7", 5_000)));
    }

    @Test
    public void crashesAreTracedToTheHomeScreen() {
        RuntimeException home = new RuntimeException("x");
        home.setStackTrace(new StackTraceElement[] {new StackTraceElement("com.android.launcher3.Workspace", "a", "f", 1)});
        RuntimeException agent = new RuntimeException("y");
        agent.setStackTrace(new StackTraceElement[] {new StackTraceElement("net.yplo.mydm.agent.sync.SyncEngine", "a", "f", 1)});
        assertTrue(KioskHome.fromHome(home));
        assertFalse(KioskHome.fromHome(agent));
        assertTrue("a cause counts", KioskHome.fromHome(new RuntimeException(home)));
    }
}
