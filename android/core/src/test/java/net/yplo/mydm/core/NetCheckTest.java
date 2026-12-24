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

/** The same cases as {@code mdm_core::netcheck}'s tests. */
public class NetCheckTest {
    @Test
    public void defaultsRunEveryStep() {
        NetCheck c = NetCheck.from(null);
        for (String s : NetCheck.LADDER) assertTrue(s, c.mayRun(s, NetCheck.AUTOMATIC));
        assertEquals(120, c.maxRelaxMinutes);
        NetCheck off = NetCheck.from(new JSONObject()
                .put("steps", new JSONObject().put("firewall", false))
                .put("offline_code_steps", new JSONArray().put("firewall")));
        assertFalse(off.mayRun("firewall", NetCheck.AUTOMATIC));
        assertTrue(off.mayRun("firewall", NetCheck.OFFLINE_CODE));
        assertFalse(off.mayRun("proxy", NetCheck.OFFLINE_CODE));
        NetCheck disabled = NetCheck.from(new JSONObject().put("enabled", false));
        assertFalse(disabled.mayRun("reapply", NetCheck.AUTOMATIC));
        assertTrue(disabled.mayRun("reapply", NetCheck.PERSON));
    }

    @Test
    public void dueAfterTheWaitAndNotTooOften() {
        NetCheck c = NetCheck.from(null);
        assertTrue(c.automaticDue(10_000, 10_000L - 3600, null));
        assertFalse(c.automaticDue(10_000, 10_000L - 60, null));
        assertFalse(c.automaticDue(10_000, 0L, 10_000L - 60));
    }

    @Test
    public void stepsForSettings() {
        assertEquals("firewall", NetCheck.stepFor("desktop.firewall@1", "x"));
        assertEquals("firewall", NetCheck.stepFor("windows.group_policy@1", "untrusted-firewall"));
        assertEquals("network_hardening", NetCheck.stepFor("windows.group_policy@1", "untrusted-network"));
        assertEquals("network_hardening", NetCheck.stepFor("linux.sysctl@1", "untrusted-kernel-network"));
        assertEquals("routes_vpn", NetCheck.stepFor("android.wifi@1", "office"));
        assertNull(NetCheck.stepFor("mdm.server_access@1", "mydm-connection-android"));
        assertNull(NetCheck.stepFor("desktop.password@1", "untrusted-passwords"));
    }
}
