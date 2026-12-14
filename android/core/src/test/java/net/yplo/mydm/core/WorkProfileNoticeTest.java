// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.security.SecureRandom;

public class WorkProfileNoticeTest {
    @Test
    public void workOffIsSentOnceAndOnOnlyAfterOff() {
        assertEquals("work_off", WorkProfileNotice.decide(true, true, true, null));
        assertNull(WorkProfileNotice.decide(true, true, true, "work_off"));
        assertEquals("work_on", WorkProfileNotice.decide(true, true, false, "work_off"));
        assertNull(WorkProfileNotice.decide(true, true, false, "work_on"));
        assertNull(WorkProfileNotice.decide(true, true, false, null));
    }

    @Test
    public void removedOnlyAfterTheProfileWasSeen() {
        assertEquals("removed", WorkProfileNotice.decide(true, false, false, null));
        assertEquals("removed", WorkProfileNotice.decide(true, false, true, "work_off"));
        assertNull(WorkProfileNotice.decide(false, false, false, null));
    }

    @Test
    public void keysLookLikeTheServers() {
        SecureRandom r = new SecureRandom();
        String k = WorkProfileNotice.newKey(r);
        assertTrue(k.matches("mdmwpn_[0-9a-f]{64}"));
        assertNotEquals(k, WorkProfileNotice.newKey(r));
    }
}
