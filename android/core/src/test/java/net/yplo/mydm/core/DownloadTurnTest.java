// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class DownloadTurnTest {
    private static final long T0 = 1_800_000_000_000L;

    @Test
    public void waitsAtMostSixHours() {
        DownloadTurn a = new DownloadTurn(null, T0);
        assertTrue(a.mayWait("aa", false));
        assertFalse("critical never waits", a.mayWait("bb", true));
        assertEquals(-1, a.retryAfterSecs());
        a.busy("aa", 130);
        assertEquals(130, a.retryAfterSecs());

        // The wait counts from the first answer, not the last.
        DownloadTurn b = new DownloadTurn(a.state(), T0 + 3_600_000);
        assertTrue(b.mayWait("aa", false));
        b.busy("aa", 120);
        DownloadTurn c = new DownloadTurn(b.state(), T0 + DownloadTurn.LONGEST_WAIT_MS);
        assertFalse(c.mayWait("aa", false));
        // Its download failed for another reason: still overdue at the next round.
        DownloadTurn d = new DownloadTurn(c.state(), T0 + DownloadTurn.LONGEST_WAIT_MS + 1);
        assertFalse(d.mayWait("aa", false));
        d.done("aa");
        assertEquals(0, d.state().length());
    }

    @Test
    public void forgetsWhatIsNoLongerWanted() {
        DownloadTurn a = new DownloadTurn(null, T0);
        a.mayWait("aa", false);
        a.busy("aa", 130);
        assertEquals(0, new DownloadTurn(a.state(), T0 + 1).state().length());
    }

    @Test
    public void aClockSetBackDoesNotLengthenTheWait() {
        DownloadTurn a = new DownloadTurn(null, T0);
        a.busy("aa", 130);
        DownloadTurn b = new DownloadTurn(a.state(), T0 - 86_400_000);
        assertTrue(b.mayWait("aa", false));
        b.busy("aa", 130);
        assertFalse(new DownloadTurn(b.state(), T0 - 86_400_000 + DownloadTurn.LONGEST_WAIT_MS).mayWait("aa", false));
    }
}
