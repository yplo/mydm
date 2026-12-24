// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import net.yplo.mydm.core.KioskInstalls.Phase;

import org.junit.Test;

import java.util.Set;

/** The kiosk's install bar (docs/design/android-kiosk-launcher3.md, "Build spec: kiosk home screen options"). */
public class KioskInstallsTest {
    @Test
    public void runningInstallsComeFirstAndEndsGoAfterTenSeconds() {
        KioskInstalls k = new KioskInstalls();
        assertNull(k.shown(0));
        k.put("a", "Notes", Phase.DOWNLOADING, 40, 0);
        k.put("b", "Mail", Phase.WAITING, -1, 0);
        assertEquals("a", k.shown(1).pkg);
        assertEquals(40, k.shown(1).percent);
        assertEquals(-1, k.next(1));
        k.put("a", "Notes", Phase.INSTALLING, -1, 2);
        assertEquals(Set.of("a"), k.installing());
        k.put("a", "Notes", Phase.DONE, -1, 1_000);
        assertEquals(Phase.DONE, k.shown(1_001).phase);
        assertEquals(9_000, k.next(2_000));
        assertEquals("then what waits", "b", k.shown(11_000).pkg);
        assertEquals(Set.of(), k.installing());
    }

    @Test
    public void whatNoLongerWaitsGoesWithTheRound() {
        KioskInstalls k = new KioskInstalls();
        k.put("a", "Notes", Phase.WAITING, -1, 0);
        k.put("b", "Mail", Phase.WAITING, -1, 0);
        k.roundStarts();
        assertEquals("still there during the round", "a", k.shown(1).pkg);
        k.put("b", "Mail", Phase.WAITING, -1, 1);
        k.roundEnds();
        assertEquals("b", k.shown(2).pkg);
        k.remove("b");
        assertNull(k.shown(2));
    }

    @Test
    public void theLastEndIsShown() {
        KioskInstalls k = new KioskInstalls();
        k.put("a", "Notes", Phase.DONE, -1, 0);
        k.put("b", "Mail", Phase.DONE, -1, 5);
        assertEquals("b", k.shown(6).pkg);
        k.put("c", "Maps", Phase.FAILED, -1, 1);
        assertEquals("a failure before a success", "c", k.shown(6).pkg);
    }
}
