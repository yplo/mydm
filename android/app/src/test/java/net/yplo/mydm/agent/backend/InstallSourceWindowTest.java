// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** When the work profile's block on other sources is put back although no answer came. */
public class InstallSourceWindowTest {
    @Test
    public void the_block_comes_back_after_the_time_limit_or_a_restart() {
        long since = 1_000_000;
        assertFalse(InstallSourceWindow.stale(since, since));
        assertFalse(InstallSourceWindow.stale(since, since + InstallSourceWindow.MAX_MS - 1));
        assertTrue(InstallSourceWindow.stale(since, since + InstallSourceWindow.MAX_MS));
        assertTrue("the phone restarted", InstallSourceWindow.stale(since, 5_000));
    }
}
