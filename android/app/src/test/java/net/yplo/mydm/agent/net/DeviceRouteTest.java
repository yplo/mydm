// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.net;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.concurrent.TimeUnit;
import org.junit.Test;

/** How long {@link DeviceRoute} remembers a device address without a DNS record. */
public class DeviceRouteTest {
    private static final long HOUR = TimeUnit.MINUTES.toNanos(60);

    @Test
    public void aMissingRecordIsRememberedForTheSetTime() {
        long seen = 1_000_000L;
        assertFalse(DeviceRoute.stillMissing(null, seen, HOUR));
        assertTrue(DeviceRoute.stillMissing(seen, seen + HOUR - 1, HOUR));
        assertFalse(DeviceRoute.stillMissing(seen, seen + HOUR, HOUR));
        assertFalse(DeviceRoute.stillMissing(seen, seen, 0));
    }
}
