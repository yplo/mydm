// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;

/** Same cases as {@code mdm_core::device_address}'s test. */
public class DeviceAddressTest {
    @Test
    public void onlyTheFixedLabelFallsBack() {
        assertEquals("mdm.example.org", DeviceAddress.dnsFallback("mydm-device.mdm.example.org"));
        assertEquals("mdm.example.org", DeviceAddress.dnsFallback("MyDM-Device.mdm.example.org."));
        for (String h : new String[]{"mdm.example.org", "mdm-device.example.org", "x.mydm-device.example.org",
                "mydm-device.org", "mydm-device", "mydm-device..org", "192.0.2.1", "", null}) {
            assertNull(h, DeviceAddress.dnsFallback(h));
        }
    }

    @Test
    public void peopleSeeTheNameThatResolves() {
        assertEquals("mdm.example.org", DeviceAddress.shown("mydm-device.mdm.example.org"));
        assertEquals("mdm-device.example.org", DeviceAddress.shown("mdm-device.example.org"));
        assertNull(DeviceAddress.shown(null));
    }
}
