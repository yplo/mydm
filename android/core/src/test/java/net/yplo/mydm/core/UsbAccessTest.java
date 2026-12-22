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

import java.util.Arrays;
import java.util.List;

/** android.usb@1: what is applied where, by management mode, Android version and hardware. */
public class UsbAccessTest {
    private static final String FM = ManagementMode.FULLY_MANAGED;
    private static final String BYOD = ManagementMode.BYOD;
    private static final String COPE = ManagementMode.COPE;

    private static JSONObject v(String access, boolean monitor) {
        JSONObject o = new JSONObject();
        if (access != null) o.put("usbDataAccess", access);
        o.put("monitor", monitor);
        return o;
    }

    @Test
    public void droppedOrAllowedDoesNothing() {
        UsbAccess.Plan p = UsbAccess.plan(null, FM, 35, true);
        assertTrue(p.restrictions.isEmpty());
        assertFalse(p.signalingOff || p.monitor);
        assertNull(p.unsupported);
        p = UsbAccess.plan(v(null, false), FM, 35, true);
        assertTrue(p.restrictions.isEmpty());
        assertFalse(p.signalingOff);
        p = UsbAccess.plan(v(UsbAccess.ALLOW, true), COPE, 35, true);
        assertTrue(p.monitor);
        assertTrue(p.restrictions.isEmpty());
    }

    @Test
    public void fileTransferIsARestrictionEverywhere() {
        for (String m : new String[]{FM, COPE, BYOD}) {
            UsbAccess.Plan p = UsbAccess.plan(v(UsbAccess.NO_FILES, false), m, 26, false);
            assertEquals(List.of("usbFileTransferDisabled"), p.restrictions);
            assertFalse(p.signalingOff);
            assertNull(p.unsupported);
        }
    }

    @Test
    public void dataOffWhereAndroidAndTheHardwareCan() {
        for (String m : new String[]{FM, COPE}) {
            UsbAccess.Plan p = UsbAccess.plan(v(UsbAccess.NO_DATA, false), m, 31, true);
            assertTrue(p.signalingOff);
            assertTrue(p.restrictions.isEmpty());
            assertNull(p.unsupported);
        }
    }

    @Test
    public void elsewhereFileTransferAndStorageInstead() {
        UsbAccess.Plan old = UsbAccess.plan(v(UsbAccess.NO_DATA, false), FM, 30, true);
        assertFalse(old.signalingOff);
        assertEquals(Arrays.asList("usbFileTransferDisabled", "mountPhysicalMediaDisabled"), old.restrictions);
        assertTrue(old.unsupported.contains("Android 12"));
        UsbAccess.Plan hw = UsbAccess.plan(v(UsbAccess.NO_DATA, false), COPE, 35, false);
        assertFalse(hw.signalingOff);
        assertTrue(hw.unsupported.contains("hardware"));
        assertEquals(2, hw.restrictions.size());
    }

    @Test
    public void personalPhonesKeepTheirUsb() {
        UsbAccess.Plan p = UsbAccess.plan(v(UsbAccess.NO_DATA, true), BYOD, 35, true);
        assertFalse(p.signalingOff);
        assertFalse("nothing plugged into a personal phone is reported", p.monitor);
        assertEquals(List.of("usbFileTransferDisabled"), p.restrictions);
        assertTrue(p.unsupported.contains("personal"));
    }

    @Test
    public void unknownValuesAllow() {
        UsbAccess.Plan p = UsbAccess.plan(v("SOMETHING_NEWER", false), FM, 35, true);
        assertTrue(p.restrictions.isEmpty());
        assertFalse(p.signalingOff);
    }

    @Test
    public void sectionIsInAStableOrder() {
        JSONObject a = new JSONObject().put("vendor_id", "0781").put("product_id", "5583");
        JSONObject b = new JSONObject().put("vendor_id", "046d").put("product_id", "c52b");
        JSONObject one = UsbAccess.section(true, List.of("mtp", "adb"), new JSONArray().put(a).put(b), new JSONArray(), "on");
        JSONObject two = UsbAccess.section(true, List.of("adb", "mtp"), new JSONArray().put(b).put(a), new JSONArray(), "on");
        assertEquals(new String(Jcs.canonicalize(one)), new String(Jcs.canonicalize(two)));
        assertEquals("adb", one.getJSONArray("functions").getString(0));
    }

    @Test
    public void personalPhonesSendNoUsbSection() {
        JSONObject s = new JSONObject().put(UsbAccess.SECTION, new JSONObject()).put("apps", new JSONArray());
        ManagementMode.stripInventory(BYOD, s);
        assertFalse(s.has(UsbAccess.SECTION));
        JSONObject c = new JSONObject().put(UsbAccess.SECTION, new JSONObject());
        ManagementMode.stripInventory(COPE, c);
        assertTrue(c.has(UsbAccess.SECTION));
    }
}
