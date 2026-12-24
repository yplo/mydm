// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.core.ManagementMode.Target;

import org.junit.Test;

public class ManagementModeTest {
    private static Target t(String mode, String scope, String type) {
        return ManagementMode.place(mode, scope, type).target;
    }

    @Test
    public void fullyManagedUsesTheDeviceScopeOnly() {
        String fm = ManagementMode.FULLY_MANAGED;
        assertEquals(Target.DEVICE, t(fm, "device", "android.password"));
        assertEquals(Target.DEVICE, t(fm, "device", "android.kiosk"));
        assertEquals(Target.NOT_ALLOWED, t(fm, "work_profile", "android.password"));
        assertEquals(Target.NOT_ALLOWED, t(fm, "personal", "android.restrictions"));
        assertEquals(Target.NOT_ALLOWED, t(fm, "device", "android.work_profile"));
        assertNotNull(ManagementMode.place(fm, "work_profile", "android.password").reason);
        // Unknown and missing modes are treated as fully managed (devices enrolled before modes).
        assertEquals(Target.DEVICE, t(null, "device", "android.restrictions"));
        assertEquals(Target.DEVICE, t("something_new", "device", "android.restrictions"));
    }

    @Test
    public void deviceScopeMeansTheWorkProfileOnWorkProfileDevices() {
        for (String m : new String[] {ManagementMode.BYOD, ManagementMode.COPE}) {
            assertEquals(Target.PROFILE, t(m, "device", "android.password"));
            assertEquals(Target.PROFILE, t(m, "work_profile", "android.password"));
            assertEquals(Target.PROFILE, t(m, "device", "android.applications"));
            assertEquals(Target.PROFILE, t(m, "device", "android.restrictions"));
            assertEquals(Target.PROFILE, t(m, "work_profile", "android.work_profile"));
            assertEquals(Target.PROFILE, t(m, "device", "mdm.agent_config"));
            // Location: never on a personal phone; a company-owned work profile reports in lost mode only.
            assertEquals(ManagementMode.BYOD.equals(m) ? Target.NOT_ALLOWED : Target.PROFILE, t(m, "device", "mdm.location"));
            assertEquals(Target.NOT_ALLOWED, t(m, "device", "android.kiosk"));
            assertEquals(Target.NOT_ALLOWED, t(m, "device", "android.branding"));
            // Wi-Fi from the work profile: company-owned always, personal phones only when allowed.
            assertEquals(ManagementMode.BYOD.equals(m) ? Target.NOT_ALLOWED : Target.PROFILE, t(m, "device", "android.wifi"));
            assertEquals(Target.PROFILE, ManagementMode.place(m, "work_profile", "android.wifi",
                    new JSONObject().put("allowOnPersonalDevices", true)).target);
            assertEquals(Target.NOT_ALLOWED, ManagementMode.place(m, "personal", "android.wifi",
                    new JSONObject().put("allowOnPersonalDevices", true)).target);
            assertEquals(Target.PARENT, t(m, "personal", "android.password"));
            assertEquals(Target.PARENT, t(m, "personal", "android.screen_lock"));
            assertEquals(Target.NOT_ALLOWED, t(m, "personal", "android.applications"));
            assertEquals(Target.NOT_ALLOWED, t(m, "personal", "android.app_control"));
            assertEquals(Target.NOT_ALLOWED, t(m, "unknown", "android.password"));
        }
    }

    @Test
    public void thePersonalSideOfAPersonalDeviceStaysAlone() {
        String b = ManagementMode.BYOD;
        String c = ManagementMode.COPE;
        assertEquals(Target.NOT_ALLOWED, t(b, "personal", "android.restrictions"));
        assertEquals(Target.PARENT, t(c, "personal", "android.restrictions"));
        assertEquals(Target.NOT_ALLOWED, t(b, "device", "android.system_update"));
        assertEquals(Target.PARENT, t(c, "device", "android.system_update"));
        assertEquals(Target.NOT_ALLOWED, t(b, "device", "android.time"));
        assertEquals(Target.PROFILE, t(c, "device", "android.time"));
        assertEquals(Target.NOT_ALLOWED, t(c, "personal", "android.time"));
        assertEquals(Target.DEVICE, t(ManagementMode.FULLY_MANAGED, "device", "android.time"));
        assertEquals(Target.PARENT, t(c, "personal", "android.system_update"));
        assertEquals(Target.NOT_ALLOWED, t(c, "work_profile", "android.system_update"));
    }

    @Test
    public void commandsPerMode() {
        assertEquals("factory_reset", ManagementMode.command(ManagementMode.FULLY_MANAGED, "wipe"));
        assertEquals("not_allowed", ManagementMode.command(ManagementMode.FULLY_MANAGED, "remove_work_profile"));
        assertEquals("run", ManagementMode.command(ManagementMode.FULLY_MANAGED, "unenroll"));
        // A personal phone is never factory reset.
        assertEquals("remove_profile", ManagementMode.command(ManagementMode.BYOD, "wipe"));
        assertEquals("remove_profile", ManagementMode.command(ManagementMode.BYOD, "unenroll"));
        assertEquals("factory_reset", ManagementMode.command(ManagementMode.COPE, "wipe"));
        assertEquals("remove_profile", ManagementMode.command(ManagementMode.COPE, "remove_work_profile"));
        assertEquals("not_allowed", ManagementMode.command(ManagementMode.COPE, "reboot"));
        assertEquals("not_allowed", ManagementMode.command(ManagementMode.COPE, "reset_password"));
        assertEquals("not_allowed", ManagementMode.command(ManagementMode.BYOD, "reset_password"));
        assertEquals("run", ManagementMode.command(ManagementMode.FULLY_MANAGED, "reset_password"));
        assertEquals("run", ManagementMode.command(ManagementMode.BYOD, "lock"));
    }

    @Test
    public void byodInventoryLeavesOutHardwareIdsAndNetworks() {
        JSONObject s = new JSONObject();
        s.put("hardware", new JSONObject().put("model", "Pixel").put("serial", "ABC").put("imeis", new JSONArray().put("1234")));
        s.put("network", new JSONObject().put("interfaces", new JSONArray()));
        s.put("apps", new JSONArray());
        s.put("games", new JSONObject().put("games", new JSONArray()));
        s.put("downloads", new JSONObject().put("network", new JSONObject().put("roaming", true)).put("held", new JSONArray()));
        JSONObject cope = new JSONObject(s.toString());
        ManagementMode.stripInventory(ManagementMode.BYOD, s);
        assertFalse(s.getJSONObject("hardware").has("serial"));
        assertFalse(s.getJSONObject("hardware").has("imeis"));
        assertEquals("Pixel", s.getJSONObject("hardware").getString("model"));
        assertFalse(s.has("network"));
        assertFalse(s.has("games"));
        assertTrue(s.has("apps"));
        assertFalse(s.getJSONObject("downloads").has("network"));
        assertTrue(s.getJSONObject("downloads").has("held"));
        ManagementMode.stripInventory(ManagementMode.COPE, cope);
        assertTrue(cope.getJSONObject("downloads").has("network"));
        assertTrue(cope.getJSONObject("hardware").has("serial"));
        assertTrue(cope.has("network"));
        assertTrue(cope.has("games"));
        assertNull(ManagementMode.place(ManagementMode.COPE, "device", "android.password").reason);
    }

    @Test
    public void wifiOnFullyManagedPhonesIgnoresTheOptIn() {
        assertEquals(Target.DEVICE, t(ManagementMode.FULLY_MANAGED, "device", "android.wifi"));
        assertEquals(Target.NOT_ALLOWED, ManagementMode.place(ManagementMode.BYOD, "device", "android.wifi",
                new JSONObject().put("allowOnPersonalDevices", false)).target);
    }
}
