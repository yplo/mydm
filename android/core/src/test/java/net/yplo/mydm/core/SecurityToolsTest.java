// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.util.HashMap;
import java.util.Map;
import org.junit.Test;

public class SecurityToolsTest {
    @Test
    public void catalogIsPackaged() {
        assertEquals("security_tools_catalog@1", SecurityTools.catalog().getString("format"));
    }

    @Test
    public void matchesInstalledSecurityApps() {
        Map<String, String> pkgs = new HashMap<>();
        pkgs.put("com.microsoft.scmx", "1.0.7");
        pkgs.put("com.sophos.smsec", null);
        pkgs.put("org.videolan.vlc", "3.6");
        JSONArray t = SecurityTools.fromPackages(pkgs);
        assertEquals(2, t.length());
        JSONObject d = t.getJSONObject(0);
        assertEquals("microsoft-defender", d.getString("product_key"));
        assertEquals("1.0.7", d.getString("version"));
        assertEquals("antimalware", d.getJSONArray("categories").getString(0));
        // Android doesn't tell other apps whether protection runs: unknown, not "off".
        assertFalse(d.has("running"));
        assertFalse(d.has("enabled"));
        assertEquals("sophos-endpoint", t.getJSONObject(1).getString("product_key"));
        assertFalse(t.getJSONObject(1).has("version"));
    }

    @Test
    public void wildcards() {
        assertTrue(SecurityTools.nameMatches("AVP*", "avp.kes"));
        assertFalse(SecurityTools.nameMatches("Sense", "SenseNdr"));
    }
}
