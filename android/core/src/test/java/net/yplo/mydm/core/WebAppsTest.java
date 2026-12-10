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

public class WebAppsTest {
    private static String sha(char c) {
        return new String(new char[64]).replace('\0', c);
    }

    private static JSONObject icon(char c, int px, String format, String purpose) {
        return new JSONObject().put("sha256", sha(c)).put("size", 1).put("px", px).put("format", format).put("purpose", purpose);
    }

    private static JSONObject value() {
        return new JSONObject().put("title", "Wiki").put("startUrl", "https://wiki.example.org/app/start?x=1|2")
                .put("installType", "AVAILABLE")
                .put("mdm", new JSONObject().put("app_id", "0193A000-0000-7000-8000-000000000001").put("icons", new JSONArray()
                        .put(icon('a', 48, "png", "any")).put(icon('b', 256, "png", "any")).put(icon('c', 128, "png", "any"))
                        .put(icon('d', 256, "ico", "any")).put(icon('e', 512, "png", "maskable"))));
    }

    @Test
    public void readsTheSetting() {
        WebApps.App a = WebApps.of(value());
        assertEquals("0193a000-0000-7000-8000-000000000001", a.id);
        assertEquals("https://wiki.example.org/app/", a.scope);
        assertEquals("auto", a.container);
        assertFalse(a.required);
        assertTrue(a.usable());
        assertFalse(WebApps.of(new JSONObject()).usable());
        assertFalse(WebApps.of(value().put("startUrl", "javascript:alert(1)")).usable());
    }

    @Test
    public void picksTheIcon() {
        WebApps.App a = WebApps.of(value());
        assertEquals(sha('c'), a.icon("any", 96));
        assertEquals(sha('b'), a.icon("any", 1000));
        assertEquals(sha('a'), a.icon("any", 10));
        assertEquals(sha('e'), a.icon("maskable", 192));
        assertNull(WebApps.of(new JSONObject()).icon("any", 48));
        JSONObject bad = new JSONObject().put("mdm", new JSONObject().put("icons", new JSONArray()
                .put(icon('a', 48, "png", "any").put("sha256", "../../config"))));
        assertNull(WebApps.of(bad).icon("any", 48));
    }

    @Test
    public void keepsToTheScope() {
        String s = "https://wiki.example.org/app/";
        assertTrue(WebApps.inScope("https://wiki.example.org/app/page?q=a b#c", s));
        assertTrue(WebApps.inScope("https://WIKI.example.org:443/app/", s));
        assertFalse(WebApps.inScope("https://wiki.example.org/other", s));
        assertFalse(WebApps.inScope("https://wiki.example.org/app/../other", s));
        assertFalse(WebApps.inScope("https://wiki.example.org/app/%2e%2E/other", s));
        assertFalse(WebApps.inScope("http://wiki.example.org/app/", s));
        assertFalse(WebApps.inScope("https://wiki.example.org.evil.test/app/", s));
        assertFalse(WebApps.inScope("https://wiki.example.org@evil.test/app/", s));
        assertFalse(WebApps.inScope("file:///data/app/", s));
        assertFalse(WebApps.inScope(null, s));
        assertFalse(WebApps.inScope("https://wiki.example.org/app/", ""));
    }
}
