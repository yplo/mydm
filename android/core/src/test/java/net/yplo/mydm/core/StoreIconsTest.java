// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** The same cases as mdm_core::store_icons' Rust tests. */
public class StoreIconsTest {
    @Test
    public void categoriesMapToKinds() {
        assertEquals("office", StoreIcons.kindFor("Office"));
        assertEquals("development", StoreIcons.kindFor("development"));
        assertEquals("development", StoreIcons.kindFor("Developer Tools"));
        assertEquals("media", StoreIcons.kindFor("Video"));
        assertEquals("utilities", StoreIcons.kindFor("it_admin"));
        assertEquals("games", StoreIcons.kindFor("Games"));
        assertEquals("health", StoreIcons.kindFor("Health & Fitness"));
        assertEquals("travel", StoreIcons.kindFor("Maps & Navigation"));
        assertEquals("books", StoreIcons.kindFor("Books & Reference"));
        assertEquals("education", StoreIcons.kindFor("Education"));
        assertEquals("ai", StoreIcons.kindFor("AI & machine learning"));
        assertEquals("ai", StoreIcons.kindFor("Local AI"));
        assertEquals("ai", StoreIcons.kindFor("LLM tools"));
        assertEquals("apps", StoreIcons.kindFor("First aid"));
        assertEquals("travel", StoreIcons.kindFor("Air travel"));
        assertEquals("file_transfer", StoreIcons.kindFor("File transfer"));
        assertEquals("cloud_storage", StoreIcons.kindFor("cloud_storage"));
        assertEquals("remote_control", StoreIcons.kindFor("Remote Desktop tools"));
        assertEquals("internet", StoreIcons.kindFor("Cloud"));
        assertEquals("apps", StoreIcons.kindFor("Smart home"));
        assertEquals("apps", StoreIcons.kindFor(""));
        assertEquals("apps", StoreIcons.kindFor(null));
    }

    /** The same examples as the Rust twin (schema/app-icons/checks.json). */
    @Test
    public void wellKnownAppsGetAFittingIcon() throws Exception {
        java.nio.file.Path file = java.nio.file.Paths.get(System.getProperty("mdm.vectors"), "..", "app-icons", "checks.json");
        String text = new String(java.nio.file.Files.readAllBytes(file), java.nio.charset.StandardCharsets.UTF_8);
        com.github.openjson.JSONArray checks = new com.github.openjson.JSONArray(text);
        for (int i = 0; i < checks.length(); i++) {
            com.github.openjson.JSONObject c = checks.getJSONObject(i);
            String category = c.isNull("category") ? null : c.getString("category");
            assertEquals(c.toString(), c.getString("kind"), StoreIcons.kindForApp(c.getString("name"), category));
        }
    }

    @Test
    public void anExactPictureKnowsItsCategory() {
        assertEquals("communication", StoreIcons.categoryBehind("mail", null));
        assertEquals("communication", StoreIcons.categoryBehind("mail", "Something of our own"));
        assertEquals("business", StoreIcons.categoryBehind("mail", "Business"));
        assertEquals(null, StoreIcons.categoryBehind("office", "Office"));
        for (String usual : StoreIcons.EXACT.values()) {
            assertTrue(usual, java.util.Arrays.asList(StoreIcons.KINDS).contains(usual));
        }
    }

    @Test
    public void autoIsMaterialOnAndroid() {
        assertEquals("material", StoreIcons.resolve("auto"));
        assertEquals("material", StoreIcons.resolve(null));
        assertEquals("material", StoreIcons.resolve("something_newer"));
        assertEquals("ios", StoreIcons.resolve("ios"));
        assertEquals("metro", StoreIcons.resolve("metro"));
    }
}
