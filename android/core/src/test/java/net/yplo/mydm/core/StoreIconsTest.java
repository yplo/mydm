// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;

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
        assertEquals("apps", StoreIcons.kindFor("Smart home"));
        assertEquals("apps", StoreIcons.kindFor(""));
        assertEquals("apps", StoreIcons.kindFor(null));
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
