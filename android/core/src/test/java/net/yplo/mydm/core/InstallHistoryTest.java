// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONObject;

import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import org.junit.Test;

public class InstallHistoryTest {
    private static final Instant T0 = Instant.parse("2026-12-25T08:00:00Z");
    private final JSONObject book = new JSONObject();

    private static Instant at(int hours) {
        return T0.plus(Duration.ofHours(hours));
    }

    private boolean look(int hours, String name, long code, String version) {
        return InstallHistory.look(book, Collections.singletonList(new InstallHistory.App("org.example.notes", name, false, code, version)), at(hours));
    }

    private List<InstallHistory.Entry> list() {
        return InstallHistory.list(book, "", true, at(100));
    }

    @Test
    public void installUpdateAndRemoval() {
        assertTrue(look(0, "Notes", -1, null));
        assertTrue(list().isEmpty());
        assertTrue(look(1, "Notes", 10, "1.0"));
        assertFalse("nothing changed", look(2, "Notes", 10, "1.0"));
        look(3, "Notes", 20, "2.0");
        look(4, "org.example.notes", -1, null); // no label without the app
        List<InstallHistory.Entry> l = list();
        assertEquals(3, l.size());
        assertEquals("removed", l.get(0).action);
        assertEquals("Notes", l.get(0).name);
        assertEquals("2.0", l.get(0).versions());
        assertEquals("updated", l.get(1).action);
        assertEquals("1.0 → 2.0", l.get(1).versions());
        assertEquals("installed", l.get(2).action);
        assertEquals(at(1), l.get(2).at);
    }

    @Test
    public void whatWasThereBeforeIsNoEntry() {
        look(0, "Notes", 10, "1.0");
        assertTrue(list().isEmpty());
        // The policy drops the app and names it again later: Android left it installed.
        InstallHistory.look(book, Collections.emptyList(), at(1));
        look(2, "Notes", 30, "3.0");
        assertTrue(list().isEmpty());
    }

    @Test
    public void aRequiredAppFailsOnceAndAChosenOneEachTime() {
        for (int i = 0; i < 3; i++) InstallHistory.failed(book, "org.example.vpn", "VPN", "7", "no space\nleft", false, at(i));
        assertEquals(1, list().size());
        assertEquals("no space left", list().get(0).detail);
        assertTrue(list().get(0).required);
        InstallHistory.failed(book, "org.example.vpn", "VPN", "8", null, false, at(4));
        assertEquals(2, list().size());
        assertNull(list().get(0).detail);
        for (int i = 5; i < 7; i++) InstallHistory.failed(book, "org.example.notes", null, null, "x", true, at(i));
        assertEquals(4, list().size());
        assertEquals("org.example.notes", list().get(0).name);
        assertEquals("", list().get(0).versions());
        assertEquals("only what people chose", 2, InstallHistory.list(book, "", false, at(100)).size());
    }

    @Test
    public void aRequiredAppThatFailedSaysSoUntilItIsThere() {
        assertNull(InstallHistory.lastFailure(book, "org.example.notes", 10));
        look(0, "Notes", -1, null);
        InstallHistory.failed(book, "org.example.notes", "Notes", "10", "the server is busy", false, at(1));
        InstallHistory.failed(book, "org.example.notes", "Notes", "10", "INSTALL_FAILED_INSUFFICIENT_STORAGE", false, at(2));
        assertEquals("one entry", 1, list().size());
        assertEquals("the last try's reason", "INSTALL_FAILED_INSUFFICIENT_STORAGE", InstallHistory.lastFailure(book, "org.example.notes", 10).detail);
        assertNull("another version was never tried", InstallHistory.lastFailure(book, "org.example.notes", 11));
        look(3, "Notes", 10, "1.0");
        assertNull("it is there now", InstallHistory.lastFailure(book, "org.example.notes", 10));
    }

    @Test
    public void aYearIsKeptAndSearched() {
        look(0, "Notes", -1, null);
        look(1, "Notes", 10, "1.0");
        look(24 * 200, "Notes", 20, "2.0");
        Instant later = at(24 * 366);
        assertEquals(1, InstallHistory.list(book, null, true, later).size());
        assertEquals(1, InstallHistory.list(book, " notes 2.0", true, later).size());
        assertEquals(0, InstallHistory.list(book, "calendar", true, later).size());
        look(24 * 366, "Notes", 20, "2.0");
        assertEquals("the older one is gone from the file", 1, book.getJSONArray("entries").length());
    }

    @Test
    public void theFileStaysSmall() {
        look(0, "Notes", 1, "1");
        for (int i = 2; i < InstallHistory.MAX_ENTRIES + 50; i++) look(0, "Notes", i, String.valueOf(i));
        assertEquals(InstallHistory.MAX_ENTRIES, book.getJSONArray("entries").length());
        assertEquals(String.valueOf(InstallHistory.MAX_ENTRIES + 49), list().get(0).version);
    }
}
