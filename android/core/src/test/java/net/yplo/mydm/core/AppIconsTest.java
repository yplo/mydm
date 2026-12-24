// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

public class AppIconsTest {
    private static final String A = String.join("", Collections.nCopies(32, "0a"));

    @Test
    public void onlyHashesAndEachOnce() {
        assertTrue(AppIcons.isHash(A));
        assertFalse(AppIcons.isHash(A.toUpperCase()));
        assertFalse(AppIcons.isHash("../" + A.substring(3)));
        Set<String> tried = new HashSet<>();
        String answer = "{\"icons_wanted\":[\"" + A + "\",\"x\",7,\"" + A + "\"]}";
        assertEquals(Collections.singletonList(A), AppIcons.wanted(answer, tried));
        assertTrue(AppIcons.wanted(answer, tried).isEmpty());
    }

    @Test
    public void anOlderServerAsksForNothing() {
        for (String s : new String[]{"{\"hashes\":{}}", "", "[]", "{\"icons_wanted\":null}"}) {
            assertTrue(s, AppIcons.wanted(s, new HashSet<>()).isEmpty());
        }
    }
}
