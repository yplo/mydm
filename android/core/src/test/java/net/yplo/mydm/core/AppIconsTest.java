// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONObject;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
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

    private static PolicyMerge.Merged merged(String type, JSONObject v) {
        return new PolicyMerge.Merged(new PolicyMerge.Setting(type, "x", new ArrayList<>(), "device", v), "p", 1, 0);
    }

    private static PolicyMerge.Merged app(String pkg, String type, String install, String abis, String icon) {
        JSONObject mdm = new JSONObject("{" + (abis == null ? "" : "\"abis\":" + abis + ",") + "\"icon\":" + icon + "}");
        JSONObject v = new JSONObject().put("packageName", pkg).put("installType", install).put("mdm", mdm);
        return merged(type, v);
    }

    private static Set<String> told(String... pkgs) {
        return new HashSet<>(Arrays.asList(pkgs));
    }

    private static String icon(String sha, long size) {
        return "{\"sha256\":\"" + sha + "\",\"size\":" + size + ",\"media_type\":\"image/png\"}";
    }

    private static String sha(int n) {
        return String.format("%064x", n);
    }

    private static final String[] ARM = {"arm64-v8a"};

    @Test
    public void iconsOfOfferedAppsOnly() {
        List<PolicyMerge.Merged> s = Arrays.asList(
                app("a", "android.applications@1", "AVAILABLE", null, icon(sha(1), 9)),
                app("b", "android.applications@1", "AVAILABLE", "[\"arm64-v8a\"]", icon(sha(2), AppIcons.MAX_OFFERED_BYTES)),
                app("a", "android.applications@1", "AVAILABLE", null, icon(sha(7), 9)), // the same app once
                app("c", "android.applications@1", "AVAILABLE", "[\"x86_64\"]", icon(sha(3), 9)), // can't run here
                app("d", "android.applications@1", "FORCE_INSTALLED", null, icon(sha(4), 9)),
                app("g", "android.applications@1", "BLOCKED", null, icon(sha(8), 9)),
                app("e", "android.applications@2", "AVAILABLE", null, icon(sha(5), 9)),
                app("f", "android.play_app@1", "AVAILABLE", null, icon(sha(6), 9)),
                merged("android.applications@1", new JSONObject().put("installType", "AVAILABLE")));
        // A required app is listed too, before it is installed.
        assertEquals(Arrays.asList("a", "b", "d"), new ArrayList<>(AppIcons.offered(s, ARM, told()).keySet()));
        assertEquals(sha(1), AppIcons.offered(s, ARM, told()).get("a").sha);
        assertEquals(9, AppIcons.offered(s, ARM, told()).get("a").size);
        // One that isn't listed any more: only on the History page, once something happened to it.
        assertEquals(told("a", "b", "d", "g"), AppIcons.offered(s, ARM, told("g")).keySet());
    }

    @Test
    public void iconsOfTheHistoryStay() {
        List<PolicyMerge.Merged> all = Arrays.asList(
                app("a", "android.applications@1", "AVAILABLE", null, icon(sha(1), 9)),
                app("b", "android.applications@1", "AVAILABLE", null, icon(sha(2), 9)),
                app("c", "android.applications@1", "AVAILABLE", null, icon(sha(3), 9)));
        JSONObject book = new JSONObject(AppIcons.book(AppIcons.offered(all, ARM, told())).toString());
        // b and c aren't offered any more, and only b is in the history; a has a new icon.
        List<PolicyMerge.Merged> now = Collections.singletonList(
                app("a", "android.applications@1", "AVAILABLE", null, icon(sha(4), 9)));
        Map<String, AppIcons.Icon> kept = AppIcons.kept(book, AppIcons.offered(now, ARM, told("a", "b")), told("a", "b"));
        assertEquals(told("a", "b"), kept.keySet());
        assertEquals(sha(4), kept.get("a").sha);
        assertEquals(sha(2), kept.get("b").sha);
        assertTrue(AppIcons.kept(book, AppIcons.offered(now, ARM, told()), told()).containsKey("a"));
        // A list that can't be read counts for nothing.
        assertTrue(AppIcons.icons(new JSONObject("{\"x\":1,\"y\":{\"sha256\":\"../z\",\"size\":4}}")).isEmpty());
    }

    @Test
    public void unusableIconsAreLeftOut() {
        for (String bad : new String[]{icon(sha(1), AppIcons.MAX_OFFERED_BYTES + 1), icon(sha(1), 0), icon(sha(1), -1),
                icon("../../etc", 9), icon("", 9), "{\"size\":9}", "\"x\"", "null"}) {
            assertTrue(bad, AppIcons.offered(Collections.singletonList(
                    app("a", "android.applications@1", "AVAILABLE", null, bad)), ARM, told()).isEmpty());
        }
    }

    @Test
    public void iconsStayWithinTheSpaceForThem() {
        List<PolicyMerge.Merged> s = new ArrayList<>();
        for (int i = 0; i < 200; i++) s.add(app("a" + i, "android.applications@1", "AVAILABLE", null, icon(sha(i), AppIcons.MAX_OFFERED_BYTES)));
        assertEquals(128, AppIcons.offered(s, ARM, told()).size());
        // Apps that share a picture need its space once.
        s.clear();
        for (int i = 0; i < 200; i++) s.add(app("a" + i, "android.applications@1", "AVAILABLE", null, icon(sha(1), AppIcons.MAX_OFFERED_BYTES)));
        assertEquals(200, AppIcons.offered(s, ARM, told()).size());
    }

    @Test
    public void picturesAreDecodedNoSmallerThanShown() {
        assertEquals(2, AppIcons.sample(512, 512, 144));
        assertEquals(4, AppIcons.sample(512, 512, 128));
        assertEquals(1, AppIcons.sample(128, 128, 144));
        assertEquals(1, AppIcons.sample(512, 150, 144));
        assertEquals(0, AppIcons.sample(-1, -1, 144)); // not a picture
        assertEquals(0, AppIcons.sample(20000, 20000, 144));
    }
}
