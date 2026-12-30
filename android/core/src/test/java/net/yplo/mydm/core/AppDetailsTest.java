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

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.junit.Test;

public class AppDetailsTest {
    private static Set<String> ids(String... s) {
        return new LinkedHashSet<>(Arrays.asList(s));
    }

    private static JSONObject app(String id, String text) {
        return new JSONObject().put("app_id", id).put("hash", "h-" + id).put("description", text);
    }

    private static JSONObject answer(JSONObject... apps) {
        return new JSONObject().put("apps", new JSONArray(Arrays.asList(apps)));
    }

    @Test
    public void asksForNewAppsAtOnceAndForOldOnesSeldom() {
        JSONObject none = new JSONObject();
        assertFalse(AppDetails.due(none, ids(), 1000));
        assertTrue(AppDetails.due(none, ids("a"), 1000));
        JSONObject held = AppDetails.held(none, ids("a"), Collections.singletonList(answer(app("a", "A"))), 1000);
        assertFalse(AppDetails.due(held, ids("a"), 2000));
        assertTrue(AppDetails.due(held, ids("a", "b"), 2000));
        assertTrue(AppDetails.due(held, ids("a"), 1000 + AppDetails.EVERY_MS));
        assertTrue(AppDetails.due(held, ids("a"), 500));
        // Offline: what is held stays, and the next try waits a little.
        JSONObject off = AppDetails.held(held, ids("a", "b"), null, 2000);
        assertEquals("A", AppDetails.of(off, "a").description);
        assertFalse(AppDetails.due(off, ids("a", "b"), 3000));
        assertTrue(AppDetails.due(off, ids("a", "b"), 2000 + AppDetails.AGAIN_MS));
        // An older server: not asked again for hours.
        JSONObject old = AppDetails.held(none, ids("a"), Collections.<JSONObject>emptyList(), 1000);
        assertFalse(AppDetails.due(old, ids("a"), 2000));
        assertNull(AppDetails.of(old, "a").description);
    }

    @Test
    public void keepsWhatDidNotChangeAndDropsWhatIsGone() {
        JSONObject held = AppDetails.held(new JSONObject(), ids("a", "b", "c"),
                Collections.singletonList(answer(app("a", "A"), app("b", "B"), app("c", "C"), app("other", "x"))), 1);
        assertNull(AppDetails.of(held, "other").description);
        List<JSONObject> ask = AppDetails.requests(held, ids("a", "b", "c", "d"));
        assertEquals(1, ask.size());
        assertEquals("h-a", ask.get(0).getJSONArray("apps").getJSONObject(0).getString("hash"));
        assertFalse(ask.get(0).getJSONArray("apps").getJSONObject(3).has("hash"));
        JSONObject now = AppDetails.held(held, ids("a", "b", "c", "d"), Collections.singletonList(
                answer(app("b", "B2")).put("unchanged", new JSONArray().put("a"))), 2);
        assertEquals("A", AppDetails.of(now, "a").description);
        assertEquals("B2", AppDetails.of(now, "b").description);
        assertNull(AppDetails.of(now, "c").description);
    }

    @Test
    public void asksInPartsAndCleansTexts() {
        Set<String> many = new LinkedHashSet<>();
        for (int i = 0; i < 1500; i++) many.add("id" + i);
        List<JSONObject> ask = AppDetails.requests(new JSONObject(), many);
        assertEquals(5, ask.size());
        assertEquals(AppDetails.MAX_ASKED, ask.get(4).getJSONArray("apps").length());
        JSONObject d = app("a", " One\r\nTwo\u0007 <b>").put("website", "javascript:alert(1)").put("publisher", "  ");
        AppDetails a = AppDetails.of(new JSONObject().put("apps", new JSONObject().put("a", d)), "a");
        assertEquals("One\nTwo <b>", a.description);
        assertNull(a.website);
        assertNull(a.publisher);
        assertEquals(10, AppDetails.clean("0123456789abc", 10).length());
    }
}
