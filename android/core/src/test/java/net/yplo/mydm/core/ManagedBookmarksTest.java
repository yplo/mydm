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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Synced bookmarks as Chrome's read-only managed bookmarks folder. */
public class ManagedBookmarksTest {
    private static final ManagedBookmarks.Names NAMES =
            new ManagedBookmarks.Names("My bookmarks", "Other bookmarks", "Mobile bookmarks", "Bookmarks menu");

    private static JSONObject item(String key, JSONObject value) {
        return new JSONObject().put("provider", ManagedBookmarks.PROVIDER).put("key", key).put("value", value);
    }

    private static JSONObject url(String parent, int index, String title, String url) {
        return new JSONObject().put("type", "url").put("parent", parent).put("index", index).put("title", title).put("url", url);
    }

    private static JSONObject folder(String parent, int index, String title) {
        return new JSONObject().put("type", "folder").put("parent", parent).put("index", index).put("title", title);
    }

    @Test
    public void sharedTreeKeepsOrderAndFolders() {
        List<JSONObject> items = Arrays.asList(
                item("shared|default|b", url("root:toolbar", 1, "B", "https://b.example/")),
                item("shared|default|a", url("root:toolbar", 0, "A", "https://a.example/")),
                item("shared|default|f", folder("root:toolbar", 2, "Work")),
                item("shared|default|w", url("f", 0, "", "https://w.example/")),
                item("shared|default|o", url("root:other", 0, "O", "https://o.example/")),
                item("shared|default|m", url("root:menu", 0, "M", "https://m.example/")),
                item("shared|default|bad", url("root:toolbar", 3, "Bad", "javascript:alert(1)")),
                item("shared|default|empty", folder("root:mobile", 0, "Empty")),
                item("shared|default|gone", url("root:toolbar", 4, "Gone", "https://g.example/")).put("deleted", true),
                // A per-browser item is ignored while there is a shared tree.
                item("edge|Default|x", url("root:bookmark_bar", 0, "X", "https://x.example/")));
        JSONArray t = ManagedBookmarks.tree(items, NAMES);
        assertEquals("A", t.getJSONObject(0).getString("name"));
        assertEquals("B", t.getJSONObject(1).getString("name"));
        JSONObject work = t.getJSONObject(2);
        assertEquals("Work", work.getString("name"));
        // A bookmark without a title is named by its address.
        assertEquals("https://w.example/", work.getJSONArray("children").getJSONObject(0).getString("name"));
        assertEquals("Other bookmarks", t.getJSONObject(3).getString("name"));
        assertEquals("Bookmarks menu", t.getJSONObject(4).getString("name"));
        // No script address, no empty folder, nothing deleted.
        assertEquals(5, t.length());
        assertEquals(5, ManagedBookmarks.count(t));
        assertFalse(t.toString().contains("javascript"));
        assertFalse(t.toString().contains("Gone"));
    }

    @Test
    public void perBrowserSubfolders() {
        List<JSONObject> items = Arrays.asList(
                item("edge|Default|1", url("root:bookmark_bar", 0, "E", "https://e.example/")),
                item("firefox|default-release|2", url("root:toolbar", 0, "F", "https://f.example/")),
                item("firefox|work|3", url("root:unfiled", 0, "W", "https://w.example/")));
        JSONArray t = ManagedBookmarks.tree(items, NAMES);
        assertEquals("Microsoft Edge", t.getJSONObject(0).getString("name"));
        assertEquals("Firefox (default-release)", t.getJSONObject(1).getString("name"));
        JSONObject work = t.getJSONObject(2);
        assertEquals("Firefox (work)", work.getString("name"));
        assertEquals("Other bookmarks", work.getJSONArray("children").getJSONObject(0).getString("name"));
    }

    @Test
    public void loopsAndSizeAreBounded() {
        List<JSONObject> items = new ArrayList<>();
        // Two folders inside each other, hanging off nothing: never reached.
        items.add(item("shared|default|x", folder("y", 0, "X")));
        items.add(item("shared|default|y", folder("x", 0, "Y")));
        for (int i = 0; i < ManagedBookmarks.MAX + 50; i++) {
            items.add(item("shared|default|u" + i, url("root:toolbar", i, "U" + i, "https://u" + i + ".example/")));
        }
        JSONArray t = ManagedBookmarks.tree(items, NAMES);
        assertEquals(ManagedBookmarks.MAX, t.length());
    }

    @Test
    public void combineKeepsAnAdminsBookmarks() {
        JSONArray mine = new JSONArray().put(new JSONObject().put("name", "A").put("url", "https://a.example/"));
        JSONArray alone = new JSONArray(ManagedBookmarks.combine(null, mine, "My bookmarks"));
        assertEquals("My bookmarks", alone.getJSONObject(0).getString("toplevel_name"));
        assertEquals("A", alone.getJSONObject(1).getString("name"));
        String admin = "[{\"toplevel_name\":\"Company\"},{\"name\":\"Intranet\",\"url\":\"https://intra.example/\"}]";
        JSONArray both = new JSONArray(ManagedBookmarks.combine(admin, mine, "My bookmarks"));
        assertEquals("Company", both.getJSONObject(0).getString("toplevel_name"));
        assertEquals("Intranet", both.getJSONObject(1).getString("name"));
        assertEquals("My bookmarks", both.getJSONObject(2).getString("name"));
        assertEquals("A", both.getJSONObject(2).getJSONArray("children").getJSONObject(0).getString("name"));
        // Nothing to add: the admin's value as it was, or nothing at all.
        assertEquals(admin, ManagedBookmarks.combine(admin, new JSONArray(), "My bookmarks"));
        assertNull(ManagedBookmarks.combine(null, new JSONArray(), "My bookmarks"));
        assertEquals("not json", ManagedBookmarks.combine("not json", mine, "My bookmarks"));
    }

    @Test
    public void policyAndChoicesDecide() {
        List<JSONObject> none = new ArrayList<>();
        assertTrue(ManagedBookmarks.wanted(new JSONObject(), none));
        assertFalse(ManagedBookmarks.wanted(new JSONObject().put("providers", new JSONArray().put(UserSyncView.GIT)), none));
        assertFalse(ManagedBookmarks.wanted(new JSONObject().put("enabled", false), none));
        JSONObject off = new JSONObject().put("provider", "sync.choices@1").put("key", "choices")
                .put("value", new JSONObject().put("parts", new JSONObject().put("kind:browser.bookmarks", false)));
        assertFalse(ManagedBookmarks.wanted(new JSONObject(), Arrays.asList(off)));
        JSONObject on = new JSONObject(off.toString());
        on.getJSONObject("value").getJSONObject("parts").put("kind:browser.bookmarks", true);
        assertTrue(ManagedBookmarks.wanted(new JSONObject(), Arrays.asList(on)));
    }
}
