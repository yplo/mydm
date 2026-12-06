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

import java.util.Arrays;
import java.util.List;

/** The My settings list: what is shown, in which order, and what the policy hides. */
public class UserSyncViewTest {
    private static JSONObject item(String provider, String key, JSONObject value) {
        return new JSONObject().put("provider", provider).put("key", key).put("value", value)
                .put("modified_at", "2026-12-06T09:00:00Z").put("device", "d");
    }

    @Test
    public void listsCredentialsInOrder() {
        JSONObject git = item(UserSyncView.GIT, "https://gitlab.example\nana",
                new JSONObject().put("protocol", "https").put("host", "gitlab.example").put("username", "ana").put("password", "glpat-1"));
        JSONObject gh = item(UserSyncView.CLI, "gh|github.com", new JSONObject().put("token", "gho_2"));
        JSONObject env = item(UserSyncView.ENV, "GITLAB_TOKEN", new JSONObject().put("value", "glpat-3"));
        JSONObject gone = item(UserSyncView.ENV, "OLD", new JSONObject().put("value", "x")).put("deleted", true);
        JSONObject mark = item("browser.bookmarks@1", "edge|default|guid", new JSONObject().put("url", "https://x"));
        List<UserSyncView.Row> rows = UserSyncView.rows(Arrays.asList(env, mark, gone, gh, git), new JSONObject());
        assertEquals(3, rows.size());
        assertEquals("https://gitlab.example", rows.get(0).title);
        assertEquals("ana", rows.get(0).subtitle);
        assertEquals("glpat-1", rows.get(0).secret);
        assertEquals("gh", rows.get(1).title);
        assertEquals("github.com", rows.get(1).subtitle);
        assertEquals("GITLAB_TOKEN", rows.get(2).title);
        assertFalse(rows.get(2).toString().contains("glpat"));
    }

    @Test
    public void policyDecidesWhatIsShown() {
        JSONObject env = item(UserSyncView.ENV, "GITLAB_TOKEN", new JSONObject().put("value", "v"));
        JSONObject onlyGit = new JSONObject().put("providers", new JSONArray().put(UserSyncView.GIT));
        assertNull(UserSyncView.row(env, onlyGit));
        assertNull(UserSyncView.row(env, new JSONObject().put("enabled", false)));
        assertNull(UserSyncView.row(env, null));
        assertTrue(UserSyncView.allowed(new JSONObject().put("providers", new JSONArray()), UserSyncView.ENV));
        // A login without a secret has nothing to copy.
        assertNull(UserSyncView.row(item(UserSyncView.GIT, "k", new JSONObject().put("host", "h")), new JSONObject()));
        assertNull(UserSyncView.row(item(UserSyncView.CLI, "nobar", new JSONObject().put("token", "t")), new JSONObject()));
    }
}
