// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONException;
import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Icons of installed apps (docs/contracts/v1.md §62): the limits, and what the server asks for in
 * {@code icons_wanted}. Mirrors {@code mdm_core::app_icon}.
 */
public final class AppIcons {
    private AppIcons() {}

    /** Largest picture in bytes. */
    public static final int MAX_BYTES = 64 << 10;

    /** A SHA-256 in lowercase hex. */
    public static boolean isHash(String s) {
        if (s == null || s.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) return false;
        }
        return true;
    }

    /**
     * The icons an answer asks for that weren't {@code tried} yet, which they are from now on. An
     * older server's answer asks for none.
     */
    public static List<String> wanted(String answer, Set<String> tried) {
        List<String> out = new ArrayList<>();
        JSONArray list;
        try {
            list = new JSONObject(answer).optJSONArray("icons_wanted");
        } catch (JSONException e) {
            return out;
        }
        for (int i = 0; list != null && i < list.length(); i++) {
            String s = list.optString(i);
            if (isHash(s) && tried.add(s)) out.add(s);
        }
        return out;
    }
}
