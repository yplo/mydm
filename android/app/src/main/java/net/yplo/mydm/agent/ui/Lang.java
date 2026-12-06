// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.Activity;
import android.app.LocaleManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.os.Build;
import android.os.LocaleList;

import java.util.Locale;

/**
 * The agent's language (PLAN.md, "Languages and translations"): the system language unless the user
 * picks another under Language on the status screen. On Android 13+ the choice is the platform's
 * per-app language (also shown in Settings > Apps), so the system applies it everywhere; older Android
 * keeps it in the app's preferences and each screen applies it in attachBaseContext.
 */
public final class Lang {
    private Lang() {}

    /** Languages the agent ships; keep in step with values-*\/strings.xml and res/xml/locales_config.xml. */
    static final String[] SUPPORTED = {"en", "en-GB", "en-SG", "zh-Hans", "zh-Hant", "ja", "ko", "ms", "id", "de"};

    /** The picker's names, each in its own language (the same names as the console and tray). */
    private static final java.util.Map<String, String> NAMES = new java.util.HashMap<>();
    static {
        NAMES.put("en", "English (US)");
        NAMES.put("en-GB", "English (UK)");
        NAMES.put("en-SG", "English (Singapore)");
        NAMES.put("zh-Hans", "简体中文");
        NAMES.put("zh-Hant", "繁體中文");
        NAMES.put("ja", "日本語");
        NAMES.put("ko", "한국어");
        NAMES.put("ms", "Bahasa Melayu");
        NAMES.put("id", "Bahasa Indonesia");
        NAMES.put("de", "Deutsch");
    }

    private static final String PREFS = "ui";
    private static final String KEY = "locale";

    private static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** The chosen language tag, or "" for "follow the system". */
    static String choice(Context c) {
        if (Build.VERSION.SDK_INT >= 33) {
            LocaleList l = c.getSystemService(LocaleManager.class).getApplicationLocales();
            return l.isEmpty() ? "" : l.get(0).toLanguageTag();
        }
        return prefs(c).getString(KEY, "");
    }

    /** Use `tag` ("" = the system language) from now on and redraw the screen in it. */
    static void choose(Activity a, String tag) {
        if (Build.VERSION.SDK_INT >= 33) {
            // The platform stores it and recreates the app's activities in the new language.
            a.getSystemService(LocaleManager.class)
                    .setApplicationLocales(tag.isEmpty() ? LocaleList.getEmptyLocaleList() : LocaleList.forLanguageTags(tag));
            return;
        }
        prefs(a).edit().putString(KEY, tag).apply();
        a.recreate();
    }

    /**
     * A context in the chosen language, for activities (attachBaseContext) and for text built outside
     * one (notifications). On Android 13+ the platform already does this, so it returns `base`.
     */
    public static Context wrap(Context base) {
        if (Build.VERSION.SDK_INT >= 33) return base;
        String tag = prefs(base).getString(KEY, "");
        if (tag.isEmpty()) return base;
        Configuration cfg = new Configuration(base.getResources().getConfiguration());
        cfg.setLocale(Locale.forLanguageTag(tag));
        return base.createConfigurationContext(cfg);
    }

    /** A language's own name, e.g. "Deutsch". */
    static String nativeName(String tag) {
        String known = NAMES.get(tag);
        if (known != null) return known;
        Locale l = Locale.forLanguageTag(tag);
        String n = l.getDisplayName(l);
        return n.isEmpty() ? tag : n.substring(0, 1).toUpperCase(l) + n.substring(1);
    }
}
