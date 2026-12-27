// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * One page of the app store, the Android twin of {@code mdm_core::store::page} (PLAN.md, "App
 * lifecycle and internal app store": full-screen store). Search every word in the name, package,
 * publisher, description or category; filter by category and by state; sorted by name; counts per
 * state and per category for the filter chips. Pure Java so it is tested on the JVM.
 */
public final class StoreList {
    private StoreList() {}

    public enum Filter { ALL, INSTALLED, AVAILABLE, UPDATES }

    /** One offered app as the store sees it. */
    public static final class Item {
        public final String id;
        public final String name;
        public final String category;
        public final String[] searchable;
        public final boolean installed;
        public final boolean update;
        public final Object data;
        /** The organization installs it by itself: nobody can install it here. */
        public boolean required;

        public Item(String id, String name, String category, boolean installed, boolean update, Object data, String... searchable) {
            this.id = id;
            this.name = name == null ? id : name;
            this.category = category == null || category.trim().isEmpty() ? null : category.trim();
            this.installed = installed;
            this.update = update;
            this.data = data;
            this.searchable = searchable;
        }

        public Item required(boolean required) {
            this.required = required;
            return this;
        }

        /** Whether a person can still install it; a required app that waits is only under ALL. */
        boolean available() {
            return !installed && !required;
        }
    }

    public static final class Page {
        public int total;
        public final List<Item> items = new ArrayList<>();
        public int all, installed, available, updates;
        /** Category name and count, by name. */
        public final Map<String, Integer> categories = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
    }

    public static boolean matches(String query, Item it) {
        if (query == null) return true;
        String[] words = query.trim().toLowerCase(Locale.ROOT).split("\\s+");
        for (String w : words) {
            if (w.isEmpty()) continue;
            boolean hit = contains(it.name, w) || contains(it.id, w) || contains(it.category, w);
            for (String s : it.searchable) hit |= contains(s, w);
            if (!hit) return false;
        }
        return true;
    }

    /**
     * How long to wait after the last key before searching, in milliseconds. Unapproved apps are
     * searched on the server ({@code remote}): a letter or two may be a slip and matches most of
     * them, so it waits longer. In scripts such as Chinese, two characters are often a name.
     */
    public static long typingPause(String query, boolean remote) {
        String q = query == null ? "" : query.trim();
        return remote && q.matches("[\\x20-\\x7e]{1,2}") ? 1000 : 250;
    }

    private static boolean contains(String s, String w) {
        return s != null && s.toLowerCase(Locale.ROOT).contains(w);
    }

    private static boolean passes(Item it, Filter f) {
        switch (f) {
            case INSTALLED: return it.installed;
            case AVAILABLE: return it.available();
            case UPDATES: return it.update;
            default: return true;
        }
    }

    public static Page page(List<Item> all, String query, String category, Filter filter, int offset, int limit) {
        Page p = new Page();
        List<Item> hits = new ArrayList<>();
        for (Item it : all) if (matches(query, it)) hits.add(it);
        for (Item it : hits) if (it.category != null) p.categories.merge(it.category, 1, Integer::sum);
        if (category != null && !category.isEmpty()) {
            List<Item> keep = new ArrayList<>();
            for (Item it : hits) if (it.category != null && it.category.equalsIgnoreCase(category)) keep.add(it);
            hits = keep;
        }
        for (Item it : hits) {
            p.all++;
            if (it.installed) p.installed++;
            if (it.available()) p.available++;
            if (it.update) p.updates++;
        }
        List<Item> shown = new ArrayList<>();
        for (Item it : hits) if (passes(it, filter)) shown.add(it);
        shown.sort((a, b) -> {
            int c = a.name.compareToIgnoreCase(b.name);
            return c != 0 ? c : a.id.compareTo(b.id);
        });
        p.total = shown.size();
        for (int i = Math.max(0, offset); i < shown.size() && p.items.size() < Math.max(1, limit); i++) p.items.add(shown.get(i));
        return p;
    }
}
