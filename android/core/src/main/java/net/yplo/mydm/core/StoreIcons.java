// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.GZIPInputStream;

/**
 * The App Store's category kinds (owner, 5 Dec 2026), mirroring {@code mdm_core::store_icons}: a
 * store category (free text) maps to one of twenty-three kinds by its words; without one that says a kind,
 * a well-known app's name does ({@code schema/app-icons}); anything else is {@code apps}. The app shows the kind's picture from the chosen set ({@code
 * assets/icon-packs/<set>.mdmicons}, drawn by {@code ui/assets/make-icon.py}) for apps without
 * an icon of their own.
 */
public final class StoreIcons {
    private StoreIcons() {}

    /** The icon sets ({@code mdm.agent_ui@1 store_icons}). */
    public static final String[] SETS = {"ios", "ios_classic", "windows7", "metro", "windows11", "material", "win31", "comic", "wacky", "blocks", "cubie"};

    /** The set for a choice on Android: a set name as is, {@code auto} and anything else Material. */
    public static String resolve(String choice) {
        if (choice != null) {
            for (String s : SETS) {
                if (s.equals(choice)) return s;
            }
        }
        return "material";
    }

    public static final String[] KINDS = {
        "apps", "office", "development", "graphics", "media", "internet", "communication", "security", "utilities", "education", "games", "science", "ai", "business", "health", "travel", "shopping", "weather", "sports", "books", "file_transfer", "cloud_storage", "remote_control",
    };

    /** More exact pictures the list written by hand may name for single apps; never a category (as in the Rust twin). */
    public static final Map<String, String> EXACT = exact();

    /** With the category such an app belongs to when none is known. */
    private static Map<String, String> exact() {
        Map<String, String> m = new HashMap<>();
        for (String k : new String[] {"mail", "contacts", "phone"}) m.put(k, "communication");
        for (String k : new String[] {"calculator", "files"}) m.put(k, "utilities");
        for (String k : new String[] {"calendar", "notes"}) m.put(k, "office");
        m.put("maps", "travel");
        m.put("photo", "graphics");
        m.put("payment", "business");
        m.put("music", "media");
        return Collections.unmodifiableMap(m);
    }

    private static final String[][] WORDS = {
        {"office", "office", "productivity", "document", "word", "spreadsheet", "pdf", "writing", "notes"},
        {"development", "develop", "programming", "code", "coding", "ide", "editor", "compiler", "devops", "git"},
        {"graphics", "graphic", "design", "photo", "image", "drawing", "paint", "3d", "cad", "art"},
        {"media", "media", "video", "audio", "music", "sound", "player", "entertainment", "multimedia", "podcast"},
        {"internet", "internet", "browser", "web", "network", "download", "ftp", "cloud"},
        {"communication", "communicat", "chat", "mail", "messag", "meeting", "voip", "conferenc", "social"},
        {"security", "security", "antivirus", "password", "privacy", "encrypt", "firewall", "vpn"},
        {"utilities", "utilit", "tool", "system", "admin", "it_admin", "archive", "compression", "backup", "file", "maintenance"},
        {"books", "book", "reading", "library", "ebook", "comic", "novel"},
        {"education", "educat", "learning", "school", "teaching", "language", "reference"},
        {"games", "game", "gaming", "play"},
        {"science", "science", "engineering", "math", "research", "statistic", "chemistry", "physics"},
        {"business", "business", "finance", "accounting", "crm", "erp", "sales", "money", "marketing"},
        {"health", "health", "medic", "fitness", "wellness", "hospital"},
        {"travel", "travel", "trip", "flight", "hotel", "navigat", "transport", "map"},
        {"shopping", "shop", "commerce", "retail", "marketplace"},
        {"weather", "weather", "forecast", "climate"},
        {"sports", "sport", "football", "soccer", "basketball", "golf", "tennis"},
    };

    /** Categories of more than one word, whose single words belong elsewhere (as in the Rust twin). */
    private static final String[][] PHRASES = {
        {"file_transfer", "file transfer"},
        {"cloud_storage", "cloud storage", "file sync"},
        {"remote_control", "remote control", "remote desktop", "remote access"},
    };

    /** Local AI and machine learning: whole words, prefixes and phrases, checked first (as in the Rust twin). */
    private static final String[] AI_WORDS = {"ai", "ml", "llm", "llms", "genai", "ai_ml"};
    private static final String[] AI_PREFIXES = {"artificial", "llama", "neural", "chatbot", "machine_learning"};
    private static final String[] AI_PHRASES = {"machine learning", "machine-learning", "deep learning", "deep-learning", "large language model"};

    /** The kind a category belongs to ({@code apps} for none or an unknown one). */
    public static String kindFor(String category) {
        if (category == null) return "apps";
        String lower = category.toLowerCase(Locale.ROOT);
        // Words are compared at word starts, as in the Rust twin.
        String[] words = lower.split("[^\\p{L}\\p{N}_]+");
        for (String p : AI_PHRASES) {
            if (lower.contains(p)) return "ai";
        }
        for (String w : words) {
            for (String a : AI_WORDS) {
                if (w.equals(a)) return "ai";
            }
            for (String a : AI_PREFIXES) {
                if (!w.isEmpty() && w.startsWith(a)) return "ai";
            }
        }
        String spaced = lower.replace('_', ' ').replace('-', ' ');
        for (String[] row : PHRASES) {
            for (int i = 1; i < row.length; i++) {
                if (spaced.contains(row[i])) return row[0];
            }
        }
        for (String[] row : WORDS) {
            for (String w : words) {
                if (w.isEmpty()) continue;
                for (int i = 1; i < row.length; i++) {
                    if (w.startsWith(row[i])) return row[0];
                }
            }
        }
        return "apps";
    }

    /**
     * The kind of an app without an icon: an exact picture for its name ({@link #EXACT}), else by its
     * category when that says one, else by its name.
     */
    public static String kindForApp(String name, String category) {
        String known = kindForName(name);
        if (known != null && EXACT.containsKey(known)) return known;
        String kind = kindFor(category);
        if (!kind.equals("apps")) return kind;
        return known == null ? "apps" : known;
    }

    /**
     * For an app that shows an exact picture ({@link #EXACT}) the kind of its category, else null: an
     * admin who replaced that one's picture and not the exact one sees their own on the app.
     */
    public static String categoryBehind(String kind, String category) {
        if (!EXACT.containsKey(kind)) return null;
        String own = kindFor(category);
        return own.equals("apps") ? EXACT.get(kind) : own;
    }

    /**
     * The kind of a well-known app by its name: the longest name of the list written by hand that it
     * starts with, else the same name in the package lists, or null.
     */
    public static String kindForName(String name) {
        if (name == null) return null;
        Names known = names();
        List<String> words = words(name);
        if (words.size() > 16) words = words.subList(0, 16);
        String kind = find(known, words);
        boolean maker = !words.isEmpty() && known.publishers.contains(words.get(0));
        List<String> rest = maker ? words.subList(1, words.size()) : new ArrayList<>();
        if (kind == null) kind = find(known, rest);
        // Letters outside a to z aren't compared, so a name with some isn't the same name.
        if (kind != null || name.codePoints().anyMatch(c -> c > 127 && Character.isLetterOrDigit(c))) return kind;
        kind = known.feeds.get(plain(words));
        return kind != null ? kind : known.feeds.get(plain(rest));
    }

    private static final Set<String> ARCH = new HashSet<>(java.util.Arrays.asList(
        "x64", "x86", "amd64", "arm64", "win32", "win64", "i386", "aarch64", "32bit", "64bit"));
    private static final Set<String> PACKED = new HashSet<>(java.util.Arrays.asList("install", "installer", "portable"));

    /** A name without its version, processor and "install" or "portable" at the end. */
    private static String plain(List<String> words) {
        int n = 0;
        while (n < words.size()) {
            String w = words.get(n);
            if (n > 0 && (isDigit(w.charAt(0)) || ARCH.contains(w) || w.matches("v[0-9]+"))) break;
            n++;
        }
        while (n > 1 && PACKED.contains(words.get(n - 1))) n--;
        return String.join(" ", words.subList(0, n));
    }

    private static String find(Names known, List<String> words) {
        for (int n = Math.min(words.size(), known.longest); n > 0; n--) {
            String start = String.join(" ", words.subList(0, n));
            String kind = known.kinds.get(start);
            if (kind == null) continue;
            // "R" and "Go" start many names: only a version may follow.
            if (start.length() > 2 || n == words.size() || isDigit(words.get(n).charAt(0))) return kind;
        }
        return null;
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private static List<String> words(String name) {
        List<String> out = new ArrayList<>();
        for (String w : name.toLowerCase(Locale.ROOT).split("[^a-z0-9]+")) {
            if (!w.isEmpty()) out.add(w);
        }
        return out;
    }

    private static final class Names {
        final Set<String> publishers = new HashSet<>();
        final Map<String, String> kinds = new HashMap<>();
        /** The names from the package lists of winget, Chocolatey and Linux. */
        final Map<String, String> feeds = new HashMap<>();
        int longest;
    }

    private static Names names;

    private static synchronized Names names() {
        if (names != null) return names;
        Names n = new Names();
        // Packed by schema/app-icons/build.py: the names of each kind, one per line.
        try (InputStream in = new GZIPInputStream(StoreIcons.class.getResourceAsStream("/app-icons.bin"))) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            for (int r; (r = in.read(buf)) > 0; ) out.write(buf, 0, r);
            JSONObject o = new JSONObject(out.toString(StandardCharsets.UTF_8.name()));
            JSONArray p = o.getJSONArray("publishers");
            for (int i = 0; i < p.length(); i++) n.publishers.add(p.getString(i));
            JSONObject kinds = o.getJSONObject("kinds");
            for (String kind : kinds.keySet()) {
                for (String app : kinds.getString(kind).split("\n")) {
                    n.kinds.put(app, kind);
                    n.longest = Math.max(n.longest, app.split(" ").length);
                }
            }
            JSONObject feeds = o.getJSONObject("feeds");
            for (String kind : feeds.keySet()) {
                for (String app : feeds.getString(kind).split("\n")) n.feeds.put(app, kind);
            }
        } catch (IOException e) {
            throw new IllegalStateException("app icons by name", e);
        }
        names = n;
        return n;
    }
}
