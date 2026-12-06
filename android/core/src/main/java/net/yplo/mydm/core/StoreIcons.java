// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import java.util.Locale;

/**
 * The App Store's category kinds (owner, 5 Dec 2026), mirroring {@code mdm_core::store_icons}: a
 * store category (free text) maps to one of twenty kinds by its words, anything else to
 * {@code apps}. The app shows the kind's picture from the chosen set ({@code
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
        "apps", "office", "development", "graphics", "media", "internet", "communication", "security", "utilities", "education", "games", "science", "ai", "business", "health", "travel", "shopping", "weather", "sports", "books",
    };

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
}
