// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

/**
 * Storage budget and pruning plan, the Java twin of {@code mdm_core::storage}
 * (docs/design/storage-limits-and-logging-controls.md, "Storage budget" and "Agent storage job").
 * Pure logic over numbers the caller measures; checked against schema/test-vectors/storage-plan.json.
 *
 * <ul>
 *   <li><b>Budget:</b> what the agent holds plus a share (default 80 %) of the volume's free space
 *   above a minimum never used (default 2 GiB), or a fixed size.</li>
 *   <li><b>Marks:</b> pruning starts at 90 % of the budget and stops at 80 %.</li>
 *   <li><b>Order:</b> by category (cache first), then oldest first; protected items never go.</li>
 * </ul>
 */
public final class Storage {
    private Storage() {}

    public static final long MIB = 1L << 20;
    public static final long GIB = 1L << 30;

    /** Categories in the order they are pruned, as {@code mdm_core::storage::Category}. */
    public static final List<String> CATEGORIES = Arrays.asList(
            "cache", "debug_log", "info_log", "monitoring", "inventory_history", "local_backup", "audit_segment");

    /** How large the budget is; defaults keep the design's numbers. */
    public static final class Config {
        public int freePercent = 80;
        public long fixedBytes = 0;
        public long minFreeBytes = 2 * GIB;
        public int startPercent = 90;
        public int stopPercent = 80;

        /**
         * {@code mdm.agent_storage@1}'s budget fields ({@code free_percent}, {@code fixed_mb},
         * {@code min_free_mb}), clamped like the desktop agent; null or missing: defaults.
         */
        public static Config fromSetting(JSONObject v) {
            Config c = new Config();
            if (v == null) return c;
            if (v.has("free_percent")) c.freePercent = (int) Math.max(1, Math.min(100, v.optLong("free_percent", 80)));
            if (v.has("fixed_mb")) c.fixedBytes = Math.max(0, Math.min(10L << 20, v.optLong("fixed_mb", 0))) << 20;
            if (v.has("min_free_mb")) c.minFreeBytes = Math.max(0, Math.min(1L << 20, v.optLong("min_free_mb", 2048))) << 20;
            return c;
        }
    }

    /** The budget for one volume. */
    public static final class Budget {
        public final long limitBytes, startBytes, stopBytes;

        Budget(long limit, long start, long stop) {
            limitBytes = limit;
            startBytes = start;
            stopBytes = stop;
        }
    }

    /** One thing the caller could delete. */
    public static final class Item {
        public final String category, id;
        public final long bytes, at;
        public final boolean protectedItem, archived;

        public Item(String category, String id, long bytes, long at, boolean protectedItem, boolean archived) {
            this.category = category;
            this.id = id;
            this.bytes = bytes;
            this.at = at;
            this.protectedItem = protectedItem;
            this.archived = archived;
        }
    }

    /** What to do now. */
    public static final class Plan {
        public final List<String> delete = new ArrayList<>();
        public long freedBytes;
        public boolean stillOver;
        public boolean pauseCollection;
    }

    public static Budget budget(Config c, long ownBytes, long freeBytes) {
        long pct = clamp(c.freePercent, 1, 100);
        long start = clamp(c.startPercent, 2, 100);
        long stop = clamp(c.stopPercent, 1, start - 1);
        long limit;
        if (c.fixedBytes > 0) {
            limit = c.fixedBytes;
        } else {
            long usable = Math.max(0, freeBytes - c.minFreeBytes);
            limit = satAdd(ownBytes, mulPct(usable, pct));
        }
        return new Budget(limit, mulPct(limit, start), mulPct(limit, stop));
    }

    /**
     * Whether to prune and what. {@code pruning}: a pruning run is already going (between the
     * marks it continues until the stop mark; otherwise it only starts at the start mark).
     */
    public static Plan plan(Config c, long ownBytes, long freeBytes, List<Item> items, boolean pruning, boolean allowAudit) {
        Budget b = budget(c, ownBytes, freeBytes);
        Plan p = new Plan();
        p.pauseCollection = freeBytes < c.minFreeBytes;
        long shortBy = Math.max(0, c.minFreeBytes - freeBytes);
        boolean over = ownBytes >= b.startBytes || (pruning && ownBytes > b.stopBytes);
        if (!over && shortBy == 0) return p;
        long need = Math.max(Math.max(0, ownBytes - b.stopBytes), shortBy);
        List<Item> order = new ArrayList<>();
        for (Item i : items) {
            if (i.protectedItem) continue;
            if ("audit_segment".equals(i.category) && !(allowAudit && i.archived)) continue;
            order.add(i);
        }
        order.sort(Comparator.<Item>comparingInt(i -> rank(i.category)).thenComparingLong(i -> i.at).thenComparing(i -> i.id));
        for (Item i : order) {
            if (p.freedBytes >= need) break;
            p.delete.add(i.id);
            p.freedBytes = satAdd(p.freedBytes, i.bytes);
        }
        p.stillOver = p.freedBytes < need;
        return p;
    }

    private static int rank(String category) {
        int r = CATEGORIES.indexOf(category);
        return r < 0 ? CATEGORIES.size() : r;
    }

    private static long clamp(long v, long lo, long hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    private static long mulPct(long v, long pct) {
        return java.math.BigInteger.valueOf(v).multiply(java.math.BigInteger.valueOf(pct))
                .divide(java.math.BigInteger.valueOf(100)).longValue();
    }

    private static long satAdd(long a, long b) {
        long s = a + b;
        return s < 0 ? Long.MAX_VALUE : s;
    }
}
