// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;

import com.github.openjson.JSONObject;

import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.Storage;

import java.io.File;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The agent's storage job on Android, {@code mdm.agent_storage@1}
 * (docs/design/storage-limits-and-logging-controls.md, "Agent storage job", "Android").
 *
 * <p>Runs at the end of a round, at most once an hour. It measures the app's data folder and the
 * free space of its volume and asks core {@link Storage#plan} which downloaded files go: APKs in
 * {@code cache/apk} and branding pictures in {@code files/branding}. A file is protected while a
 * setting that names its SHA-256 was not carried out in this round ({@code compliant} or
 * {@code applied}); everything else in the data folder (state, keys, the policy) is never listed.
 * An evicted file is downloaded again when a setting needs it. APKs no setting names any more are
 * left over from installs that never finished, so they go after {@link #ORPHAN_DAYS} whatever the
 * budget says. The log fields of the setting don't apply: Android's log buffer has its own limit.
 *
 * <p>The last check is kept in the backend state and sent as {@code storage} in the {@code mdm}
 * inventory section, in the desktop agent's shape.
 */
public final class StorageJob {
    private StorageJob() {}

    public static final String TYPE = "mdm.agent_storage";
    /** Backend state key of the last check. */
    public static final String STATE = "storage";
    static final long EVERY_MS = 3_600_000L;
    static final long ORPHAN_DAYS = 7;

    /** One downloaded file the job may delete. */
    static final class Found {
        final File file;
        final String sha;

        Found(File file, String sha) {
            this.file = file;
            this.sha = sha;
        }
    }

    /**
     * {@code value}: the held {@code mdm.agent_storage@1}, or null (defaults apply: the budget
     * protects the phone's space even without the setting, as on the desktop).
     */
    static void run(Context ctx, JSONObject value, List<PolicyMerge.Merged> settings, List<PolicyBackend.Result> results,
                    JSONObject bs, long nowMs) {
        JSONObject last = bs.optJSONObject(STATE);
        if (last != null && nowMs - last.optLong("checked_ms", 0) < EVERY_MS && nowMs >= last.optLong("checked_ms", 0)) return;

        // What each setting names, and whether this round carried it out.
        List<String> named = new ArrayList<>(), pending = new ArrayList<>();
        for (int i = 0; i < settings.size() && i < results.size(); i++) {
            Object v = settings.get(i).setting.value;
            if (v == null) continue;
            String text = v.toString();
            String state = results.get(i).state;
            named.add(text);
            if (!"compliant".equals(state) && !"applied".equals(state)) pending.add(text);
        }

        List<Found> files = new ArrayList<>();
        list(new File(ctx.getCacheDir(), "apk"), ".apk", files);
        list(new File(ctx.getFilesDir(), "branding"), ".img", files);

        int expired = 0;
        Map<String, Found> byId = new HashMap<>();
        List<Storage.Item> items = new ArrayList<>();
        long cacheBytes = 0;
        for (Found f : files) {
            boolean isPending = mentioned(pending, f.sha);
            boolean isNamed = isPending || mentioned(named, f.sha);
            if (!isNamed && f.file.getName().endsWith(".apk") && nowMs - f.file.lastModified() > ORPHAN_DAYS * 86_400_000L) {
                if (f.file.delete()) expired++;
                continue;
            }
            long len = f.file.length();
            cacheBytes += len;
            String id = f.file.getAbsolutePath();
            byId.put(id, f);
            items.add(new Storage.Item("cache", id, len, f.file.lastModified() / 1000, isPending, false));
        }

        File data = ctx.getDataDir();
        long own = size(data);
        long free = data.getUsableSpace();
        Storage.Config cfg = Storage.Config.fromSetting(value);
        boolean pruning = last != null && last.optBoolean("pruning", false);
        Storage.Plan plan = Storage.plan(cfg, own, free, items, pruning, false);
        int deleted = 0;
        long freed = 0;
        for (String id : plan.delete) {
            Found f = byId.get(id);
            long len = f.file.length();
            if (f.file.delete()) {
                deleted++;
                freed += len;
            }
        }

        JSONObject r = new JSONObject();
        r.put("checked_at", Instant.ofEpochMilli(nowMs).toString());
        r.put("checked_ms", nowMs);
        r.put("own_bytes", Math.max(0, own - freed));
        r.put("cache_bytes", Math.max(0, cacheBytes - freed));
        r.put("log_bytes", 0);
        r.put("free_bytes", free + freed);
        r.put("limit_bytes", Storage.budget(cfg, own, free).limitBytes);
        r.put("deleted", deleted);
        r.put("freed_bytes", freed);
        r.put("expired_logs", 0);
        r.put("expired_installers", expired);
        r.put("still_over", plan.stillOver);
        r.put("low_space", plan.pauseCollection);
        r.put("pruning", plan.stillOver);
        bs.put(STATE, r);
    }

    /** The last check for the inventory, without the agent's own bookkeeping. */
    public static JSONObject report(JSONObject bs) {
        JSONObject last = bs == null ? null : bs.optJSONObject(STATE);
        if (last == null) return null;
        JSONObject r = new JSONObject(last.toString());
        r.remove("checked_ms");
        r.remove("pruning");
        return r;
    }

    private static boolean mentioned(List<String> texts, String sha) {
        for (String t : texts) if (t.contains(sha)) return true;
        return false;
    }

    /** Files named {@code <64 hex>}{@code suffix}; anything else in the folder is left alone. */
    private static void list(File dir, String suffix, List<Found> out) {
        File[] fs = dir.listFiles();
        if (fs == null) return;
        for (File f : fs) {
            String n = f.getName();
            if (!f.isFile() || !n.endsWith(suffix)) continue;
            String sha = n.substring(0, n.length() - suffix.length());
            if (sha.matches("[0-9a-f]{64}")) out.add(new Found(f, sha));
        }
    }

    private static long size(File f) {
        if (f.isFile()) return f.length();
        File[] fs = f.listFiles();
        if (fs == null) return 0;
        long n = 0;
        for (File c : fs) {
            // Links (lib -> the APK's folder) are not ours.
            if (java.nio.file.Files.isSymbolicLink(c.toPath())) continue;
            n += size(c);
        }
        return n;
    }
}
