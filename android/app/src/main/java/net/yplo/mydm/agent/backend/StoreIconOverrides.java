// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;

import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.IconPack;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.io.File;
import java.io.IOException;

/**
 * The admin's own icon pictures and icon package (owner, 5 Dec 2026; {@code mdm.agent_ui@1
 * store_icon_overrides} and {@code store_icon_pack}):
 * each is downloaded by its SHA-256 from the content store during the sync (checked by
 * {@link HttpClient#download}) and kept under {@code files/store-icons/<sha256>}, and the store
 * shows it in place of the icon set's picture for that kind.
 */
public final class StoreIconOverrides {
    private static final long MAX = 512L * 1024;

    private StoreIconOverrides() {}

    private static File dir(Context ctx) {
        return new File(ctx.getFilesDir(), "store-icons");
    }

    private static String sha(JSONObject o) {
        JSONObject image = o == null ? null : o.optJSONObject("image");
        String s = image == null ? "" : image.optString("sha256", "").toLowerCase(java.util.Locale.ROOT);
        return s.matches("[0-9a-f]{64}") ? s : null;
    }

    private static String packSha(JSONObject ui) {
        JSONObject pack = ui == null ? null : ui.optJSONObject("store_icon_pack");
        String s = pack == null ? "" : pack.optString("sha256", "").toLowerCase(java.util.Locale.ROOT);
        return s.matches("[0-9a-f]{64}") ? s : null;
    }

    private static void download(HttpClient http, File d, String sha, long max) {
        File f = new File(d, sha);
        if (f.isFile()) return;
        File part = new File(d, sha + ".part");
        try {
            http.download(sha, part, max);
            if (!part.renameTo(f)) part.delete();
        } catch (IOException e) {
            part.delete();
        }
    }

    /**
     * Download the pictures and the package the held {@code mdm.agent_ui} value names; offline:
     * next sync. Files no longer named are removed.
     */
    static void fetch(Context ctx, HttpClient http, JSONObject ui) {
        File d = dir(ctx);
        java.util.Set<String> keep = new java.util.HashSet<>();
        JSONArray list = ui == null ? null : ui.optJSONArray("store_icon_overrides");
        String pack = packSha(ui);
        if (list == null && pack == null) {
            clean(d, keep);
            return;
        }
        if (!d.isDirectory() && !d.mkdirs()) return;
        for (int i = 0; list != null && i < list.length() && i < 100; i++) {
            String sha = sha(list.optJSONObject(i));
            if (sha == null) continue;
            keep.add(sha);
            download(http, d, sha, MAX);
        }
        if (pack != null) {
            keep.add(pack);
            download(http, d, pack, IconPack.MAX);
        }
        clean(d, keep);
    }

    private static void clean(File d, java.util.Set<String> keep) {
        File[] files = d.listFiles();
        if (files == null) return;
        for (File f : files) if (!keep.contains(f.getName())) f.delete();
    }

    private static String heldPackSha;
    private static IconPack heldPack;

    private static synchronized IconPack pack(Context ctx, JSONObject ui) {
        String sha = packSha(ui);
        if (sha == null) return null;
        if (sha.equals(heldPackSha)) return heldPack;
        File f = new File(dir(ctx), sha);
        IconPack p = null;
        if (f.isFile() && f.length() <= IconPack.MAX) {
            try {
                p = IconPack.parse(java.nio.file.Files.readAllBytes(f.toPath()));
            } catch (IOException e) {
                p = null;
            }
        }
        heldPackSha = sha;
        heldPack = p;
        return p;
    }

    /**
     * The admin's picture for {@code kind} (a single picture first, then their package), or null
     * when there is none (yet).
     */
    public static Bitmap forKind(Context ctx, JSONObject ui, String kind) {
        JSONArray list = ui == null ? null : ui.optJSONArray("store_icon_overrides");
        for (int i = 0; list != null && i < list.length(); i++) {
            JSONObject o = list.optJSONObject(i);
            if (o == null || !kind.equals(o.optString("kind"))) continue;
            String sha = sha(o);
            File f = sha == null ? null : new File(dir(ctx), sha);
            Bitmap b = f != null && f.isFile() && f.length() <= MAX ? BitmapFactory.decodeFile(f.getPath()) : null;
            if (b != null) return b;
            break;
        }
        IconPack p = pack(ctx, ui);
        byte[] png = p == null ? null : p.get(kind);
        return png == null ? null : BitmapFactory.decodeByteArray(png, 0, png.length);
    }
}
