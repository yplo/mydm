// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.util.LruCache;

import net.yplo.mydm.core.IconPack;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.HashMap;
import java.util.Map;

/**
 * The built-in icon sets, shipped as packages in the APK's assets ({@code icon-packs/<set>.mdmicons},
 * copied from {@code ui/assets/icon-packs} by the build; owner, 5 Dec 2026), read once per set and
 * decoded per icon with a small memory cache.
 */
final class IconPacks {
    private static final Map<String, IconPack> PACKS = new HashMap<>();
    private static final LruCache<String, Bitmap> BITMAPS = new LruCache<>(64);

    private IconPacks() {}

    private static synchronized IconPack pack(Context ctx, String set) {
        if (PACKS.containsKey(set)) return PACKS.get(set);
        IconPack p = null;
        try (InputStream in = ctx.getAssets().open("icon-packs/" + set + ".mdmicons")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0 && out.size() <= IconPack.MAX) out.write(buf, 0, n);
            p = IconPack.parse(out.toByteArray());
        } catch (IOException e) {
            // Not in this APK: the caller falls back.
        }
        PACKS.put(set, p);
        return p;
    }

    /** The picture of {@code kind} in {@code set}, else in Material; null when neither has it. */
    static Bitmap of(Context ctx, String set, String kind) {
        String key = set + "/" + kind;
        Bitmap b = BITMAPS.get(key);
        if (b != null) return b;
        for (String s : new String[] {set, "material"}) {
            IconPack p = pack(ctx.getApplicationContext(), s);
            byte[] png = p == null ? null : p.get(kind);
            if (png == null && p != null) png = p.get("apps");
            if (png != null) {
                b = BitmapFactory.decodeByteArray(png, 0, png.length);
                if (b != null) {
                    BITMAPS.put(key, b);
                    return b;
                }
            }
        }
        return null;
    }
}
