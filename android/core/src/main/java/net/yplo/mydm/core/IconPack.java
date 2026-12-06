// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/**
 * An icon package ({@code .mdmicons}; owner, 5 Dec 2026), mirroring {@code mdm_core::icon_pack}:
 * {@code MYDMICONS1\n}, a 4-byte little-endian index length, a JSON index
 * {@code {"format": 1, "set": ..., "icons": {"<kind>": [offset, length]}}} and the pictures,
 * offsets counted from the end of the index. The built-in sets ship as packages in the APK's
 * assets; an admin's own package ({@code mdm.agent_ui@1 store_icon_pack}) has the same format and
 * is read just as defensively: bounds checked, only PNG or JPEG pictures handed out.
 */
public final class IconPack {
    public static final byte[] MAGIC = "MYDMICONS1\n".getBytes(StandardCharsets.US_ASCII);
    public static final int MAX = 16 * 1024 * 1024;
    private static final int MAX_INDEX = 1024 * 1024;
    private static final int MAX_PICTURE = 1024 * 1024;

    public final String set;
    private final byte[] bytes;
    private final Map<String, int[]> icons;

    private IconPack(String set, byte[] bytes, Map<String, int[]> icons) {
        this.set = set;
        this.bytes = bytes;
        this.icons = icons;
    }

    /** The package, or null when it isn't one of a format this build knows. */
    public static IconPack parse(byte[] b) {
        if (b == null || b.length > MAX || b.length < MAGIC.length + 4
                || !Arrays.equals(Arrays.copyOf(b, MAGIC.length), MAGIC)) return null;
        int start = MAGIC.length + 4;
        long n = (b[MAGIC.length] & 0xffL) | (b[MAGIC.length + 1] & 0xffL) << 8
                | (b[MAGIC.length + 2] & 0xffL) << 16 | (b[MAGIC.length + 3] & 0xffL) << 24;
        if (n > MAX_INDEX || start + n > b.length) return null;
        int end = start + (int) n;
        JSONObject index;
        try {
            index = new JSONObject(new String(b, start, (int) n, StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            return null;
        }
        if (index.optInt("format", 0) != 1) return null;
        JSONObject list = index.optJSONObject("icons");
        if (list == null) return null;
        Map<String, int[]> icons = new HashMap<>();
        for (String kind : list.keySet()) {
            JSONArray e = list.optJSONArray(kind);
            if (kind.length() > 64 || e == null || e.length() != 2) continue;
            long off = e.optLong(0, -1), len = e.optLong(1, -1);
            if (off < 0 || len < 0 || len > MAX_PICTURE) continue;
            long from = end + off;
            if (from + len > b.length) continue;
            icons.put(kind, new int[] {(int) from, (int) len});
        }
        String set = index.optString("set", "");
        return new IconPack(set.length() > 64 ? set.substring(0, 64) : set, b, icons);
    }

    /** The picture of {@code kind} (PNG or JPEG bytes), or null. */
    public byte[] get(String kind) {
        int[] r = icons.get(kind);
        if (r == null) return null;
        byte[] p = Arrays.copyOfRange(bytes, r[0], r[0] + r[1]);
        boolean png = p.length > 8 && (p[0] & 0xff) == 0x89 && p[1] == 'P' && p[2] == 'N' && p[3] == 'G';
        boolean jpg = p.length > 3 && (p[0] & 0xff) == 0xff && (p[1] & 0xff) == 0xd8 && (p[2] & 0xff) == 0xff;
        return png || jpg ? p : null;
    }

    public int size() {
        return icons.size();
    }
}
