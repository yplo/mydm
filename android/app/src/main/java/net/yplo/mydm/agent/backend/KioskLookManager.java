// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;
import android.graphics.Bitmap;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.KioskHome;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * {@code android.kiosk_home@1}: wallpaper, grid, icon size and install bar of the multi-app kiosk's
 * home screen (docs/design/android-kiosk-launcher3.md, "Build spec: kiosk home screen options").
 * Read before {@link KioskManager} runs, which hands {@link #look} to the home screen with the
 * list of apps. The phone's own wallpaper isn't touched, so there is nothing to put back. Without a
 * multi-app kiosk the setting does nothing and counts as applied.
 */
final class KioskLookManager {
    static final String STATE = "kiosk_home";
    /** Side of the small copy of the picture that decides the labels' colour. */
    private static final int SAMPLE = 32;

    private final PolicyImages images;
    /** What the home screen gets, or null without the setting. */
    JSONObject look;

    KioskLookManager(Context ctx, HttpClient http) {
        this.images = new PolicyImages(ctx, http, "kiosk");
    }

    /** Work out {@link #look}, with the picture fetched. */
    PolicyBackend.Result prepare(JSONObject v, JSONObject bs) {
        JSONObject before = bs.optJSONObject(STATE);
        JSONObject out = new JSONObject();
        for (String k : new String[] {"columns", "rows"}) if (v.has(k)) out.put(k, v.getInt(k));
        out.put("icon_size", v.optString("icon_size", "medium"));
        out.put("show_installs", v.optBoolean("show_installs", true));
        JSONObject w = v.optJSONObject("wallpaper");
        JSONObject image = w == null ? null : w.optJSONObject("image");
        String sha = image == null ? "" : image.optString("sha256", "");
        PolicyBackend.Result problem = null;
        List<String> keep = new ArrayList<>();
        if (!sha.isEmpty()) {
            keep.add(sha);
            try {
                problem = picture(sha, before, out);
            } catch (IOException | RuntimeException e) {
                problem = new PolicyBackend.Result("failed", "wallpaper: " + e.getMessage());
            }
            if (out.has("sha256")) keep.add(out.getString("sha256"));
        }
        images.keep(keep);
        look = out;
        bs.put(STATE, new JSONObject(out.toString()));
        if (problem != null) return problem;
        return PolicyBackend.Result.of(before != null && before.toString().equals(out.toString()) ? "compliant" : "applied");
    }

    /** Put the picture into {@code out}; while a new one can't be fetched, the one before stays. */
    private PolicyBackend.Result picture(String sha, JSONObject before, JSONObject out) throws IOException {
        boolean held = before != null && before.has("wallpaper") && new File(before.getString("wallpaper")).exists();
        if (held && sha.equals(before.optString("sha256"))) {
            copy(before, out);
            return null;
        }
        File f = images.get(sha);
        if (f == null) {
            if (held) copy(before, out);
            return new PolicyBackend.Result("pending", "waiting for the wallpaper to download");
        }
        Bitmap b = PolicyImages.decode(f);
        if (b == null) return new PolicyBackend.Result("failed", "the wallpaper is not a picture Android can read");
        Bitmap small = Bitmap.createScaledBitmap(b, SAMPLE, SAMPLE, true);
        int[] px = new int[SAMPLE * SAMPLE];
        small.getPixels(px, 0, SAMPLE, 0, 0, SAMPLE, SAMPLE);
        if (small != b) small.recycle();
        b.recycle();
        out.put("wallpaper", f.getPath());
        out.put("sha256", sha);
        out.put("dark_text", KioskHome.darkText(px));
        return null;
    }

    private static void copy(JSONObject from, JSONObject to) {
        for (String k : new String[] {"wallpaper", "sha256", "dark_text"}) to.put(k, from.get(k));
    }

    /** The setting was dropped. The home screen itself is told by {@link KioskManager}. */
    void release(JSONObject bs) {
        if (bs.remove(STATE) != null) images.keep(List.of());
    }
}
