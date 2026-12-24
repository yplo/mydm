// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.WallpaperManager;
import android.content.Context;
import android.graphics.Bitmap;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.net.HttpClient;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * {@code android.branding@1}: the organization's home and lock screen wallpaper (PLAN.md, "Branding
 * images"). Images come from the content store by SHA-256 and are kept in the app's files, so a
 * wallpaper the user changed comes back with the server unreachable. What was set is recorded
 * (hash and the wallpaper id Android gave it) in the backend state; a different id means someone
 * changed it, and it is set again. Dropping the setting clears the wallpaper back to the system's.
 * The boot animation is part of the system image and out of reach for a device owner app.
 */
final class BrandingManager {
    static final String STATE = "branding";

    private final Context ctx;
    private final PolicyImages images;

    BrandingManager(Context ctx, HttpClient http) {
        this.ctx = ctx;
        this.images = new PolicyImages(ctx, http, "branding");
    }

    /**
     * True when the wallpapers are only a default ({@code person_override} {@code allowed},
     * docs/design/user-settings-sync.md "Pictures"): set once for each new picture, then the
     * person's own choice is left alone.
     */
    static boolean personMayOverride(JSONObject v) {
        return "allowed".equals(v.optString("person_override", "never"));
    }

    PolicyBackend.Result apply(JSONObject v, JSONObject bs) {
        boolean asDefault = personMayOverride(v);
        WallpaperManager wm = WallpaperManager.getInstance(ctx);
        if (!wm.isWallpaperSupported()) return new PolicyBackend.Result("unsupported", "this device has no wallpaper");
        JSONObject home = v.optJSONObject("home_screen");
        JSONObject lock = v.optJSONObject("lock_screen");
        JSONObject state = bs.optJSONObject(STATE);
        if (state == null) state = new JSONObject();
        boolean changed = false;
        List<String> waiting = new ArrayList<>();
        try {
            if (home != null) {
                // Without a lock screen image, the home image goes on both.
                boolean both = lock == null;
                boolean wasSplit = state.has("lock") && both;
                int flags = both ? (WallpaperManager.FLAG_SYSTEM | WallpaperManager.FLAG_LOCK) : WallpaperManager.FLAG_SYSTEM;
                Boolean c = set(wm, home.getString("sha256"), flags, WallpaperManager.FLAG_SYSTEM, "home", state, wasSplit, asDefault);
                if (c == null) waiting.add("home screen");
                else changed |= c;
                if (both) state.remove("lock");
            } else if (state.has("home")) {
                wm.clear(WallpaperManager.FLAG_SYSTEM);
                state.remove("home");
                changed = true;
            }
            if (lock != null) {
                Boolean c = set(wm, lock.getString("sha256"), WallpaperManager.FLAG_LOCK, WallpaperManager.FLAG_LOCK, "lock", state, false, asDefault);
                if (c == null) waiting.add("lock screen");
                else changed |= c;
            } else if (home == null && state.has("lock")) {
                wm.clear(WallpaperManager.FLAG_LOCK);
                state.remove("lock");
                changed = true;
            }
        } catch (IOException e) {
            bs.put(STATE, state);
            return new PolicyBackend.Result("failed", "wallpaper: " + e.getMessage());
        }
        bs.put(STATE, state);
        prune(state);
        if (!waiting.isEmpty()) return new PolicyBackend.Result("pending", "waiting for the " + String.join(" and ", waiting) + " image to download");
        return PolicyBackend.Result.of(changed ? "applied" : "compliant");
    }

    /**
     * Set one wallpaper unless it is already ours. {@code check} is the flag whose id tells whether it
     * still is. Returns whether it changed, or {@code null} when the image isn't here yet.
     */
    private Boolean set(WallpaperManager wm, String sha, int flags, int check, String key, JSONObject state, boolean force,
            boolean asDefault) throws IOException {
        JSONObject s = state.optJSONObject(key);
        int current = wm.getWallpaperId(check);
        if (!force && s != null && sha.equals(s.optString("sha256"))
                && (asDefault || s.optInt("id", Integer.MIN_VALUE) == current)) {
            return false;
        }
        File f = images.get(sha);
        if (f == null) return null;
        Bitmap bm = PolicyImages.decode(f);
        if (bm == null) throw new IOException("the " + key + " image is not a picture Android can read");
        try {
            wm.setBitmap(bm, null, true, flags);
        } finally {
            bm.recycle();
        }
        JSONObject now = new JSONObject();
        now.put("sha256", sha);
        now.put("id", wm.getWallpaperId(check));
        state.put(key, now);
        return true;
    }

    /** Remove cached images the state no longer names. */
    private void prune(JSONObject state) {
        List<String> keep = new ArrayList<>();
        for (String k : new String[] {"home", "lock"}) {
            JSONObject s = state.optJSONObject(k);
            if (s != null) keep.add(s.optString("sha256"));
        }
        images.keep(keep);
    }

    /** The setting was dropped: the system's own wallpaper comes back. */
    void release(JSONObject bs) {
        if (!bs.has(STATE)) return;
        try {
            WallpaperManager.getInstance(ctx).clear(WallpaperManager.FLAG_SYSTEM | WallpaperManager.FLAG_LOCK);
        } catch (IOException | SecurityException e) {
            return; // retried next sync
        }
        bs.remove(STATE);
        images.keep(new ArrayList<>());
    }
}
