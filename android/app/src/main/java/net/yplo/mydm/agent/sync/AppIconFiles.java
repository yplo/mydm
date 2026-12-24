// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.sync;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.Drawable;
import android.util.Log;

import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.AppIcons;
import net.yplo.mydm.core.B64;
import net.yplo.mydm.core.Jcs;
import net.yplo.mydm.core.SyncEngine;

import com.github.openjson.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Icons of the installed apps for the console's app lists (docs/contracts/v1.md §62): the launcher
 * icon as Android draws it, worked out once per app version. The inventory carries its SHA-256; the
 * picture itself is sent when the server asks for it. Only apps the inventory names get one, so a
 * personal phone's own apps never do.
 */
final class AppIconFiles {
    private static final String TAG = "AppIconFiles";
    private static final int[] SIZES = {96, 48};
    /** Most times the server is asked for more in one round (20 icons each). */
    private static final int ROUNDS = 15;

    private final PackageManager pm;
    private final File dir;
    private final File index;
    private final JSONObject old;
    private final JSONObject now = new JSONObject();

    AppIconFiles(Context ctx) {
        pm = ctx.getPackageManager();
        dir = new File(ctx.getNoBackupFilesDir(), "app-icons");
        index = new File(ctx.getNoBackupFilesDir(), "app-icons.json");
        JSONObject o;
        try {
            o = new JSONObject(new String(Files.readAllBytes(index.toPath()), StandardCharsets.UTF_8));
        } catch (IOException | com.github.openjson.JSONException e) {
            o = new JSONObject();
        }
        old = o;
    }

    /** The SHA-256 of an app's icon, or null when it has none that can be used. */
    String of(ApplicationInfo app, long versionCode) {
        String key = app.packageName;
        JSONObject k = old.optJSONObject(key);
        if (k == null || k.optLong("version", -1) != versionCode
                || (k.has("icon") && !file(dir, k.getString("icon")).exists())) {
            k = new JSONObject();
            k.put("version", versionCode);
            String icon = draw(app);
            if (icon != null) k.put("icon", icon);
        }
        now.put(key, k);
        return k.has("icon") ? k.getString("icon") : null;
    }

    private static File file(File dir, String icon) {
        return new File(dir, icon + ".png");
    }

    private String draw(ApplicationInfo app) {
        try {
            Drawable d = pm.getApplicationIcon(app);
            for (int px : SIZES) {
                Bitmap b = Bitmap.createBitmap(px, px, Bitmap.Config.ARGB_8888);
                d.setBounds(0, 0, px, px);
                d.draw(new Canvas(b));
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                b.compress(Bitmap.CompressFormat.PNG, 100, out);
                b.recycle();
                if (out.size() > AppIcons.MAX_BYTES) continue;
                byte[] png = out.toByteArray();
                String sha = B64.sha256Hex(png);
                Files.createDirectories(dir.toPath());
                Files.write(file(dir, sha).toPath(), png);
                return sha;
            }
        } catch (IOException | RuntimeException | OutOfMemoryError e) {
            // Another app's picture: whatever is wrong with it, the app is listed without one.
            Log.w(TAG, "no icon for " + app.packageName + ": " + e);
        }
        return null;
    }

    /** Remember what was found and drop pictures no app has any more. */
    void save() {
        if (java.util.Arrays.equals(Jcs.canonicalize(now), Jcs.canonicalize(old))) return;
        try {
            Files.write(index.toPath(), now.toString().getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            Log.w(TAG, "icons are worked out again next time: " + e);
            return;
        }
        Set<String> used = new HashSet<>();
        for (String k : now.keySet()) used.add(now.getJSONObject(k).optString("icon") + ".png");
        File[] files = dir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (!used.contains(f.getName()) && !f.delete()) Log.w(TAG, "still there: " + f);
        }
    }

    /**
     * Send the pictures {@code answer} (to the inventory) asks for, and what the server asks for
     * after those. The next inventory asks again for what doesn't arrive.
     */
    static void send(Context ctx, HttpClient http, String answer) {
        File dir = new File(ctx.getNoBackupFilesDir(), "app-icons");
        Set<String> tried = new HashSet<>();
        try {
            for (int i = 0; i < ROUNDS; i++) {
                List<String> wanted = AppIcons.wanted(answer, tried);
                if (wanted.isEmpty()) return;
                for (String icon : wanted) {
                    File f = file(dir, icon);
                    if (!f.exists()) continue;
                    SyncEngine.Response r = http.put("/device/v1/app-icons/" + icon, "image/png",
                            Files.readAllBytes(f.toPath()));
                    // Refused for good or not wanted any more: the others still count.
                    if (r.status != 204 && r.status != 400 && r.status != 404) return;
                }
                SyncEngine.Response more = http.get("/device/v1/app-icons", null);
                if (more.status != 200) return;
                answer = more.body;
            }
        } catch (IOException e) {
            Log.i(TAG, "icons wait for the next inventory: " + e);
        }
    }
}
