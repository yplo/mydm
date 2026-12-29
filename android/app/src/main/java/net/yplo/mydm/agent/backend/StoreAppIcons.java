// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.os.Build;
import android.util.Log;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.AppIcons;
import net.yplo.mydm.core.B64;
import net.yplo.mydm.core.InstallHistory;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.SyncEngine;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Icons of the apps the App Store offers ({@code mdm.icon} of {@code android.applications@1},
 * contract §25), for apps that aren't installed yet: fetched from the content store by SHA-256 and
 * kept in the app's files under that name, so the store shows them with the server unreachable.
 * The icon of an app no policy offers any more stays while the store's history tells of the app.
 * They are decoration: one that can't be fetched or read never changes a setting's state, and the
 * store shows the category's picture instead.
 */
public final class StoreAppIcons {
    private static final String TAG = "StoreAppIcons";
    /** One download at a time: the sync round and an open store want the same files. */
    private static final ReentrantLock BUSY = new ReentrantLock();

    private StoreAppIcons() {}

    private static File dir(Context ctx) {
        return new File(ctx.getFilesDir(), "store-app-icons");
    }

    private static File file(Context ctx, String sha) {
        return new File(dir(ctx), sha + ".img");
    }

    /** Which app has which icon ({@link AppIcons#book}); in the folder, so it goes with the files. */
    private static File bookFile(Context ctx) {
        return new File(dir(ctx), "icons.json");
    }

    private static JSONObject book(Context ctx) {
        try {
            return new JSONObject(new String(Files.readAllBytes(bookFile(ctx).toPath()), StandardCharsets.UTF_8));
        } catch (IOException | RuntimeException e) {
            return new JSONObject();
        }
    }

    /** SHA-256 of the kept icons by package: also of apps only the history still tells of. */
    public static Map<String, String> byPackage(Context ctx) {
        Map<String, String> out = new HashMap<>();
        for (Map.Entry<String, AppIcons.Icon> e : AppIcons.icons(book(ctx)).entrySet()) out.put(e.getKey(), e.getValue().sha);
        return out;
    }

    /** The apps the store's history tells of. */
    private static Set<String> told(Context ctx) {
        Set<String> out = new HashSet<>();
        for (InstallHistory.Entry e : StoreHistory.list(ctx, null, true)) out.add(e.pkg);
        return out;
    }

    /** Whether an icon the store shows isn't on the phone yet. */
    public static boolean missing(Context ctx, List<PolicyMerge.Merged> settings) {
        for (AppIcons.Icon i : AppIcons.offered(settings, Build.SUPPORTED_ABIS, told(ctx)).values()) {
            if (!file(ctx, i.sha).exists()) return true;
        }
        return false;
    }

    /**
     * Remove icons the store has no app for any more and download the missing ones. Not on the main
     * thread. Whether any arrived; does nothing while another thread is at it.
     */
    public static boolean refresh(Context ctx, HttpClient http, List<PolicyMerge.Merged> settings) {
        if (!BUSY.tryLock()) return false;
        try {
            Set<String> told = told(ctx);
            Map<String, AppIcons.Icon> offered = AppIcons.offered(settings, Build.SUPPORTED_ABIS, told);
            JSONObject was = book(ctx);
            Map<String, AppIcons.Icon> kept = AppIcons.kept(was, offered, told);
            Set<String> names = new HashSet<>();
            for (AppIcons.Icon i : kept.values()) names.add(file(ctx, i.sha).getName());
            if (!kept.isEmpty()) names.add(bookFile(ctx).getName());
            File[] files = dir(ctx).listFiles();
            if (files != null) for (File f : files) {
                if (!names.contains(f.getName()) && !f.delete()) Log.w(TAG, "still there: " + f);
            }
            if (kept.isEmpty()) return false;
            Files.createDirectories(dir(ctx).toPath());
            JSONObject now = AppIcons.book(kept);
            if (!now.toString().equals(was.toString())) {
                // Moved into place, so a crash leaves the old list or the new one.
                File part = new File(dir(ctx), "icons.part");
                Files.write(part.toPath(), now.toString().getBytes(StandardCharsets.UTF_8));
                Files.move(part.toPath(), bookFile(ctx).toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
            if (http == null) return false;
            boolean arrived = false;
            for (AppIcons.Icon i : offered.values()) {
                File f = file(ctx, i.sha);
                if (f.exists()) continue;
                try {
                    http.download(i.sha, f, i.size);
                    arrived = true;
                } catch (SyncEngine.Busy b) {
                    break;
                } catch (IOException x) {
                    Log.i(TAG, "icon waits for the next sync: " + x);
                    // Offline: every other one would wait for its own timeout.
                    if (HttpClient.unreachable(x)) break;
                }
            }
            return arrived;
        } catch (IOException e) {
            Log.w(TAG, "no folder for icons: " + e);
            return false;
        } finally {
            BUSY.unlock();
        }
    }

    /**
     * The kept icon with this SHA-256 for a view of {@code px} pixels, or null when it isn't here
     * or can't be used. A file that no longer has its hash is removed, so the next sync fetches it.
     */
    public static Bitmap icon(Context ctx, String sha, int px) {
        if (sha == null) return null;
        File f = file(ctx, sha);
        if (!f.exists()) return null;
        try {
            byte[] b = f.length() > AppIcons.MAX_OFFERED_BYTES ? new byte[0] : Files.readAllBytes(f.toPath());
            if (!B64.sha256Hex(b).equals(sha)) {
                if (!f.delete()) Log.w(TAG, "still there: " + f);
                return null;
            }
            BitmapFactory.Options o = new BitmapFactory.Options();
            o.inJustDecodeBounds = true;
            BitmapFactory.decodeByteArray(b, 0, b.length, o);
            o.inSampleSize = AppIcons.sample(o.outWidth, o.outHeight, px);
            if (o.inSampleSize == 0) return null;
            o.inJustDecodeBounds = false;
            return BitmapFactory.decodeByteArray(b, 0, b.length, o);
        } catch (IOException | RuntimeException e) {
            Log.w(TAG, "icon can't be read: " + e);
            return null;
        }
    }

    /** The phone is no longer managed. */
    static void removeAll(Context ctx) {
        File[] files = dir(ctx).listFiles();
        if (files != null) for (File f : files) {
            if (!f.delete()) Log.w(TAG, "still there: " + f);
        }
    }
}
