// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;
import android.util.Log;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.AppDetails;
import net.yplo.mydm.core.SyncEngine;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The descriptions of the App Store's apps ({@link AppDetails}), asked for when the store opens and
 * kept in the app's files, so the store reads the same offline.
 */
public final class StoreAppDetails {
    private static final String TAG = "StoreAppDetails";
    private static final ReentrantLock BUSY = new ReentrantLock();

    private StoreAppDetails() {}

    private static File file(Context ctx) {
        return new File(ctx.getFilesDir(), "store-details.json");
    }

    public static JSONObject held(Context ctx) {
        try {
            File f = file(ctx);
            if (f.exists()) return new JSONObject(new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8));
        } catch (IOException | RuntimeException e) {
            Log.w(TAG, "descriptions can't be read: " + e);
        }
        return new JSONObject();
    }

    /** Ask for these apps when it is time. Not on the main thread. Whether anything new is here. */
    public static boolean refresh(Context ctx, HttpClient http, Set<String> wanted) {
        if (!BUSY.tryLock()) return false;
        try {
            JSONObject was = held(ctx);
            long now = System.currentTimeMillis();
            if (!AppDetails.due(was, wanted, now)) return false;
            List<JSONObject> answers = new ArrayList<>();
            try {
                for (JSONObject ask : AppDetails.requests(was, wanted)) {
                    SyncEngine.Response r = http.post("/device/v1/store/details", ask);
                    // An older server: the store shows what the policy says.
                    if (r.status == 404) {
                        answers.clear();
                        break;
                    }
                    if (r.status / 100 != 2) throw new IOException("HTTP " + r.status);
                    answers.add(new JSONObject(r.body));
                }
            } catch (IOException | RuntimeException e) {
                Log.i(TAG, "descriptions not fetched: " + e);
                answers = null;
            }
            JSONObject got = AppDetails.held(was, wanted, answers, now);
            // Moved into place, so a crash leaves the old file or the new one.
            File part = new File(ctx.getFilesDir(), "store-details.part");
            Files.write(part.toPath(), got.toString().getBytes(StandardCharsets.UTF_8));
            Files.move(part.toPath(), file(ctx).toPath(), StandardCopyOption.REPLACE_EXISTING);
            return answers != null && !answers.isEmpty();
        } catch (IOException e) {
            Log.w(TAG, "descriptions not kept: " + e);
            return false;
        } finally {
            BUSY.unlock();
        }
    }

    /** The phone is no longer managed. */
    static void removeAll(Context ctx) {
        File f = file(ctx);
        if (f.exists() && !f.delete()) Log.w(TAG, "still there: " + f);
    }
}
