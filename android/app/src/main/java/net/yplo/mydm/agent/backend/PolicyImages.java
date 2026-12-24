// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;

import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.B64;

import java.io.File;
import java.io.IOException;
import java.util.List;

/**
 * Pictures a setting names by SHA-256 ({@code android.branding@1}, {@code android.kiosk_home@1}):
 * fetched from the content store, checked against the hash and kept in a folder of the app's files,
 * so they are there with the server unreachable.
 */
final class PolicyImages {
    private static final long MAX_IMAGE = 30L * 1024 * 1024;
    /** Longest edge of a decoded bitmap: enough for any phone or tablet, small enough for memory. */
    private static final int MAX_EDGE = 4096;

    private final Context ctx;
    private final HttpClient http;
    private final String folder;

    PolicyImages(Context ctx, HttpClient http, String folder) {
        this.ctx = ctx;
        this.http = http;
        this.folder = folder;
    }

    private File dir() {
        File d = new File(ctx.getFilesDir(), folder);
        //noinspection ResultOfMethodCallIgnored
        d.mkdirs();
        return d;
    }

    /** The picture's file, downloaded when missing; {@code null} when it can't be fetched now. */
    File get(String sha) throws IOException {
        File f = new File(dir(), sha + ".img");
        if (f.exists()) {
            if (B64.sha256Hex(java.nio.file.Files.readAllBytes(f.toPath())).equals(sha)) return f;
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        }
        if (http == null) return null;
        try {
            http.download(sha, f, MAX_IMAGE);
        } catch (IOException e) {
            // Offline or not there yet: the next sync tries again.
            return null;
        }
        return f;
    }

    /** Remove every kept picture but these; a download under way stays while any is wanted. */
    void keep(List<String> hashes) {
        File[] files = dir().listFiles();
        if (files == null) return;
        for (File f : files) {
            String n = f.getName();
            boolean wanted = n.endsWith(".img") ? hashes.contains(n.substring(0, n.length() - 4))
                    : n.endsWith(".part") && !hashes.isEmpty();
            //noinspection ResultOfMethodCallIgnored
            if (!wanted) f.delete();
        }
    }

    static int sampleSize(int width, int height, int maxEdge) {
        int s = 1;
        while (Math.max(width, height) / s > maxEdge) s *= 2;
        return s;
    }

    /** The picture, or null when Android can't read it. */
    static Bitmap decode(File f) {
        BitmapFactory.Options o = new BitmapFactory.Options();
        o.inJustDecodeBounds = true;
        BitmapFactory.decodeFile(f.getPath(), o);
        if (o.outWidth <= 0 || o.outHeight <= 0) return null;
        BitmapFactory.Options d = new BitmapFactory.Options();
        d.inSampleSize = sampleSize(o.outWidth, o.outHeight, MAX_EDGE);
        return BitmapFactory.decodeFile(f.getPath(), d);
    }
}
