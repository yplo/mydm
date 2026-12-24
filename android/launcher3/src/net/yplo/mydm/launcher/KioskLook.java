// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.launcher;

import android.app.Activity;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.ColorFilter;
import android.graphics.Matrix;
import android.graphics.Paint;
import android.graphics.PixelFormat;
import android.graphics.Point;
import android.graphics.Rect;
import android.graphics.drawable.Drawable;
import android.util.DisplayMetrics;
import android.util.Log;

import com.android.launcher3.util.DisplayController;
import com.android.launcher3.util.WindowBounds;

import com.github.openjson.JSONObject;

import net.yplo.mydm.core.KioskHome;

import java.util.ArrayList;
import java.util.List;

/**
 * The look {@code android.kiosk_home@1} gives the kiosk home screen (docs/design/android-kiosk-launcher3.md,
 * "Build spec: kiosk home screen options"): the grid and icon size {@code InvariantDeviceProfile}
 * takes, the picture drawn behind the apps by the launcher itself (the phone's own wallpaper is
 * never touched) and whether labels on it are dark. No setting: Launcher3's own look.
 */
public final class KioskLook {
    private static final String TAG = "mdm.kiosk";
    /** {@code WallpaperColors.HINT_SUPPORTS_DARK_TEXT}, public since Android 12. */
    private static final int DARK_TEXT = 1;

    public final int columns;
    public final int rows;
    private final JSONObject home;
    private final float cellWidth;

    private KioskLook(JSONObject home, int columns, int rows, float cellWidth) {
        this.home = home;
        this.columns = columns;
        this.rows = rows;
        this.cellWidth = cellWidth;
    }

    /** The grid the setting asks for, or null when it leaves the grid and the icons alone. */
    public static KioskLook grid(Context c, DisplayController.Info info, int columns, int rows) {
        JSONObject home = KioskHome.look(KioskApps.config(c));
        if (home == null || !(home.has("columns") || home.has("rows")
                || !"medium".equals(home.optString("icon_size", "medium")))) return null;
        float density = info.getDensityDpi() / (float) DisplayMetrics.DENSITY_DEFAULT;
        List<float[]> screens = new ArrayList<>();
        float narrowest = Float.MAX_VALUE;
        for (WindowBounds b : info.supportedBounds) {
            Point s = b.availableSize;
            screens.add(new float[] {s.x / density, s.y / density});
            narrowest = Math.min(narrowest, s.x / density);
        }
        int[] g = KioskHome.grid(home, columns, rows, screens.toArray(new float[0][]));
        return new KioskLook(home, g[0], g[1], screens.isEmpty() ? Float.MAX_VALUE : narrowest / g[0]);
    }

    /** The icon sizes (dp, one per way of holding the screen) for this grid. */
    public float[] icons(float[] own) {
        float[] out = own.clone();
        for (int i = 0; i < out.length; i++) out[i] = KioskHome.icon(home, own[i], cellWidth);
        return out;
    }

    /** The wallpaper colour hints for the launcher's theme: the kiosk picture's, when it has one. */
    public static int colorHints(Context c, int hints) {
        JSONObject home = KioskHome.look(KioskApps.config(c));
        if (home == null || !home.has("wallpaper")) return hints;
        return home.optBoolean("dark_text", false) ? DARK_TEXT : 0;
    }

    /** Draw the kiosk's picture behind the apps; without one the phone's wallpaper shows. */
    static void background(Activity launcher) {
        JSONObject home = KioskHome.look(KioskApps.config(launcher));
        String path = home == null ? "" : home.optString("wallpaper", "");
        if (path.isEmpty()) return;
        DisplayMetrics m = launcher.getResources().getDisplayMetrics();
        Bitmap b = null;
        try {
            b = decode(path, Math.max(m.widthPixels, m.heightPixels));
        } catch (RuntimeException | OutOfMemoryError e) {
            Log.w(TAG, "cannot read the kiosk's wallpaper", e);
        }
        if (b != null) launcher.getWindow().setBackgroundDrawable(new Cover(b));
    }

    private static Bitmap decode(String path, int edge) {
        BitmapFactory.Options o = new BitmapFactory.Options();
        o.inJustDecodeBounds = true;
        BitmapFactory.decodeFile(path, o);
        if (o.outWidth <= 0 || o.outHeight <= 0) return null;
        int s = 1;
        // Half the size as long as the shorter side still covers the screen, and never too much memory.
        while (Math.min(o.outWidth, o.outHeight) / (s * 2) >= edge) s *= 2;
        while (Math.max(o.outWidth, o.outHeight) / s > 4096) s *= 2;
        BitmapFactory.Options d = new BitmapFactory.Options();
        d.inSampleSize = s;
        return BitmapFactory.decodeFile(path, d);
    }

    /** A picture that fills the window, centred, with what doesn't fit cut off. */
    private static final class Cover extends Drawable {
        private final Bitmap picture;
        private final Paint paint = new Paint(Paint.FILTER_BITMAP_FLAG);
        private final Matrix matrix = new Matrix();

        Cover(Bitmap picture) {
            this.picture = picture;
        }

        @Override
        protected void onBoundsChange(Rect b) {
            float s = Math.max(b.width() / (float) picture.getWidth(), b.height() / (float) picture.getHeight());
            matrix.setScale(s, s);
            matrix.postTranslate(b.left + (b.width() - picture.getWidth() * s) / 2,
                    b.top + (b.height() - picture.getHeight() * s) / 2);
        }

        @Override
        public void draw(Canvas c) {
            c.drawBitmap(picture, matrix, paint);
        }

        @Override
        public void setAlpha(int alpha) {
            paint.setAlpha(alpha);
        }

        @Override
        public void setColorFilter(ColorFilter f) {
            paint.setColorFilter(f);
        }

        @Override
        @SuppressWarnings("deprecation")
        public int getOpacity() {
            return PixelFormat.TRANSLUCENT;
        }
    }
}
