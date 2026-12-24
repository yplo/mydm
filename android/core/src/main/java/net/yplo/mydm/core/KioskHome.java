// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;

/**
 * The multi-app kiosk's home screen decisions (docs/design/android-kiosk-launcher3.md), shared by
 * the agent, which writes the home screen's configuration, and the Launcher3 fork, which reads it:
 * which apps show, where each goes, and when the fork has crashed often enough to fall back to the
 * agent's basic grid. No Android APIs, so the JVM tests check them.
 *
 * <p>The configuration is {@code {"title", "apps": [package, …], "store", "settings", "unlock"}},
 * the last three being class names of the agent's screens (absent: no button). {@code "home"} holds
 * what {@code android.kiosk_home@1} asks for: {@code {"wallpaper": path, "dark_text", "columns",
 * "rows", "icon_size", "show_installs"}} (absent: the launcher's own look).
 */
public final class KioskHome {
    /** Crashes within {@link #CRASH_WINDOW_MS} that make the agent fall back to the basic grid. */
    public static final int CRASHES = 3;
    public static final long CRASH_WINDOW_MS = 10 * 60_000L;

    private KioskHome() {
    }

    /** The allowed packages in the policy's order, each once, without the agent's own package. */
    public static List<String> apps(JSONObject config, String self) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        JSONArray a = config == null ? null : config.optJSONArray("apps");
        for (int i = 0; a != null && i < a.length(); i++) {
            String p = a.optString(i, "");
            if (!p.isEmpty() && !p.equals(self)) out.add(p);
        }
        return new ArrayList<>(out);
    }

    /** Whether the home screen lists this package. No or empty configuration: nothing shows. */
    public static boolean allowed(JSONObject config, String pkg, String self) {
        return pkg != null && apps(config, self).contains(pkg);
    }

    /** The smallest square a finger hits, in dp; a cell of the grid is never smaller. */
    public static final int TOUCH_DP = 48;
    /** What the page keeps beside the grid, in dp: margins; page dots and the empty dock below it. */
    private static final int SIDE_DP = 32;
    private static final int BELOW_DP = 160;
    private static final int BELOW_LANDSCAPE_DP = 40;

    /** The look {@code android.kiosk_home@1} asks for, or null for the launcher's own. */
    public static JSONObject look(JSONObject config) {
        return config == null ? null : config.optJSONObject("home");
    }

    /** Whether the bar about installs shows. */
    public static boolean showsInstalls(JSONObject config) {
        JSONObject h = look(config);
        return h != null && h.optBoolean("show_installs", true);
    }

    /**
     * Columns and rows for the grid: what the setting asks for, else the launcher's own numbers,
     * lowered to what fits every way the screen can be held with cells a finger can hit.
     * {@code screens} holds the usable width and height in dp of each.
     */
    public static int[] grid(JSONObject home, int columns, int rows, float[][] screens) {
        int c = home == null ? 0 : home.optInt("columns", 0);
        int r = home == null ? 0 : home.optInt("rows", 0);
        c = c > 0 ? c : columns;
        r = r > 0 ? r : rows;
        for (float[] s : screens) {
            c = Math.min(c, (int) ((s[0] - SIDE_DP) / TOUCH_DP));
            r = Math.min(r, (int) ((s[1] - (s[0] > s[1] ? BELOW_LANDSCAPE_DP : BELOW_DP)) / TOUCH_DP));
        }
        // The first page's top row is the title bar: at least one row is left for apps.
        return new int[] {Math.max(c, 1), Math.max(r, 2)};
    }

    /** Icon size in dp for {@code icon_size}, from the launcher's own, never wider than its cell. */
    public static float icon(JSONObject home, float own, float cellWidth) {
        String s = home == null ? "medium" : home.optString("icon_size", "medium");
        float dp = "small".equals(s) ? own * 0.8f : "large".equals(s) ? own * 1.25f : own;
        return Math.max(16, Math.min(dp, cellWidth - 4));
    }

    /** Whether labels on a picture with these pixels (ARGB) are dark: only on a clearly light one. */
    public static boolean darkText(int[] pixels) {
        if (pixels.length == 0) return false;
        double sum = 0;
        for (int p : pixels) sum += 0.2126 * ((p >> 16) & 255) + 0.7152 * ((p >> 8) & 255) + 0.0722 * (p & 255);
        return sum / pixels.length > 180;
    }

    /** A place on the home screen: page, column and row. */
    public static final class Cell {
        public final int screen;
        public final int x;
        public final int y;

        Cell(int screen, int x, int y) {
            this.screen = screen;
            this.x = x;
            this.y = y;
        }

        @Override
        public String toString() {
            return screen + ":" + x + "," + y;
        }
    }

    /**
     * Places for {@code n} icons, filled row by row and page by page. The first page's top
     * {@code topRows} rows hold the title bar. A grid too small to hold anything gets no places.
     */
    public static List<Cell> place(int n, int columns, int rows, int topRows) {
        List<Cell> out = new ArrayList<>();
        if (columns <= 0 || rows <= 0) return out;
        int screen = 0;
        int x = 0;
        int y = Math.min(Math.max(topRows, 0), rows);
        while (out.size() < n) {
            if (y >= rows) {
                screen++;
                y = 0;
                x = 0;
                continue;
            }
            out.add(new Cell(screen, x, y));
            if (++x >= columns) {
                x = 0;
                y++;
            }
        }
        return out;
    }

    /**
     * The crash record with one more crash of the home screen at {@code elapsed} (time since boot)
     * in boot {@code boot}: crashes of another boot or older than the window are dropped.
     */
    public static JSONObject crashed(JSONObject record, String boot, long elapsed) {
        JSONArray kept = new JSONArray();
        if (record != null && boot != null && boot.equals(record.optString("boot", null))) {
            JSONArray t = record.optJSONArray("times");
            for (int i = 0; t != null && i < t.length(); i++) {
                long at = t.optLong(i, -1);
                if (at >= 0 && at <= elapsed && elapsed - at < CRASH_WINDOW_MS) kept.put(at);
            }
        }
        kept.put(elapsed);
        return new JSONObject().put("boot", boot == null ? "" : boot).put("times", kept);
    }

    /** Whether the record holds enough recent crashes to use the basic grid instead. */
    public static boolean fallBack(JSONObject record) {
        JSONArray t = record == null ? null : record.optJSONArray("times");
        return t != null && t.length() >= CRASHES;
    }

    /** Whether a stack trace comes from the home screen: a frame of the fork's code. */
    public static boolean fromHome(StackTraceElement[] frames) {
        if (frames == null) return false;
        for (StackTraceElement f : frames) {
            String c = f.getClassName();
            if (c.startsWith("com.android.launcher3.") || c.startsWith("net.yplo.mydm.launcher.")) return true;
        }
        return false;
    }

    /** {@link #fromHome(StackTraceElement[])} for the throwable and each of its causes. */
    public static boolean fromHome(Throwable t) {
        for (int i = 0; t != null && i < 10; i++, t = t.getCause()) {
            if (fromHome(t.getStackTrace())) return true;
        }
        return false;
    }
}
