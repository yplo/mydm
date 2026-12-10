// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ShortcutInfo;
import android.content.pm.ShortcutManager;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Rect;
import android.graphics.drawable.Icon;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentApp;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.ui.Lang;
import net.yplo.mydm.agent.ui.StoreActivity;
import net.yplo.mydm.agent.ui.WebAppActivity;
import net.yplo.mydm.core.B64;
import net.yplo.mydm.core.WebApps;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

/**
 * {@code android.web_app@1} in offline mode (contract §28.4): a home screen shortcut with the web
 * app's own icon that opens {@link WebAppActivity}. The icon comes from the content store by
 * SHA-256, never from the site, and is kept in the app's files. Android lets an app only ask for a
 * home screen shortcut, so a required web app that has none is asked for with a notification, at
 * most once a day, and stays {@code pending}; a new icon or name reaches existing shortcuts without
 * asking. A dropped web app's shortcut is turned off, since an app can't take it off the home
 * screen.
 */
public final class WebAppShortcuts {
    /** Backend state: web app id to what its shortcut shows and when the person was last asked. */
    static final String STATE = "web_apps";
    private static final String PREFIX = "webapp-";
    private static final long ASK_EVERY_MS = 24L * 60 * 60 * 1000;
    private static final long MAX_ICON = 4L * 1024 * 1024;
    /** Adaptive icons are 108 dp with the middle 72 dp shown: at 4 px per dp. */
    private static final int ADAPTIVE = 432;
    private static final int ADAPTIVE_SHOWN = 288;

    private final Context ctx;
    private final HttpClient http;
    private final Set<String> seen = new HashSet<>();
    private final Set<String> files = new HashSet<>();

    WebAppShortcuts(Context ctx, HttpClient http) {
        this.ctx = ctx;
        this.http = http;
    }

    /** At the start of a round: nothing named yet. */
    void begin() {
        seen.clear();
        files.clear();
    }

    /** {@code kiosk}: the kiosk screen replaces the home screen, so nobody can be asked. */
    PolicyBackend.Result apply(JSONObject v, JSONObject bs, boolean kiosk) {
        WebApps.App app = WebApps.of(v);
        if (!app.usable()) return new PolicyBackend.Result("failed", "the web app has no web address");
        JSONObject all = bs.optJSONObject(STATE);
        if (all == null) all = new JSONObject();
        bs.put(STATE, all);
        seen.add(app.id);
        JSONObject state = all.optJSONObject(app.id);
        if (state == null) state = new JSONObject();
        all.put(app.id, state);
        boolean waiting = false;
        for (String sha : new String[] {shortcutIcon(app), listIcon(app)}) {
            if (sha == null) continue;
            files.add(sha + ".png");
            waiting |= !fetch(sha);
        }
        if (waiting) return new PolicyBackend.Result("pending", "waiting for the icon to download");
        ShortcutManager sm = ctx.getSystemService(ShortcutManager.class);
        ShortcutInfo have = pinned(sm, app.id);
        if (have != null) {
            ctx.getSystemService(NotificationManager.class).cancel(notificationId(app.id));
            state.remove("asked");
            boolean changed = false;
            if (!have.isEnabled()) {
                sm.enableShortcuts(Collections.singletonList(have.getId()));
                state.remove("shows");
            }
            String shows = app.title + "\n" + shortcutIcon(app);
            if (!shows.equals(state.optString("shows", ""))) {
                // Android limits updates from the background: the next round tries again.
                if (!sm.updateShortcuts(Collections.singletonList(shortcut(ctx, app)))) {
                    return new PolicyBackend.Result("pending", "waiting to update the shortcut");
                }
                state.put("shows", shows);
                changed = true;
            }
            return PolicyBackend.Result.of(changed ? "applied" : "compliant");
        }
        state.remove("shows");
        if (!app.required) return PolicyBackend.Result.of("compliant");
        if (kiosk) return new PolicyBackend.Result("unsupported", "no home screen shortcuts in kiosk mode");
        if (sm.isRequestPinShortcutSupported()) ask(app, state);
        return new PolicyBackend.Result("pending", "shortcut_not_accepted");
    }

    /** After every setting of the round: turn off what no setting names now, and old icon files. */
    void finish(JSONObject bs) {
        JSONObject all = bs.optJSONObject(STATE);
        if (all != null) {
            List<String> gone = new ArrayList<>();
            for (Iterator<String> it = all.keys(); it.hasNext(); ) {
                String id = it.next();
                if (!seen.contains(id)) gone.add(id);
            }
            disable(ctx, gone);
            for (String id : gone) all.remove(id);
            if (all.length() == 0) bs.remove(STATE);
        }
        File[] cached = dir(ctx).listFiles();
        if (cached != null) for (File f : cached) {
            //noinspection ResultOfMethodCallIgnored
            if (!files.contains(f.getName()) && !f.getName().endsWith(".part")) f.delete();
        }
    }

    /** The device is no longer managed: every web app shortcut stops working. */
    public static void removeAll(Context ctx) {
        List<String> ids = new ArrayList<>();
        for (ShortcutInfo s : ctx.getSystemService(ShortcutManager.class).getPinnedShortcuts()) {
            if (s.getId().startsWith(PREFIX)) ids.add(s.getId().substring(PREFIX.length()));
        }
        disable(ctx, ids);
        File[] cached = dir(ctx).listFiles();
        if (cached != null) for (File f : cached) {
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        }
    }

    private static void disable(Context ctx, List<String> ids) {
        if (ids.isEmpty()) return;
        List<String> shortcuts = new ArrayList<>();
        NotificationManager nm = ctx.getSystemService(NotificationManager.class);
        for (String id : ids) {
            shortcuts.add(PREFIX + id);
            nm.cancel(notificationId(id));
        }
        ctx.getSystemService(ShortcutManager.class)
                .disableShortcuts(shortcuts, Lang.wrap(ctx).getString(R.string.web_app_removed));
    }

    /** Whether the web app's shortcut is on the home screen. */
    public static boolean isPinned(Context ctx, String id) {
        return pinned(ctx.getSystemService(ShortcutManager.class), id) != null;
    }

    private static ShortcutInfo pinned(ShortcutManager sm, String id) {
        for (ShortcutInfo s : sm.getPinnedShortcuts()) if (s.getId().equals(PREFIX + id)) return s;
        return null;
    }

    /** Asks the launcher to add the shortcut; needs a screen of the agent in front. */
    public static boolean pin(Context ctx, WebApps.App app) {
        ShortcutManager sm = ctx.getSystemService(ShortcutManager.class);
        if (!sm.isRequestPinShortcutSupported()) return false;
        if (pinned(sm, app.id) != null) return true;
        // A shortcut turned off earlier and since taken off the home screen can be asked for again.
        sm.enableShortcuts(Collections.singletonList(PREFIX + app.id));
        return sm.requestPinShortcut(shortcut(ctx, app), null);
    }

    private static ShortcutInfo shortcut(Context ctx, WebApps.App app) {
        Bitmap b = adaptive(ctx, app);
        Icon icon = b == null ? Icon.createWithResource(ctx, R.mipmap.ic_launcher) : Icon.createWithAdaptiveBitmap(b);
        return new ShortcutInfo.Builder(ctx, PREFIX + app.id)
                .setShortLabel(app.title)
                .setLongLabel(app.title)
                .setIcon(icon)
                .setIntent(WebAppActivity.open(ctx, app.id))
                .build();
    }

    /** Opens the web app; the activity reads everything else from the policy the device holds. */
    public static void launch(Context ctx, String id) {
        ctx.startActivity(WebAppActivity.open(ctx, id).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
    }

    // ---- icons ----

    private static String shortcutIcon(WebApps.App app) {
        String s = app.icon("maskable", ADAPTIVE_SHOWN);
        return s != null ? s : app.icon("any", ADAPTIVE_SHOWN);
    }

    private static String listIcon(WebApps.App app) {
        return app.icon("any", 192);
    }

    /** The web app's icon for lists and Recents, or null when it isn't on the device. */
    public static Bitmap icon(Context ctx, WebApps.App app) {
        return decode(ctx, listIcon(app));
    }

    /**
     * The icon for launchers that cut their own shape: the picture fills the part they show, and its
     * corner colour the margin around it.
     */
    private static Bitmap adaptive(Context ctx, WebApps.App app) {
        Bitmap src = decode(ctx, shortcutIcon(app));
        if (src == null) return null;
        Bitmap out = Bitmap.createBitmap(ADAPTIVE, ADAPTIVE, Bitmap.Config.ARGB_8888);
        Canvas c = new Canvas(out);
        int corner = src.getPixel(0, 0);
        c.drawColor(Color.alpha(corner) == 255 ? corner : Color.WHITE);
        int m = (ADAPTIVE - ADAPTIVE_SHOWN) / 2;
        c.drawBitmap(src, null, new Rect(m, m, m + ADAPTIVE_SHOWN, m + ADAPTIVE_SHOWN),
                new Paint(Paint.FILTER_BITMAP_FLAG | Paint.ANTI_ALIAS_FLAG));
        return out;
    }

    private static Bitmap decode(Context ctx, String sha) {
        return sha == null ? null : BitmapFactory.decodeFile(new File(dir(ctx), sha + ".png").getPath());
    }

    private static File dir(Context ctx) {
        File d = new File(ctx.getFilesDir(), "web-apps");
        //noinspection ResultOfMethodCallIgnored
        d.mkdirs();
        return d;
    }

    /** Whether the icon is here, downloading it when it isn't (offline: the next sync tries again). */
    private boolean fetch(String sha) {
        File f = new File(dir(ctx), sha + ".png");
        try {
            if (f.exists()) {
                if (B64.sha256Hex(Files.readAllBytes(f.toPath())).equals(sha)) return true;
                //noinspection ResultOfMethodCallIgnored
                f.delete();
            }
            if (http == null) return false;
            http.download(sha, f, MAX_ICON);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    // ---- asking ----

    private static int notificationId(String id) {
        return ("web-app:" + id).hashCode();
    }

    private void ask(WebApps.App app, JSONObject state) {
        long now = System.currentTimeMillis();
        long last = state.optLong("asked", 0);
        if (now - last < ASK_EVERY_MS && last <= now) return;
        state.put("asked", now);
        Context l = Lang.wrap(ctx);
        PendingIntent open = PendingIntent.getActivity(ctx, notificationId(app.id), StoreActivity.addWebApp(ctx, app.id),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        String body = l.getString(R.string.web_app_add_text, app.title);
        Notification.Builder n = new Notification.Builder(ctx, AgentApp.CHANNEL)
                .setSmallIcon(R.drawable.ic_stat_shield)
                .setContentTitle(l.getString(R.string.web_app_add_title))
                .setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setContentIntent(open)
                .setAutoCancel(true);
        Bitmap b = icon(ctx, app);
        if (b != null) n.setLargeIcon(b);
        ctx.getSystemService(NotificationManager.class).notify(notificationId(app.id), n.build());
    }
}
