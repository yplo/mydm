// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.Activity;
import android.content.Context;
import android.graphics.drawable.GradientDrawable;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

import net.yplo.mydm.agent.R;
import net.yplo.mydm.core.KioskHome;
import net.yplo.mydm.core.KioskInstalls;
import net.yplo.mydm.launcher.KioskApps;
import net.yplo.mydm.launcher.KioskHooks;

import java.lang.ref.WeakReference;
import java.util.Set;

/**
 * The bar at the bottom of the kiosk home screen that says an app is being installed or updated
 * (docs/design/android-kiosk-launcher3.md, "Build spec: kiosk home screen options"). Only the
 * kiosk's own apps, only while {@code android.kiosk_home@1} asks for it. It can't be tapped: touches
 * go to what is under it. What it says is {@link KioskInstalls}'s decision; {@link InstallNotifications}
 * and the installer report here, from any thread.
 */
public final class KioskInstallBar {
    public static final KioskInstalls STATE = new KioskInstalls();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final Runnable DRAW = KioskInstallBar::draw;
    private static WeakReference<View> bar = new WeakReference<>(null);

    private KioskInstallBar() {}

    /** An app reached this phase; {@code percent} -1 while not known. */
    public static void report(Context ctx, String pkg, String name, KioskInstalls.Phase phase, int percent) {
        if (!KioskHome.allowed(KioskApps.config(ctx), pkg, ctx.getPackageName())) return;
        STATE.put(pkg, name, phase, percent, SystemClock.elapsedRealtime());
        refresh();
    }

    /** The install didn't start after all. */
    public static void drop(String pkg) {
        STATE.remove(pkg);
        refresh();
    }

    /** Draw the bar on the main thread. */
    public static void refresh() {
        MAIN.post(DRAW);
    }

    /** Add the bar to a new home screen (from {@link KioskHooks#onHome}). */
    public static void attach(Activity home) {
        if (home.isDestroyed()) return;
        int pad = dp(home, 12), side = dp(home, 16);
        LinearLayout box = new LinearLayout(home);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(side, pad, side, pad);
        box.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        GradientDrawable g = new GradientDrawable();
        g.setColor(0xE6202124);
        g.setCornerRadius(side);
        box.setBackground(g);
        LinearLayout line = new LinearLayout(home);
        TextView text = text(home);
        text.setEllipsize(TextUtils.TruncateAt.END);
        text.setMaxLines(2);
        line.addView(text, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        TextView percent = text(home);
        percent.setPaddingRelative(pad, 0, 0, 0);
        line.addView(percent);
        box.addView(line);
        ProgressBar p = new ProgressBar(home, null, android.R.attr.progressBarStyleHorizontal);
        p.setMax(100);
        box.addView(p, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        box.setTag(new View[] {text, percent, p});
        box.setVisibility(View.GONE);
        FrameLayout.LayoutParams at = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM);
        at.setMargins(pad, pad, pad, pad);
        box.setOnApplyWindowInsetsListener((v, i) -> {
            FrameLayout.LayoutParams l = (FrameLayout.LayoutParams) v.getLayoutParams();
            l.setMargins(pad + i.getSystemWindowInsetLeft(), pad, pad + i.getSystemWindowInsetRight(), pad + i.getSystemWindowInsetBottom());
            v.setLayoutParams(l);
            return i;
        });
        home.addContentView(box, at);
        box.requestApplyInsets();
        bar = new WeakReference<>(box);
        refresh();
    }

    private static TextView text(Context c) {
        TextView t = new TextView(c);
        t.setTextColor(0xFFFFFFFF);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        return t;
    }

    private static int dp(Context c, int v) {
        return Math.round(v * c.getResources().getDisplayMetrics().density);
    }

    private static void draw() {
        View box = bar.get();
        if (box == null) return;
        MAIN.removeCallbacks(DRAW);
        long now = SystemClock.elapsedRealtime();
        boolean on = KioskHome.showsInstalls(KioskApps.config(box.getContext()));
        KioskInstalls.Item i = on ? STATE.shown(now) : null;
        KioskHooks.dim(on ? STATE.installing() : Set.of());
        if (i == null) {
            box.setVisibility(View.GONE);
            return;
        }
        int title;
        switch (i.phase) {
            case WAITING: title = R.string.kiosk_install_waiting; break;
            case DONE: title = R.string.install_done; break;
            case FAILED: title = R.string.install_failed; break;
            case DOWNLOADING: title = R.string.install_downloading_title; break;
            default: title = R.string.install_title;
        }
        Context l = Lang.wrap(box.getContext());
        boolean runs = i.phase == KioskInstalls.Phase.DOWNLOADING || i.phase == KioskInstalls.Phase.INSTALLING;
        View[] parts = (View[]) box.getTag();
        ((TextView) parts[0]).setText(l.getString(title, i.name));
        parts[1].setVisibility(runs && i.percent >= 0 ? View.VISIBLE : View.GONE);
        ((TextView) parts[1]).setText(l.getString(R.string.install_percent, Math.max(0, i.percent)));
        parts[2].setVisibility(runs ? View.VISIBLE : View.GONE);
        ((ProgressBar) parts[2]).setIndeterminate(i.percent < 0);
        ((ProgressBar) parts[2]).setProgress(Math.max(0, i.percent));
        box.setVisibility(View.VISIBLE);
        long next = STATE.next(now);
        if (next >= 0) MAIN.postDelayed(DRAW, next + 50);
    }
}
