// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.ActivityManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.widget.GridLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;
import com.google.android.material.appbar.MaterialToolbar;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.backend.KioskHomeGuard;

/**
 * Kiosk home screen of single-app kiosks, and the basic grid of multi-app kiosks whose Launcher3
 * home screen kept crashing (docs/design/android-kiosk-launcher3.md, "Fallback to the basic grid"). Runs in lock task. Single-app mode starts the one app and starts
 * it again whenever the kiosk comes back to the front; multi-app mode shows only the allowed apps.
 * Seven quick taps on the left of the top bar open the offline unlock screen.
 */
public final class KioskActivity extends AgentActivity {
    public static final String ACTION_EXIT = "net.yplo.mydm.agent.KIOSK_EXIT";
    private static final int TAPS = 7;
    private static final long TAP_WINDOW_MS = 3000;

    private int taps;
    private long firstTap;
    private final BroadcastReceiver exit = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent i) {
            leave();
        }
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        registerReceiver(exit, new IntentFilter(ACTION_EXIT), Context.RECEIVER_NOT_EXPORTED);
    }

    @Override
    protected void onDestroy() {
        unregisterReceiver(exit);
        super.onDestroy();
    }

    private JSONObject config() {
        return AgentStore.get(this).backendState().optJSONObject("kiosk");
    }

    @Override
    protected void onResume() {
        super.onResume();
        JSONObject k = config();
        // The Launcher3 fork is the home screen of a multi-app kiosk (backend/KioskHomeGuard): the
        // basic grid is only used when it is switched off.
        if (k == null || k.optBoolean("suspended", false) || KioskHomeGuard.forkOn(this)) {
            leave();
            return;
        }
        ActivityManager am = getSystemService(ActivityManager.class);
        if (am.getLockTaskModeState() == ActivityManager.LOCK_TASK_MODE_NONE) {
            try {
                startLockTask();
            } catch (IllegalStateException | SecurityException e) {
                // Not allowed (yet): the next policy apply sets the lock-task packages.
            }
        }
        JSONArray apps = k.optJSONArray("apps");
        if ("single_app".equals(k.optString("mode")) && apps != null && apps.length() > 0) {
            Intent launch = getPackageManager().getLaunchIntentForPackage(apps.getString(0));
            if (launch != null) {
                startActivity(launch);
                return;
            }
        }
        showGrid(k);
    }

    private void showGrid(JSONObject k) {
        PackageManager pm = getPackageManager();
        // activity_kiosk: Material top bar, the allowed apps in a grid (@integer/kiosk_columns:
        // 4 on phones, more in landscape and on tablets) and the optional store button.
        setContent(R.layout.activity_kiosk, false);
        MaterialToolbar bar = findViewById(R.id.toolbar);
        bar.setTitle(k.optString("title", ""));
        bar.setOnTouchListener(this::cornerTap);
        // Optional store button (mdm.agent_ui@1 show_app_store, default on); opens inside lock task.
        findViewById(R.id.store).setOnClickListener(v -> startActivity(new Intent(this, StoreActivity.class)));
        GridLayout grid = findViewById(R.id.grid);
        grid.removeAllViews();
        int pad = Ui.dp(this, 8);
        JSONArray apps = k.optJSONArray("apps");
        for (int i = 0; apps != null && i < apps.length(); i++) {
            String pkg = apps.getString(i);
            Intent launch = pm.getLaunchIntentForPackage(pkg);
            if (launch == null) continue;
            LinearLayout cell = new LinearLayout(this);
            cell.setOrientation(LinearLayout.VERTICAL);
            cell.setGravity(Gravity.CENTER_HORIZONTAL);
            cell.setPadding(pad, pad * 2, pad, pad * 2);
            cell.setBackgroundResource(ripple());
            ImageView icon = new ImageView(this);
            TextView label = new TextView(this);
            try {
                Drawable d = pm.getApplicationIcon(pkg);
                icon.setImageDrawable(d);
                label.setText(pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)));
            } catch (PackageManager.NameNotFoundException e) {
                continue;
            }
            icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            int size = Ui.dp(this, 56);
            cell.addView(icon, new LinearLayout.LayoutParams(size, size));
            label.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_LabelLarge);
            label.setGravity(Gravity.CENTER);
            label.setMaxLines(2);
            label.setPadding(0, pad, 0, 0);
            cell.addView(label);
            cell.setContentDescription(label.getText());
            cell.setOnClickListener(v -> startActivity(launch));
            GridLayout.LayoutParams lp = new GridLayout.LayoutParams(
                    GridLayout.spec(GridLayout.UNDEFINED), GridLayout.spec(GridLayout.UNDEFINED, 1f));
            lp.width = 0;
            grid.addView(cell, lp);
        }
    }

    private int ripple() {
        android.util.TypedValue tv = new android.util.TypedValue();
        getTheme().resolveAttribute(android.R.attr.selectableItemBackgroundBorderless, tv, true);
        return tv.resourceId;
    }

    /** Hidden admin gesture: seven quick taps in the top-left corner. */
    private boolean cornerTap(View v, MotionEvent e) {
        if (e.getAction() != MotionEvent.ACTION_DOWN) return false;
        if (e.getX() > v.getWidth() / 4f) return false;
        long now = System.currentTimeMillis();
        if (now - firstTap > TAP_WINDOW_MS) {
            firstTap = now;
            taps = 0;
        }
        if (++taps >= TAPS) {
            taps = 0;
            startActivity(new Intent(this, UnlockActivity.class));
        }
        return true;
    }

    @Override
    @SuppressWarnings("MissingSuperCall")
    public void onBackPressed() {
        // Back does nothing in kiosk mode.
    }

    private void leave() {
        try {
            stopLockTask();
        } catch (RuntimeException ignored) {
            // not in lock task
        }
        finish();
    }
}
