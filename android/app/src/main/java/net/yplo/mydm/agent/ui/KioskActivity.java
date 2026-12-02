package net.yplo.mydm.agent.ui;

import android.app.Activity;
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
import android.widget.ScrollView;
import android.widget.TextView;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;

/**
 * Kiosk home screen (PLAN.md, "Kiosk launcher app"; basic launcher of the month-1 MVP, replaced by
 * the Launcher3 fork in phase 4). Runs in lock task. Single-app mode starts the one app and starts
 * it again whenever the kiosk comes back to the front; multi-app mode shows only the allowed apps.
 * Seven quick taps in the top-left corner open the offline unlock screen.
 */
public final class KioskActivity extends Activity {

    @Override
    protected void attachBaseContext(android.content.Context base) {
        super.attachBaseContext(Lang.wrap(base));
    }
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
        if (k == null || k.optBoolean("suspended", false)) {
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
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);
        TextView title = new TextView(this);
        title.setText(k.optString("title", ""));
        title.setTextSize(22);
        title.setOnTouchListener(this::cornerTap);
        title.setMinHeight(pad * 4);
        root.addView(title);
        // Optional store button (mdm.agent_ui@1 show_app_store, default on); opens inside lock task.
        android.widget.Button store = new android.widget.Button(this);
        store.setText(R.string.app_store);
        store.setOnClickListener(v -> startActivity(new Intent(this, StoreActivity.class)));
        root.addView(store);
        GridLayout grid = new GridLayout(this);
        grid.setColumnCount(4);
        JSONArray apps = k.optJSONArray("apps");
        for (int i = 0; apps != null && i < apps.length(); i++) {
            String pkg = apps.getString(i);
            Intent launch = pm.getLaunchIntentForPackage(pkg);
            if (launch == null) continue;
            LinearLayout cell = new LinearLayout(this);
            cell.setOrientation(LinearLayout.VERTICAL);
            cell.setGravity(Gravity.CENTER_HORIZONTAL);
            cell.setPadding(pad / 2, pad / 2, pad / 2, pad / 2);
            ImageView icon = new ImageView(this);
            TextView label = new TextView(this);
            try {
                Drawable d = pm.getApplicationIcon(pkg);
                icon.setImageDrawable(d);
                label.setText(pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)));
            } catch (PackageManager.NameNotFoundException e) {
                continue;
            }
            int size = pad * 4;
            cell.addView(icon, new LinearLayout.LayoutParams(size, size));
            label.setGravity(Gravity.CENTER);
            cell.addView(label);
            cell.setOnClickListener(v -> startActivity(launch));
            grid.addView(cell);
        }
        root.addView(grid);
        ScrollView sv = new ScrollView(this);
        sv.addView(root);
        setContentView(sv);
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
