// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.format.DateUtils;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.backend.PromptGate;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.InstallPrompts;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Which app updates wait and whether the phone restarts, with <b>now</b>, <b>Later</b> and the
 * deadline ({@code mdm.install_prompts@1}, contract §56). Opened from the notification, and by the
 * agent for the last countdown on a company-owned phone. Closes when nothing is asked any more.
 */
public final class InstallPromptActivity extends AgentActivity {
    private static final String LATER = "later";
    private final Handler ui = new Handler(Looper.getMainLooper());
    private LinearLayout root;
    private TextView countdown;
    private String shown = "";
    private boolean ended;

    static Intent intent(Context ctx, boolean later) {
        return new Intent(ctx, InstallPromptActivity.class).putExtra(LATER, later)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
    }

    public static void open(Context ctx) {
        try {
            ctx.startActivity(intent(ctx, false));
        } catch (RuntimeException e) {
            android.util.Log.w("mdm.prompts", "the notification has to do", e);
        }
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        root = Ui.column(this);
        int pad = Ui.dp(this, 24);
        root.setPadding(pad, Ui.dp(this, 32), pad, pad);
        FrameLayout frame = new FrameLayout(this);
        int max = Ui.dp(this, 640);
        int width = getResources().getDisplayMetrics().widthPixels > max ? max : ViewGroup.LayoutParams.MATCH_PARENT;
        frame.addView(root, new FrameLayout.LayoutParams(width, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER_HORIZONTAL));
        androidx.core.widget.NestedScrollView sv = new androidx.core.widget.NestedScrollView(this);
        sv.setFitsSystemWindows(true);
        sv.addView(frame);
        setContentView(sv);
        if (b == null && getIntent().getBooleanExtra(LATER, false)) pickLater();
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        setIntent(i);
        if (i.getBooleanExtra(LATER, false)) pickLater();
    }

    @Override
    protected void onResume() {
        super.onResume();
        tick.run();
    }

    @Override
    protected void onPause() {
        ui.removeCallbacksAndMessages(null);
        super.onPause();
    }

    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            PromptGate.Prompt p = PromptGate.current(InstallPromptActivity.this);
            if (p == null || InstallPrompts.SNOOZED.equals(p.kind)) {
                finish();
                return;
            }
            String now = p.kind + p.names + p.restart + p.until + p.deadline + p.later.keySet();
            if (!now.equals(shown)) {
                shown = now;
                ended = false;
                render(p);
            }
            if (countdown != null) {
                long left = p.until - HttpClient.nowMs();
                countdown.setText(DateUtils.formatElapsedTime(Math.max(0, left) / 1000));
                if (left <= 0 && !ended) {
                    // The alarm may come a little late; with this screen open the end is on time.
                    ended = true;
                    PromptGate.tickSoon(InstallPromptActivity.this);
                }
            }
            ui.postDelayed(this, 1000);
        }
    };

    private void render(PromptGate.Prompt p) {
        root.removeAllViews();
        countdown = null;
        root.addView(Ui.headline(this, title(this, p)));
        TextView why = Ui.text(this, text(this, p), true);
        why.setPadding(0, Ui.dp(this, 8), 0, Ui.dp(this, 16));
        root.addView(why);
        if (InstallPrompts.COUNTDOWN.equals(p.kind)) {
            countdown = Ui.headline(this, "");
            countdown.setGravity(Gravity.CENTER_HORIZONTAL);
            countdown.setPadding(0, 0, 0, Ui.dp(this, 16));
            root.addView(countdown);
        }
        LinearLayout card = Ui.card(root);
        for (String n : p.names) card.addView(Ui.text(this, n, true));
        if (p.restart) card.addView(Ui.text(this, getString(R.string.prompt_restart_item), true));
        if (InstallPrompts.NEEDS_POWER.equals(p.kind)) return;
        MaterialButton go = Ui.button(this, getString(p.restart ? R.string.prompt_restart_now : R.string.prompt_install_now), Ui.ButtonStyle.FILLED, 0);
        go.setOnClickListener(v -> {
            PromptGate.now(this);
            finish();
        });
        root.addView(go, below());
        if (!p.later.isEmpty()) {
            MaterialButton later = Ui.button(this, getString(R.string.prompt_later), Ui.ButtonStyle.OUTLINED, 0);
            later.setOnClickListener(v -> pickLater());
            root.addView(later, below());
        }
    }

    private LinearLayout.LayoutParams below() {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = Ui.dp(this, 8);
        return lp;
    }

    private void pickLater() {
        PromptGate.Prompt p = PromptGate.current(this);
        if (p == null || p.later.isEmpty()) return;
        List<String> names = new ArrayList<>(), keys = new ArrayList<>();
        for (Map.Entry<String, Long> e : p.later.entrySet()) {
            keys.add(e.getKey());
            switch (e.getKey()) {
                case InstallPrompts.ONE_HOUR: names.add(getString(R.string.prompt_one_hour)); break;
                case InstallPrompts.FOUR_HOURS: names.add(getString(R.string.prompt_four_hours)); break;
                default: names.add(getString(R.string.prompt_tomorrow, DateUtils.formatDateTime(this, e.getValue(), DateUtils.FORMAT_SHOW_TIME)));
            }
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.prompt_later)
                .setItems(names.toArray(new String[0]), (d, which) -> {
                    if (PromptGate.later(this, keys.get(which))) finish();
                })
                .show();
    }

    /** The title of the screen and the notification. */
    static String title(Context c, PromptGate.Prompt p) {
        if (InstallPrompts.NEEDS_POWER.equals(p.kind)) return c.getString(R.string.prompt_power_title);
        return c.getString(p.restart ? R.string.prompt_restart_title : R.string.prompt_updates_title);
    }

    static String text(Context c, PromptGate.Prompt p) {
        if (InstallPrompts.NEEDS_POWER.equals(p.kind)) return c.getString(R.string.prompt_power_text, p.percent);
        if (InstallPrompts.COUNTDOWN.equals(p.kind)) {
            return c.getString(p.restart ? R.string.prompt_countdown_restart : R.string.prompt_countdown_updates,
                    DateUtils.formatDateTime(c, p.until, DateUtils.FORMAT_SHOW_TIME));
        }
        String by = DateUtils.formatDateTime(c, p.deadline, DateUtils.FORMAT_SHOW_DATE | DateUtils.FORMAT_SHOW_TIME);
        String s = c.getString(p.restart ? R.string.prompt_restart_text : R.string.prompt_updates_text, by);
        return p.later.isEmpty() ? s : s + " " + c.getResources().getQuantityString(R.plurals.prompt_left, p.snoozesLeft, p.snoozesLeft);
    }
}
