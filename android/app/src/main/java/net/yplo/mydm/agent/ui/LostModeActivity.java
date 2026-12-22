// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.ActivityManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.media.AudioAttributes;
import android.media.AudioManager;
import android.media.Ringtone;
import android.media.RingtoneManager;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowManager;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.github.openjson.JSONObject;
import com.google.android.material.button.MaterialButton;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.core.LostMode;

/**
 * The lost-mode screen (docs/contracts/v1.md §42.2): the message from IT, the phone number with a
 * call button, and nothing else. It is the home app and runs in lock task, so it comes back after
 * every restart (BootReceiver) and Back does nothing. Seven quick taps on the title open the
 * offline unlock screen, where an {@code exit_lost_mode} code ends it.
 */
public final class LostModeActivity extends AgentActivity {
    public static final String ACTION_END = "net.yplo.mydm.agent.LOST_MODE_END";
    private static final int TAPS = 7;
    private static final long TAP_WINDOW_MS = 3000;
    private static final long SOUND_MS = 2 * 60_000L;

    private int taps;
    private long firstTap;
    private Ringtone alarm;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final BroadcastReceiver end = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent i) {
            leave();
        }
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        registerReceiver(end, new IntentFilter(ACTION_END), Context.RECEIVER_NOT_EXPORTED);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        if (android.os.Build.VERSION.SDK_INT >= 27) {
            setShowWhenLocked(true);
            setTurnScreenOn(true);
        } else {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED | WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON);
        }
    }

    @Override
    protected void onDestroy() {
        unregisterReceiver(end);
        stopSound();
        super.onDestroy();
    }

    @Override
    protected void onResume() {
        super.onResume();
        AgentStore store = AgentStore.get(this);
        JSONObject st = store.lostMode();
        if (!LostMode.active(st)) {
            leave();
            return;
        }
        ActivityManager am = getSystemService(ActivityManager.class);
        if (am.getLockTaskModeState() == ActivityManager.LOCK_TASK_MODE_NONE) {
            try {
                startLockTask();
            } catch (IllegalStateException | SecurityException e) {
                // Not allowed (yet): LostModeManager.enforce sets the lock task packages.
            }
        }
        show(st);
        if (st.optBoolean("sound_pending", false)) {
            st.remove("sound_pending");
            store.saveLostMode(st);
            playSound();
        }
    }

    private void show(JSONObject st) {
        int pad = Ui.dp(this, 24);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setGravity(Gravity.CENTER);
        col.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        boolean contactLoss = LostMode.contactLoss(st);
        title.setText(contactLoss ? R.string.contact_loss_title : R.string.lost_mode_title);
        title.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_HeadlineMedium);
        title.setGravity(Gravity.CENTER);
        title.setOnTouchListener(this::titleTap);
        col.addView(title);

        TextView msg = new TextView(this);
        msg.setText(LostMode.message(st));
        msg.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyLarge);
        msg.setGravity(Gravity.CENTER);
        msg.setPadding(0, pad, 0, pad);
        col.addView(msg);

        String phone = LostMode.phone(st);
        if (phone != null) {
            TextView num = new TextView(this);
            num.setText(phone);
            num.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleLarge);
            num.setGravity(Gravity.CENTER);
            col.addView(num);
            if (getPackageManager().hasSystemFeature(android.content.pm.PackageManager.FEATURE_TELEPHONY)) {
                MaterialButton call = new MaterialButton(this);
                call.setText(R.string.lost_mode_call);
                call.setOnClickListener(v -> {
                    try {
                        startActivity(new Intent(Intent.ACTION_DIAL, Uri.fromParts("tel", phone, null)));
                    } catch (RuntimeException ignored) {
                        // no dialer allowed in lock task
                    }
                });
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
                lp.topMargin = pad / 2;
                col.addView(call, lp);
            }
        }
        if (contactLoss) {
            // Locked for want of contact (contract §57): nothing about location, but a way to try again.
            MaterialButton retry = new MaterialButton(this);
            retry.setText(R.string.contact_lock_retry);
            retry.setOnClickListener(v -> net.yplo.mydm.agent.sync.SyncJobService.syncNow(this));
            LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            rp.topMargin = pad;
            col.addView(retry, rp);
            setContentView(col);
            return;
        }
        String foot = LostMode.footnote(st);
        TextView note = new TextView(this);
        note.setText(foot != null ? foot + "\n\n" + getString(R.string.lost_mode_reporting) : getString(R.string.lost_mode_reporting));
        note.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall);
        note.setGravity(Gravity.CENTER);
        note.setPadding(0, pad * 2, 0, 0);
        col.addView(note);
        setContentView(col);
    }

    private void playSound() {
        try {
            AudioManager audio = getSystemService(AudioManager.class);
            audio.setStreamVolume(AudioManager.STREAM_ALARM, audio.getStreamMaxVolume(AudioManager.STREAM_ALARM), 0);
            alarm = RingtoneManager.getRingtone(this, RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM));
            if (alarm == null) return;
            alarm.setAudioAttributes(new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM).build());
            alarm.play();
            main.postDelayed(this::stopSound, SOUND_MS);
        } catch (RuntimeException ignored) {
            // no alarm sound on this device
        }
    }

    private void stopSound() {
        if (alarm != null) {
            alarm.stop();
            alarm = null;
        }
    }

    /** Hidden admin gesture: seven quick taps on the title. */
    private boolean titleTap(View v, MotionEvent e) {
        if (e.getAction() != MotionEvent.ACTION_DOWN) return false;
        long now = System.currentTimeMillis();
        if (now - firstTap > TAP_WINDOW_MS) {
            firstTap = now;
            taps = 0;
        }
        if (++taps >= TAPS) {
            taps = 0;
            stopSound();
            startActivity(new Intent(this, UnlockActivity.class));
        }
        return true;
    }

    @Override
    @SuppressWarnings("MissingSuperCall")
    public void onBackPressed() {
        // Back does nothing in lost mode.
    }

    private void leave() {
        stopSound();
        try {
            stopLockTask();
        } catch (RuntimeException ignored) {
            // not in lock task
        }
        finish();
    }
}
