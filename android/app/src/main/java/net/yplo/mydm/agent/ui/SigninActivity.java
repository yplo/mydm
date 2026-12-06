// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.ActivityManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.progressindicator.LinearProgressIndicator;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.backend.SigninManager;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.core.SyncEngine;

import java.nio.charset.StandardCharsets;

/**
 * Sign in with a MyDM account ({@code android.user_signin@1}; PLAN.md, "User sign-in on enrolled
 * devices and kiosk hardening"). Held in lock task as the home app until the first person signs
 * in. The username and password go only to the MyDM server ({@code POST /device/v1/user-signin})
 * over the device's own pinned connection and are never stored. After the server accepts the
 * person the screen waits until every other setting of the policy is applied (apps installed,
 * restrictions on) before it lets them in (owner, 1 Dec 2026).
 */
public final class SigninActivity extends AgentActivity {
    public static final String ACTION_DONE = "net.yplo.mydm.agent.SIGNIN_DONE";
    /** How long the setup wait lasts before the screen says what is still open. */
    private static final long SETUP_WAIT_MS = 45 * 60 * 1000L;

    private TextInputEditText user, pass, newPass, newPass2;
    private TextView info;
    private MaterialButton go;
    private LinearProgressIndicator progress;
    private boolean wantNew;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final BroadcastReceiver done = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent i) {
            leave();
        }
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        registerReceiver(done, new IntentFilter(ACTION_DONE), Context.RECEIVER_NOT_EXPORTED);
        LinearLayout root = Ui.column(this);
        int pad = Ui.dp(this, 24);
        root.setPadding(pad, Ui.dp(this, 48), pad, pad);
        root.addView(Ui.badge(this, Ui.Tone.BUSY, 64));
        TextView title = Ui.headline(this, getString(R.string.signin_title));
        title.setPadding(0, Ui.dp(this, 16), 0, 0);
        root.addView(title);
        TextView intro = Ui.text(this, getString(R.string.signin_intro), false);
        intro.setPadding(0, Ui.dp(this, 4), 0, Ui.dp(this, 16));
        root.addView(intro);
        LinearLayout card = Ui.card(root);
        user = field(card, getString(R.string.signin_username), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        pass = field(card, getString(R.string.signin_password), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        newPass = field(card, getString(R.string.signin_new_password), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        newPass2 = field(card, getString(R.string.signin_repeat_password), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        ((View) newPass.getParent().getParent()).setVisibility(View.GONE);
        ((View) newPass2.getParent().getParent()).setVisibility(View.GONE);
        progress = new LinearProgressIndicator(this);
        progress.setIndeterminate(true);
        progress.setVisibility(View.INVISIBLE);
        card.addView(progress, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        go = Ui.button(this, getString(R.string.signin_button), Ui.ButtonStyle.FILLED, 0);
        go.setOnClickListener(v -> attempt());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = Ui.dp(this, 8);
        card.addView(go, lp);
        info = Ui.text(this, "", true);
        info.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        root.addView(info);
        // One column, at most 560 dp wide and centred on tablets and in landscape.
        android.widget.FrameLayout frame = new android.widget.FrameLayout(this);
        int max = Ui.dp(this, 560);
        int width = getResources().getDisplayMetrics().widthPixels > max ? max : android.view.ViewGroup.LayoutParams.MATCH_PARENT;
        frame.addView(root, new android.widget.FrameLayout.LayoutParams(width, android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                android.view.Gravity.CENTER_HORIZONTAL));
        androidx.core.widget.NestedScrollView sv = new androidx.core.widget.NestedScrollView(this);
        sv.setFitsSystemWindows(true);
        sv.addView(frame);
        setContentView(sv);
    }

    /** A Material outlined text field added to {@code card}; passwords get the show/hide eye. */
    private TextInputEditText field(LinearLayout card, String hint, int type) {
        TextInputLayout box = new TextInputLayout(this, null, com.google.android.material.R.attr.textInputOutlinedStyle);
        box.setHint(hint);
        TextInputEditText e = new TextInputEditText(box.getContext());
        // setSingleLine resets the input type, so it goes first; passwords are always masked.
        e.setSingleLine(true);
        e.setInputType(type);
        if ((type & InputType.TYPE_TEXT_VARIATION_PASSWORD) == InputType.TYPE_TEXT_VARIATION_PASSWORD) {
            e.setTransformationMethod(android.text.method.PasswordTransformationMethod.getInstance());
            box.setEndIconMode(TextInputLayout.END_ICON_PASSWORD_TOGGLE);
        }
        box.addView(e);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = Ui.dp(this, 12);
        card.addView(box, lp);
        return e;
    }

    @Override
    protected void onDestroy() {
        unregisterReceiver(done);
        super.onDestroy();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (AgentStore.get(this).backendState().has(SigninManager.SIGNED_IN)) {
            leave();
            return;
        }
        ActivityManager am = getSystemService(ActivityManager.class);
        if (am.getLockTaskModeState() == ActivityManager.LOCK_TASK_MODE_NONE) {
            try {
                startLockTask();
            } catch (IllegalStateException | SecurityException e) {
                // Not allowed yet: the next policy apply sets the lock-task packages.
            }
        }
    }

    @Override
    public void onBackPressed() {
        // Nothing behind this screen until someone signs in.
    }

    private void leave() {
        try {
            stopLockTask();
        } catch (RuntimeException ignored) {
            // not in lock task
        }
        finish();
    }

    private void attempt() {
        String u = String.valueOf(user.getText()).trim();
        String p = String.valueOf(pass.getText());
        String n = String.valueOf(newPass.getText());
        if (u.isEmpty() || p.isEmpty()) return;
        if (wantNew && !n.equals(String.valueOf(newPass2.getText()))) {
            info.setText(R.string.signin_mismatch);
            return;
        }
        go.setEnabled(false);
        progress.setVisibility(View.VISIBLE);
        info.setText(R.string.signin_checking);
        boolean withNew = wantNew;
        new Thread(() -> {
            String msg;
            JSONObject ok = null;
            try {
                AgentStore store = AgentStore.get(this);
                JSONObject cfg = store.config();
                String cred = new String(store.getSecret("credential"), StandardCharsets.UTF_8);
                HttpClient http = new HttpClient(cfg.getString("server_url"), cfg.optString("ca_sha256", null), cred);
                JSONObject req = new JSONObject().put("username", u).put("password", p);
                if (withNew) req.put("new_password", n);
                SyncEngine.Response r = http.post("/device/v1/user-signin", req);
                if (r.status == 404) {
                    msg = getString(R.string.signin_unavailable);
                } else if (r.status / 100 != 2) {
                    msg = getString(R.string.signin_try_later);
                } else {
                    JSONObject a = new JSONObject(r.body);
                    String res = a.optString("result");
                    switch (res) {
                        case "ok":
                            ok = a.optJSONObject("user");
                            msg = null;
                            break;
                        case "must_change":
                        case "password_rejected":
                            msg = a.has("message") ? a.optString("message")
                                    : getString(R.string.signin_choose_new, a.optInt("password_min_length", 12));
                            ui.post(this::askNew);
                            break;
                        case "bad_credentials":
                            msg = getString(R.string.signin_wrong);
                            break;
                        case "locked":
                            msg = getString(R.string.signin_locked, (int) Math.max(1, (a.optLong("retry_after_secs", 900) + 59) / 60));
                            break;
                        default:
                            msg = a.optString("message", getString(R.string.signin_not_allowed));
                    }
                }
            } catch (Exception e) {
                msg = getString(R.string.signin_try_later);
            }
            String m = msg;
            JSONObject accepted = ok;
            ui.post(() -> {
                if (accepted != null) {
                    info.setText(R.string.signin_setting_up);
                    waitForSetup(accepted, System.currentTimeMillis());
                } else {
                    info.setText(m);
                    progress.setVisibility(View.INVISIBLE);
                    go.setEnabled(true);
                }
            });
        }).start();
    }

    private void askNew() {
        wantNew = true;
        ((View) newPass.getParent().getParent()).setVisibility(View.VISIBLE);
        ((View) newPass2.getParent().getParent()).setVisibility(View.VISIBLE);
        newPass.requestFocus();
    }

    /** Settings of the last round still open (pending or failed), the sign-in itself left out. */
    private int openSettings() {
        JSONArray s = AgentStore.get(this).status().optJSONArray("settings");
        if (s == null) return 1;
        int open = 0;
        for (int i = 0; i < s.length(); i++) {
            JSONObject x = s.optJSONObject(i);
            // The sign-in itself, and a kiosk that waits for it, don't count.
            if (x == null || x.optString("type").startsWith("android.user_signin")
                    || x.optString("type").startsWith("android.kiosk")) continue;
            String st = x.optString("state");
            if ("pending".equals(st) || "failed".equals(st)) open++;
        }
        return open;
    }

    private void waitForSetup(JSONObject person, long since) {
        SyncJobService.syncNow(this);
        ui.postDelayed(() -> {
            int open = openSettings();
            if (open == 0) {
                AgentStore store = AgentStore.get(this);
                JSONObject bs = store.backendState();
                bs.put(SigninManager.SIGNED_IN, person.put("at", java.time.Instant.now().toString()));
                store.saveBackendState(bs);
                store.queueEvent("user.signed_in", java.time.Instant.now(), new JSONObject().put("user_id", person.optString("id")));
                SyncJobService.syncNow(this);
                leave();
            } else if (System.currentTimeMillis() - since > SETUP_WAIT_MS) {
                info.setText(Labels.plural(this, R.plurals.signin_still_open, open));
                progress.setVisibility(View.INVISIBLE);
                go.setEnabled(true);
            } else {
                info.setText(Labels.plural(this, R.plurals.signin_still_open, open));
                waitForSetup(person, since);
            }
        }, 15_000);
    }
}
