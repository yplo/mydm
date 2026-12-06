// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.Activity;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;

import com.github.openjson.JSONObject;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.backend.SigninManager;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.SyncEngine;

import java.nio.charset.StandardCharsets;

/**
 * Changing the person's own passwords from the status screen (docs/contracts/v1.md §19, 5 Dec
 * 2026): the screen lock goes to Android's own screen ({@link #screenLock}), and the MyDM password
 * of the person who signed in with {@code android.user_signin@1} goes to the server
 * ({@code POST /device/v1/user-password}), which checks the current password and the password
 * rules. Passwords are only held in the dialog's fields and the one request; never stored or logged.
 */
final class PasswordChange {
    private PasswordChange() {}

    /** Android's own screen to set a new PIN, pattern or password. */
    static Intent screenLock() {
        return new Intent(android.app.admin.DevicePolicyManager.ACTION_SET_NEW_PASSWORD);
    }

    /** The person who signed in with a MyDM account on this device, or null. */
    static JSONObject signedIn(AgentStore store) {
        return store.backendState().optJSONObject(SigninManager.SIGNED_IN);
    }

    /** The dialog: current password, new password twice; the server decides. */
    static void show(Activity a, String username) {
        LinearLayout box = Ui.column(a);
        int pad = Ui.dp(a, 24);
        box.setPadding(pad, Ui.dp(a, 8), pad, 0);
        TextView intro = Ui.text(a, a.getString(R.string.password_intro), true);
        intro.setPadding(0, 0, 0, Ui.dp(a, 12));
        box.addView(intro);
        TextInputEditText current = field(a, box, a.getString(R.string.password_current));
        TextInputEditText next = field(a, box, a.getString(R.string.signin_new_password));
        TextInputEditText again = field(a, box, a.getString(R.string.signin_repeat_password));
        TextView info = Ui.text(a, "", true);
        info.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        box.addView(info);
        AlertDialog d = new MaterialAlertDialogBuilder(a)
                .setTitle(R.string.password_title)
                .setView(box)
                .setPositiveButton(R.string.password_change_button, null)
                .setNegativeButton(R.string.password_cancel, null)
                .create();
        d.setOnShowListener(x -> d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String old = String.valueOf(current.getText());
            String n = String.valueOf(next.getText());
            if (old.isEmpty() || n.isEmpty()) return;
            if (!n.equals(String.valueOf(again.getText()))) {
                info.setText(R.string.signin_mismatch);
                return;
            }
            v.setEnabled(false);
            info.setText(R.string.signin_checking);
            Handler ui = new Handler(Looper.getMainLooper());
            new Thread(() -> {
                String msg = send(a, username, old, n);
                ui.post(() -> {
                    if (msg == null) {
                        d.dismiss();
                        android.widget.Toast.makeText(a, R.string.password_changed, android.widget.Toast.LENGTH_LONG).show();
                    } else {
                        info.setText(msg);
                        v.setEnabled(true);
                    }
                });
            }).start();
        }));
        d.show();
    }

    /** Sends the change; null when the server took it, else what to tell the person. */
    private static String send(Activity a, String username, String old, String n) {
        try {
            AgentStore store = AgentStore.get(a);
            JSONObject cfg = store.config();
            String cred = new String(store.getSecret("credential"), StandardCharsets.UTF_8);
            HttpClient http = new HttpClient(cfg.getString("server_url"), cfg.optString("ca_sha256", null), cred);
            JSONObject req = new JSONObject().put("username", username)
                    .put("old_password", old).put("new_password", n);
            SyncEngine.Response r = http.post("/device/v1/user-password", req);
            if (r.status / 100 != 2) return a.getString(R.string.signin_try_later);
            return message(a, new JSONObject(r.body));
        } catch (Exception e) {
            return a.getString(R.string.signin_try_later);
        }
    }

    /** The server's answer in words, or null for {@code ok}. */
    static String message(Activity a, JSONObject ans) {
        switch (ans.optString("result")) {
            case "ok":
                return null;
            case "bad_credentials":
            case "must_change":
                return a.getString(R.string.password_wrong);
            case "locked":
                return a.getString(R.string.signin_locked, (int) Math.max(1, (ans.optLong("retry_after_secs", 900) + 59) / 60));
            case "password_rejected":
                return ans.has("message") ? ans.optString("message")
                        : a.getString(R.string.signin_choose_new, ans.optInt("password_min_length", 12));
            default:
                return ans.optString("message", a.getString(R.string.password_not_allowed));
        }
    }

    private static TextInputEditText field(Activity a, LinearLayout box, String hint) {
        TextInputLayout l = new TextInputLayout(a, null, com.google.android.material.R.attr.textInputOutlinedStyle);
        l.setHint(hint);
        l.setEndIconMode(TextInputLayout.END_ICON_PASSWORD_TOGGLE);
        TextInputEditText e = new TextInputEditText(l.getContext());
        e.setSingleLine(true);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        e.setTransformationMethod(android.text.method.PasswordTransformationMethod.getInstance());
        l.addView(e);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = Ui.dp(a, 8);
        box.addView(l, lp);
        return e;
    }
}
