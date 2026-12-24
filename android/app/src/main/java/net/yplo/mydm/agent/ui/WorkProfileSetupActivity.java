// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.provisioning.WorkProfileSetup;

/**
 * Work profile setup on a personal phone (docs/design/android-management-modes.md, "Build spec:
 * work profiles"; contract §31). Opened by the enrollment link ({@code mydm://enroll?s=…&t=…&p=…},
 * from the {@code /mdm/byod} page) or from the status screen, where the person types the server
 * address and enrollment code. It shows the server and what the organisation can and can't see,
 * checks the server answers, and starts Android's work profile setup only when the person taps the
 * button: nothing happens without that tap, so an app that opens such a link can't enroll the phone
 * on its own. The details go to the work profile's copy of the app as admin extras and are not kept
 * on the personal side.
 */
public final class WorkProfileSetupActivity extends AgentActivity {
    private static final int SETUP = 1;
    private final Handler main = new Handler(Looper.getMainLooper());
    private LinearLayout pane;
    private String server;
    private String token;
    private String pinHex;
    private boolean fromLink;
    /**
     * The link's details across a recreation (rotation, a theme or language change): kept only in
     * this process's memory, never in the saved state, and dropped when the screen is finished.
     */
    private static String[] held;
    private TextView error;
    private MaterialButton go;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContent(R.layout.activity_work_profile_setup, true);
        ((com.google.android.material.appbar.MaterialToolbar) findViewById(R.id.toolbar)).setTitle(R.string.wp_setup_title);
        pane = findViewById(R.id.pane_main);
        Uri u = getIntent().getData();
        if (u != null && "mydm".equals(u.getScheme()) && "enroll".equals(u.getHost())) {
            server = u.getQueryParameter("s");
            token = u.getQueryParameter("t");
            pinHex = pinFromB64(u.getQueryParameter("p"));
            fromLink = server != null && token != null && server.startsWith("http");
            held = fromLink ? new String[] {server, token, pinHex} : null;
            // Which parts arrived, never their values (the token is a secret).
            android.util.Log.i("mdm.setup", "enroll link: server " + (server != null) + ", token " + (token != null)
                    + ", pin " + (pinHex != null) + ", usable " + fromLink);
        } else if (b != null && held != null) {
            // Recreated after a configuration change: the link was taken off the intent below.
            server = held[0];
            token = held[1];
            pinHex = held[2];
            fromLink = true;
        }
        // The link's details are not kept with the activity (recents, a restored task).
        getIntent().setData(null);
        render();
    }

    @Override
    protected void onDestroy() {
        if (isFinishing()) held = null;
        super.onDestroy();
    }

    static String pinFromB64(String p) {
        if (p == null || p.isEmpty()) return null;
        try {
            byte[] raw = java.util.Base64.getUrlDecoder().decode(p);
            StringBuilder sb = new StringBuilder();
            for (byte x : raw) sb.append(String.format("%02x", x));
            return raw.length == 32 ? sb.toString() : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private void render() {
        pane.removeAllViews();
        int blocked = WorkProfileSetup.blocker(this);
        LinearLayout intro = Ui.card(pane);
        intro.addView(Ui.title(this, getString(R.string.wp_setup_heading)));
        TextView lead = Ui.text(this, getString(R.string.wp_setup_lead), false);
        lead.setPadding(0, Ui.dp(this, 8), 0, 0);
        intro.addView(lead);
        if (blocked != 0) {
            TextView t = Ui.text(this, getString(blocked), true);
            t.setPadding(0, Ui.dp(this, 12), 0, 0);
            intro.addView(t);
            return;
        }

        TextInputEditText serverField = null, codeField = null;
        if (fromLink) {
            intro.addView(Ui.keyValue(this, R.drawable.ic_shield, getString(R.string.wp_setup_server), host(server)));
        } else {
            serverField = field(intro, R.string.wp_setup_server_address, InputType.TYPE_TEXT_VARIATION_URI);
            codeField = field(intro, R.string.wp_setup_code, InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        }

        pane.addView(Ui.section(this, getString(R.string.wp_privacy_can)));
        LinearLayout can = Ui.card(pane);
        for (int s : new int[] {R.string.wp_privacy_can_1, R.string.wp_privacy_can_2, R.string.wp_privacy_can_3, R.string.wp_privacy_can_4}) {
            can.addView(bullet(getString(s)));
        }
        pane.addView(Ui.section(this, getString(R.string.wp_privacy_cannot)));
        LinearLayout cannot = Ui.card(pane);
        for (int s : new int[] {R.string.wp_privacy_cannot_1, R.string.wp_privacy_cannot_2, R.string.wp_privacy_cannot_3}) {
            cannot.addView(bullet(getString(s)));
        }
        TextView remove = Ui.text(this, getString(R.string.wp_privacy_remove), false);
        remove.setPadding(Ui.dp(this, 4), 0, 0, Ui.dp(this, 16));
        pane.addView(remove);

        error = Ui.text(this, "", true);
        error.setTextColor(Ui.toneColor(this, Ui.Tone.ATTENTION));
        error.setVisibility(View.GONE);
        pane.addView(error);
        go = Ui.button(this, getString(R.string.wp_setup_button), Ui.ButtonStyle.FILLED, R.drawable.ic_work);
        final TextInputEditText sf = serverField, cf = codeField;
        go.setOnClickListener(v -> {
            if (sf != null) {
                server = normalizeServer(String.valueOf(sf.getText()));
                token = String.valueOf(cf.getText()).trim();
            }
            if (server == null || token == null || token.isEmpty()) {
                showError(getString(R.string.wp_setup_missing));
                return;
            }
            start();
        });
        pane.addView(go);
    }

    /** "mdm.example:8443" → "https://mdm.example:8443"; null when nothing usable was typed. */
    static String normalizeServer(String s) {
        s = s == null ? "" : s.trim();
        if (s.isEmpty()) return null;
        if (!s.startsWith("https://") && !s.startsWith("http://")) s = "https://" + s;
        while (s.endsWith("/")) s = s.substring(0, s.length() - 1);
        return s;
    }

    private void start() {
        go.setEnabled(false);
        error.setVisibility(View.GONE);
        final String url = server, pin = pinHex;
        new Thread(() -> {
            boolean ok;
            try {
                ok = new HttpClient(url, pin, null).get("/device/discovery", null).status == 200;
            } catch (Exception e) {
                ok = false;
            }
            final boolean reachable = ok;
            main.post(() -> {
                go.setEnabled(true);
                if (!reachable) {
                    showError(getString(R.string.wp_setup_unreachable, host(url)));
                    return;
                }
                try {
                    // The profile notice key for this copy's notices (work apps off, profile removed).
                    String noticeKey = null;
                    try {
                        noticeKey = net.yplo.mydm.agent.provisioning.WorkProfileNotices.prepare(this, url, pin);
                    } catch (Exception e) {
                        android.util.Log.w("mdm.workprofile", "no notice key; setup goes on without notices", e);
                    }
                    startActivityForResult(WorkProfileSetup.request(this, url, token, pin, noticeKey), SETUP);
                } catch (android.content.ActivityNotFoundException e) {
                    showError(getString(R.string.wp_setup_not_possible));
                }
            });
        }, "mdm-wp-check").start();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != SETUP) return;
        token = null; // the work profile's copy has it now; nothing is kept here
        if (resultCode == RESULT_OK) {
            android.widget.Toast.makeText(this, R.string.wp_setup_done, android.widget.Toast.LENGTH_LONG).show();
            finish();
        } else {
            showError(getString(R.string.wp_setup_cancelled));
            fromLink = false;
            render();
        }
    }

    private void showError(String s) {
        if (error == null) return;
        error.setText(s);
        error.setVisibility(View.VISIBLE);
    }

    private TextInputEditText field(LinearLayout parent, int hint, int variation) {
        TextInputLayout l = new TextInputLayout(this, null, com.google.android.material.R.attr.textInputOutlinedStyle);
        l.setHint(getString(hint));
        TextInputEditText e = new TextInputEditText(l.getContext());
        e.setInputType(InputType.TYPE_CLASS_TEXT | variation);
        e.setSingleLine(true);
        l.addView(e);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = Ui.dp(this, 12);
        parent.addView(l, lp);
        return e;
    }

    private TextView bullet(String s) {
        TextView t = Ui.text(this, "•  " + s, true);
        t.setPadding(0, Ui.dp(this, 4), 0, Ui.dp(this, 4));
        return t;
    }

    static String host(String url) {
        try {
            String h = Uri.parse(url).getHost();
            return h == null ? url : net.yplo.mydm.core.DeviceAddress.shown(h);
        } catch (RuntimeException e) {
            return url;
        }
    }
}
