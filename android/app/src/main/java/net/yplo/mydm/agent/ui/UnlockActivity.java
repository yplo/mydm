package net.yplo.mydm.agent.ui;

import android.app.Activity;
import android.app.admin.DevicePolicyManager;
import android.os.Bundle;
import android.text.InputType;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Spinner;
import android.widget.TextView;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.backend.DpcBackend;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.core.Unlock;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Offline unlock screen (PLAN.md, "Offline unlock with a device-unique code"; contract unlock@1).
 * Shows the device ID and a fresh 8-digit challenge; the admin reads back the code from the
 * console. Works with no network. Codes are single-use (the challenge changes after every attempt),
 * challenges expire, wrong codes lock the screen with doubling delays, and every attempt is queued
 * as an audit event for the next sync.
 */
public final class UnlockActivity extends Activity {

    @Override
    protected void attachBaseContext(android.content.Context base) {
        super.attachBaseContext(Lang.wrap(base));
    }
    private static final SecureRandom RNG = new SecureRandom();

    private AgentStore store;
    private TextView info;
    private TextView challengeView;
    private List<String> actions = new ArrayList<>();
    private EditText code;
    private Spinner action;
    private String challenge;
    private long challengeAt;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        store = AgentStore.get(this);
        LinearLayout root = Ui.column(this);
        int pad = Ui.dp(this, 16);
        root.setPadding(pad, Ui.dp(this, 20), pad, Ui.dp(this, 24));
        root.addView(Ui.headline(this, getString(R.string.unlock_title)));
        TextView intro = Ui.text(this, getString(R.string.unlock_intro), 14, false);
        intro.setPadding(0, Ui.dp(this, 4), 0, Ui.dp(this, 16));
        root.addView(intro);

        LinearLayout ids = Ui.card(this);
        ids.addView(Ui.text(this, getString(R.string.key_device_id), 13, false));
        TextView dev = Ui.text(this, store.config().optString("device_id", getString(R.string.unlock_not_enrolled)), 15, true);
        dev.setTextIsSelectable(true);
        dev.setTypeface(android.graphics.Typeface.MONOSPACE);
        ids.addView(dev);
        ids.addView(Ui.divider(this));
        ids.addView(Ui.text(this, getString(R.string.unlock_challenge), 13, false));
        challengeView = Ui.text(this, "", 34, true);
        challengeView.setTypeface(android.graphics.Typeface.create(android.graphics.Typeface.MONOSPACE, android.graphics.Typeface.BOLD));
        challengeView.setLetterSpacing(0.08f);
        ids.addView(challengeView);
        root.addView(ids);

        LinearLayout form = Ui.card(this);
        form.addView(Ui.text(this, getString(R.string.unlock_what), 13, false));
        action = new Spinner(this);
        List<String> acts = allowedActions();
        List<String> labels = new ArrayList<>();
        for (String x : acts) labels.add(actionLabel(x));
        action.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, labels));
        actions = acts;
        form.addView(action);
        code = new EditText(this);
        code.setHint(R.string.unlock_code_hint);
        code.setInputType(InputType.TYPE_CLASS_NUMBER);
        code.setTextSize(20);
        form.addView(code);
        Button ok = Ui.button(this, getString(R.string.unlock_button), true);
        ok.setOnClickListener(v -> attempt());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = Ui.dp(this, 12);
        form.addView(ok, lp);
        root.addView(form);
        info = Ui.text(this, "", 14, true);
        root.addView(info);
        android.widget.ScrollView sv = new android.widget.ScrollView(this);
        sv.addView(root);
        setContentView(sv);
        newChallenge();
    }

    private String actionLabel(String a) {
        switch (a) {
            case "exit_kiosk": return getString(R.string.unlock_exit_kiosk);
            case "unenroll": return getString(R.string.unlock_unenroll);
            case "reset_passcode": return getString(R.string.unlock_reset_passcode);
            default: return a;
        }
    }

    /** Actions the policy allows (mdm.kiosk_unlock@1); exit_kiosk and unenroll by default. */
    private List<String> allowedActions() {
        List<String> out = new ArrayList<>();
        JSONObject cfg = store.backendState().optJSONObject("kiosk_unlock");
        JSONArray a = cfg == null ? null : cfg.optJSONArray("allowed_actions");
        if (a == null) {
            out.add("exit_kiosk");
            out.add("unenroll");
        } else {
            for (int i = 0; i < a.length(); i++) if (Unlock.ACTIONS.contains(a.optString(i))) out.add(a.optString(i));
        }
        return out;
    }

    private void newChallenge() {
        challenge = Unlock.newChallenge(RNG);
        challengeAt = System.currentTimeMillis();
        render(null);
    }

    private void render(String msg) {
        challengeView.setText(challenge.substring(0, 4) + " " + challenge.substring(4));
        info.setText(msg == null ? "" : msg);
    }

    private void attempt() {
        JSONObject bs = store.backendState();
        long now = System.currentTimeMillis();
        long lockedUntil = bs.optLong("unlock_locked_until", 0);
        if (now < lockedUntil) {
            render(Labels.plural(this, R.plurals.unlock_locked, (lockedUntil - now) / 1000 + 1));
            return;
        }
        long lifetimeMs = 15 * 60 * 1000L;
        int sel = action.getSelectedItemPosition();
        if (sel < 0 || sel >= actions.size()) return;
        String act = actions.get(sel);
        boolean ok = false;
        String reason; // English code for the audit event; `shown` is what the user reads
        int shown = 0;
        if (now - challengeAt > lifetimeMs) {
            reason = "challenge expired";
            shown = R.string.unlock_reason_expired;
        } else {
            byte[] secret;
            try {
                secret = store.getSecret("offline_secret");
            } catch (Exception e) {
                secret = null;
            }
            if (secret == null) {
                reason = "no offline secret on this device";
                shown = R.string.unlock_reason_no_secret;
            } else {
                ok = Unlock.verify(secret, store.config().optString("device_id"), act, challenge, code.getText().toString());
                reason = ok ? null : "wrong code";
                shown = R.string.unlock_reason_wrong;
            }
        }
        int failures = ok ? 0 : bs.optInt("unlock_failures", 0) + 1;
        bs.put("unlock_failures", failures);
        bs.put("unlock_locked_until", now + 1000 * Unlock.lockoutSeconds(failures, 5));
        store.saveBackendState(bs);
        JSONObject data = new JSONObject();
        data.put("action", act);
        data.put("challenge", challenge);
        if (reason != null) data.put("reason", reason);
        store.queueEvent(ok ? "offline_unlock.success" : "offline_unlock.failed", Instant.now(), data);
        code.setText("");
        if (!ok) {
            newChallenge(); // single use: a new challenge after every attempt
            render(getString(R.string.unlock_not_accepted, getString(shown)));
            return;
        }
        store.markOfflineSecretUsed();
        carryOut(act);
    }

    private void carryOut(String act) {
        switch (act) {
            case "exit_kiosk": {
                JSONObject bs = store.backendState();
                JSONObject k = bs.optJSONObject("kiosk_unlock");
                int minutes = k == null ? 30 : k.optInt("exit_minutes", 30);
                bs.put("kiosk_exit_until", minutes == 0 ? Long.MAX_VALUE : System.currentTimeMillis() + minutes * 60_000L);
                store.saveBackendState(bs);
                SyncJobService.syncNow(this);
                finish();
                break;
            }
            case "unenroll": {
                JSONObject k = store.backendState().optJSONObject("kiosk_unlock");
                boolean wipe = k == null || !"release".equals(k.optString("unenroll_mode", "wipe"));
                new Thread(() -> {
                    try {
                        SyncJobService.runOnce(getApplicationContext()); // try to upload the audit event first
                    } catch (Exception ignored) {
                        // offline: the event is lost with the wipe/release, the console flags the silence
                    }
                    DpcBackend backend = new DpcBackend(this, null);
                    if (wipe) {
                        backend.wipe();
                    } else {
                        release();
                    }
                }).start();
                break;
            }
            case "reset_passcode": {
                // Clear the passcode with the reset token kept in the vault; the user sets a new one
                // (and a policy that requires one asks for it at once).
                DpcBackend backend = new DpcBackend(this, null);
                byte[] token;
                try {
                    token = net.yplo.mydm.agent.sync.ResetTokenVault.token(store);
                } catch (Exception e) {
                    token = null;
                }
                if (token != null && backend.resetPasswordWithToken("", token)) {
                    store.queueEvent("security.passcode_reset", java.time.Instant.now(), new JSONObject().put("via", "offline_unlock"));
                    SyncJobService.syncNow(this);
                    render(getString(R.string.unlock_passcode_removed));
                } else {
                    render(getString(R.string.unlock_passcode_no_token));
                }
                break;
            }
            default:
                render(getString(R.string.unlock_not_available, act));
        }
    }

    /** Remove every control and give up device owner, keeping data (PLAN.md: "release"). */
    @SuppressWarnings("deprecation")
    private void release() {
        DevicePolicyManager dpm = getSystemService(DevicePolicyManager.class);
        store.clear();
        if (dpm.isDeviceOwnerApp(getPackageName())) dpm.clearDeviceOwnerApp(getPackageName());
        else if (dpm.isProfileOwnerApp(getPackageName())) dpm.clearProfileOwner(AdminReceiver.component(this));
        runOnUiThread(this::finish);
    }
}
