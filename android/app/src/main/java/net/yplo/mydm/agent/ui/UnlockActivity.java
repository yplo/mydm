// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.admin.DevicePolicyManager;
import android.os.Bundle;
import android.os.SystemClock;
import android.text.InputFilter;
import android.text.InputType;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.TextView;

import com.github.openjson.JSONObject;
import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.textfield.MaterialAutoCompleteTextView;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.backend.DpcBackend;
import net.yplo.mydm.agent.backend.OfflineCodes;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.core.Unlock;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Offline unlock screen (PLAN.md, "Offline unlock with a device-unique code"; contract unlock@1).
 * Shows the device ID and a fresh 8-digit challenge; the admin reads back the code from the
 * console. Works with no network and with a wrong clock (docs/contracts/v1.md §27): codes are
 * single-use (the challenge changes after every attempt), challenges expire after 15 minutes since
 * boot, wrong codes lock the screen with doubling delays counted the same way, and every attempt is
 * queued as an audit event for the next sync. Where the policy arms one, a break-glass code from
 * the vault works instead of the challenge, once.
 */
public final class UnlockActivity extends AgentActivity {
    private static final SecureRandom RNG = new SecureRandom();

    private AgentStore store;
    private TextView info;
    private TextView challengeView;
    private List<String> actions = new ArrayList<>();
    private TextInputEditText code;
    private TextInputLayout codeLayout;
    private MaterialAutoCompleteTextView action;
    private MaterialSwitch breakglass;
    private int selected = -1;
    private String challenge;
    private long challengeAt;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        store = AgentStore.get(this);
        // activity_unlock is one column on phones, centred on tablets and two panes in landscape
        // (layout aliases in values-land, values-sw600dp and values-sw600dp-land).
        setContent(R.layout.activity_unlock, true);
        ((MaterialToolbar) findViewById(R.id.toolbar)).setTitle(R.string.unlock_title);
        ((TextView) findViewById(R.id.device_id)).setText(store.config().optString("device_id", getString(R.string.unlock_not_enrolled)));
        challengeView = findViewById(R.id.challenge);
        info = findViewById(R.id.info);
        codeLayout = findViewById(R.id.code_layout);
        code = findViewById(R.id.code);
        action = findViewById(R.id.action);
        breakglass = findViewById(R.id.breakglass);
        breakglass.setOnCheckedChangeListener((v, on) -> codeMode(on));
        List<String> acts = new ArrayList<>(OfflineCodes.allowedActions(store.backendState()));
        // Lost mode (contract §42.2): its way out is offered while it is on, and first; otherwise never.
        acts.remove("exit_lost_mode");
        if (net.yplo.mydm.core.LostMode.active(store.lostMode())) acts.add(0, "exit_lost_mode");
        List<String> labels = new ArrayList<>();
        for (String x : acts) labels.add(actionLabel(x));
        actions = acts;
        action.setSimpleItems(labels.toArray(new String[0]));
        if (!labels.isEmpty()) {
            selected = 0;
            action.setText(labels.get(0), false);
        }
        action.setOnItemClickListener((parent, view, position, id) -> {
            selected = position;
            showBreakglass();
        });
        showBreakglass();
        code.setOnEditorActionListener((v, id, ev) -> {
            if (id == EditorInfo.IME_ACTION_DONE) {
                // A hardware Enter reports both key down and key up: one attempt, not two (each
                // attempt spends the challenge and counts toward the lockout).
                if (ev == null || ev.getAction() == android.view.KeyEvent.ACTION_DOWN) attempt();
                return true;
            }
            return false;
        });
        findViewById(R.id.unlock).setOnClickListener(v -> attempt());
        newChallenge();
    }

    private String actionLabel(String a) {
        switch (a) {
            case "exit_kiosk": return getString(R.string.unlock_exit_kiosk);
            case "unenroll": return getString(R.string.unlock_unenroll);
            case "reset_passcode": return getString(R.string.unlock_reset_passcode);
            case "exit_lost_mode": return getString(R.string.unlock_exit_lost_mode);
            default: return a;
        }
    }

    /** The break-glass choice shows only for an action with an armed code. */
    private void showBreakglass() {
        boolean armed = selected >= 0 && selected < actions.size()
                && OfflineCodes.armedCounter(store, actions.get(selected)) >= 0;
        breakglass.setVisibility(armed ? View.VISIBLE : View.GONE);
        if (!armed && breakglass.isChecked()) breakglass.setChecked(false);
    }

    /** Digits for a challenge code, letters and digits for a break-glass code. */
    private void codeMode(boolean bg) {
        int max = bg ? 23 : 8;
        code.setInputType(bg
                ? InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                : InputType.TYPE_CLASS_NUMBER);
        code.setFilters(new InputFilter[]{new InputFilter.LengthFilter(max)});
        codeLayout.setCounterMaxLength(max);
        codeLayout.setHint(bg ? R.string.unlock_breakglass_hint : R.string.unlock_code_hint);
        if (code.getText() != null) code.getText().clear();
    }

    private void newChallenge() {
        challenge = Unlock.newChallenge(RNG);
        challengeAt = SystemClock.elapsedRealtime();
        render(null);
    }

    private void render(String msg) {
        challengeView.setText(challenge.substring(0, 4) + " " + challenge.substring(4));
        info.setText(msg == null ? "" : msg);
        codeLayout.setError(null);
    }

    private void attempt() {
        JSONObject bs = store.backendState();
        long lockedMs = OfflineCodes.lockLeftMs(this, bs);
        if (lockedMs > 0) {
            store.saveBackendState(bs);
            String locked = Labels.plural(this, R.plurals.unlock_locked, lockedMs / 1000 + 1);
            render(locked);
            codeLayout.setError(locked);
            return;
        }
        long lifetimeMs = 15 * 60 * 1000L;
        int sel = selected;
        if (sel < 0 || sel >= actions.size()) return;
        String act = actions.get(sel);
        boolean bg = breakglass.getVisibility() == View.VISIBLE && breakglass.isChecked();
        String typed = String.valueOf(code.getText());
        String deviceId = store.config().optString("device_id");
        boolean ok = false;
        String reason; // English code for the audit event; `shown` is what the user reads
        int shown = 0;
        long counter = -1;
        if (bg) {
            try {
                counter = OfflineCodes.useBreakglass(store, deviceId, act, typed);
            } catch (Exception e) {
                counter = -1;
            }
            ok = counter >= 0;
            reason = ok ? null : "wrong break-glass code";
            shown = R.string.unlock_reason_wrong_breakglass;
        } else if (SystemClock.elapsedRealtime() - challengeAt > lifetimeMs) {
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
                ok = Unlock.verify(secret, deviceId, act, challenge, typed);
                reason = ok ? null : "wrong code";
                shown = R.string.unlock_reason_wrong;
            }
        }
        bs = store.backendState();
        OfflineCodes.attempted(this, bs, ok);
        store.saveBackendState(bs);
        JSONObject data = new JSONObject();
        data.put("action", act);
        data.put("via", bg ? "breakglass" : "challenge");
        if (!bg) data.put("challenge", challenge);
        if (bg && ok) data.put("counter", counter);
        if (reason != null) data.put("reason", reason);
        String event = ok ? (bg ? "offline_unlock.breakglass_used" : "offline_unlock.success") : "offline_unlock.failed";
        store.queueEvent(event, Instant.now(), data);
        if (code.getText() != null) code.getText().clear();
        if (!ok) {
            newChallenge(); // single use: a new challenge after every attempt
            render(getString(R.string.unlock_not_accepted, getString(shown)));
            codeLayout.setError(getString(shown));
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
                // Counted on the time since boot, never the clock (contract §27.1); 0 = until the
                // console ends the pause.
                OfflineCodes.pause(this, bs, minutes, minutes == 0);
                store.saveBackendState(bs);
                SyncJobService.syncNow(this);
                finish();
                break;
            }
            case "unenroll": {
                JSONObject k = store.backendState().optJSONObject("kiosk_unlock");
                boolean wipe = k == null || !"release".equals(k.optString("unenroll_mode", "wipe"));
                new Thread(() -> {
                    // Try to upload the audit event first, but never wait on it for long: a sync
                    // already running (it holds runOnce's lock) or a dead network must not hold up
                    // an offline unenroll. Offline, the event is lost with the wipe or release and
                    // the console flags the silence.
                    Thread upload = new Thread(() -> {
                        try {
                            SyncJobService.runOnce(getApplicationContext());
                        } catch (Exception ignored) {
                            // offline
                        }
                    });
                    upload.setDaemon(true);
                    upload.start();
                    try {
                        upload.join(20_000);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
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
            case "exit_lost_mode": {
                // Puts back what lost mode changed; commands that waited run at the next sync.
                if (net.yplo.mydm.agent.backend.LostModeManager.stop(this, "offline_code")) {
                    render(getString(R.string.unlock_lost_mode_ended));
                    finish();
                } else {
                    render(getString(R.string.unlock_not_available, act));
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
        net.yplo.mydm.agent.backend.WebAppShortcuts.removeAll(this);
        store.clear();
        if (dpm.isDeviceOwnerApp(getPackageName())) dpm.clearDeviceOwnerApp(getPackageName());
        else if (dpm.isProfileOwnerApp(getPackageName())) dpm.clearProfileOwner(AdminReceiver.component(this));
        runOnUiThread(this::finish);
    }
}
