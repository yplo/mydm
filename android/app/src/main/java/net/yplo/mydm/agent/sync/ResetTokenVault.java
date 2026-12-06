// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.sync;

import android.util.Log;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.backend.PolicyBackend;
import net.yplo.mydm.core.B64;
import net.yplo.mydm.core.SyncEngine;
import net.yplo.mydm.core.VaultSeal;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;

/**
 * The Android passcode reset token in the credential vault (PLAN.md, "Credential vault": "the
 * passcode reset token follows the same versioning"; docs/contracts/v1.md §13). Same rules as the
 * desktop admin passwords, as account {@code android_reset_token}:
 * <ul>
 *   <li>each round report the version and epoch held ({@code /device/v1/credentials/status});</li>
 *   <li>rotate when there is none yet, when a rotation was interrupted, or when the server asks
 *       (rollback or restore, an unknown version, a request or a view);</li>
 *   <li>escrow first: the new token, sealed to the vault key from the verified key manifest, is
 *       stored on the server before it is installed with {@code setResetPasswordToken}.</li>
 * </ul>
 * The token itself stays in the agent's sealed store for {@code resetPasswordWithToken} (offline
 * unlock "reset passcode"). Nothing happens without a vault key or when the backend can't hold a
 * token (not device or profile owner).
 */
public final class ResetTokenVault {
    private static final String TAG = "mdm.vault";
    public static final String ACCOUNT = "android_reset_token";
    private static final String STATE = "vault_reset_token"; // in AgentStore.config()
    private static final String SECRET = "reset_token";
    private static final SecureRandom RNG = new SecureRandom();

    private ResetTokenVault() {
    }

    /** The installed token, or null. */
    public static byte[] token(AgentStore store) throws Exception {
        return store.getSecret(SECRET);
    }

    public static void run(AgentStore store, SyncEngine.Http http, PolicyBackend backend, SyncEngine.State st, Instant now)
            throws Exception {
        if (!backend.supportsResetToken()) return; // escrowing a token that can't be installed is pointless
        JSONObject key = VaultSeal.vaultKey(st.trust.manifest(), now);
        if (key == null) return; // no vault key in the manifest: nothing to escrow to
        JSONObject cfg = store.config();
        JSONObject held = cfg.optJSONObject(STATE);
        if (held == null) held = new JSONObject();

        JSONObject acct = new JSONObject().put("account", ACCOUNT);
        if (held.has("counter")) acct.put("counter", held.getLong("counter"));
        if (held.has("epoch")) acct.put("epoch", held.getString("epoch"));
        if (held.has("pending_counter")) acct.put("pending_counter", held.getLong("pending_counter"));
        SyncEngine.Response r = http.post("/device/v1/credentials/status",
                new JSONObject().put("accounts", new JSONArray().put(acct)));
        if (r.status == 404) return; // an older server without the vault
        if (r.status != 200) throw new IllegalStateException("vault status: HTTP " + r.status);
        String reason = null;
        JSONArray told = new JSONObject(r.body).optJSONArray("accounts");
        for (int i = 0; told != null && i < told.length(); i++) {
            JSONObject a = told.getJSONObject(i);
            if (ACCOUNT.equals(a.optString("account")) && a.optBoolean("rotate")) reason = a.optString("reason", "unknown");
        }
        if (reason == null && held.has("pending_counter")) reason = "interrupted";
        if (reason == null && !held.has("counter")) reason = "initial";
        if (reason == null) return;

        // 1. Escrow the new token. Nothing changes on the device if this fails.
        byte[] token = new byte[32];
        RNG.nextBytes(token);
        String epoch = hex16();
        String deviceId = cfg.getString("device_id");
        JSONObject sealed = VaultSeal.seal(key.getString("kid"), B64.decode(key.getString("public_key")),
                VaultSeal.aad(st.trust.tenantId, deviceId, ACCOUNT), B64.encode(token).getBytes(StandardCharsets.UTF_8));
        JSONObject esc = new JSONObject().put("account", ACCOUNT).put("epoch", epoch).put("sealed", sealed).put("reason", reason);
        if (held.has("counter")) esc.put("previous_counter", held.getLong("counter"));
        SyncEngine.Response e = http.post("/device/v1/credentials/escrow", esc);
        if (e.status != 200) throw new IllegalStateException("vault escrow: HTTP " + e.status);
        long counter = new JSONObject(e.body).getLong("counter");

        // 2. Remember the attempt, then 3. install the token.
        held.put("pending_counter", counter);
        cfg.put(STATE, held);
        store.saveConfig(cfg);
        boolean ok = backend.setResetPasswordToken(token);
        if (ok) store.putSecret(SECRET, token);
        cfg = store.config();
        held = cfg.optJSONObject(STATE);
        held.remove("pending_counter");
        if (ok) {
            held.put("counter", counter);
            held.put("epoch", epoch);
        }
        cfg.put(STATE, held);
        store.saveConfig(cfg);

        // 4. Report; a lost answer is caught up by the next status report.
        JSONObject applied = new JSONObject().put("account", ACCOUNT).put("counter", counter).put("ok", ok);
        if (!ok) applied.put("detail", "setResetPasswordToken refused (not device or profile owner?)");
        try {
            http.post("/device/v1/credentials/applied", applied);
        } catch (Exception ex) {
            Log.w(TAG, "applied report lost; the next status report catches up", ex);
        }
        Log.i(TAG, "passcode reset token " + (ok ? "rotated to version " + counter : "not installed") + " (" + reason + ")");
    }

    private static String hex16() {
        byte[] b = new byte[16];
        RNG.nextBytes(b);
        return B64.hex(b);
    }
}
