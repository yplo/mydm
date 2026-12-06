// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.sync;

import android.util.Log;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.backend.OfflineCodes;
import net.yplo.mydm.core.B64;
import net.yplo.mydm.core.SyncEngine;
import net.yplo.mydm.core.Unlock;
import net.yplo.mydm.core.VaultSeal;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;

/**
 * Break-glass codes in the credential vault (docs/contracts/v1.md §27.3), one per action the held
 * {@code mdm.offline_codes@1} lists, as accounts {@code breakglass:<action>}. Same order as every
 * vault item: the code is made here, sealed to the vault key and escrowed, and only then armed,
 * as a hash ({@link OfflineCodes#arm}); the code itself is never kept. A new code replaces one
 * that was used on the device ({@code used}), not armed any more, or viewed (the server asks
 * after the grace period), or after a rollback.
 */
public final class BreakglassVault {
    private static final String TAG = "mdm.vault";
    private static final String STATE = "vault_breakglass"; // in AgentStore.config(): action -> {counter, epoch, pending_counter}
    private static final SecureRandom RNG = new SecureRandom();

    private BreakglassVault() {
    }

    public static void run(AgentStore store, SyncEngine.Http http, SyncEngine.State st, Instant now) throws Exception {
        JSONObject bs = store.backendState();
        List<String> actions = OfflineCodes.breakglassActions(bs);
        OfflineCodes.keepOnly(store, actions);
        if (actions.isEmpty()) return;
        JSONObject key = VaultSeal.vaultKey(st.trust.manifest(), now);
        if (key == null) return; // no vault key in the manifest: nothing to escrow to
        JSONObject cfg = store.config();
        JSONObject all = cfg.optJSONObject(STATE);
        if (all == null) all = new JSONObject();

        JSONArray report = new JSONArray();
        for (String a : actions) {
            JSONObject held = all.optJSONObject(a);
            JSONObject acct = new JSONObject().put("account", account(a)).put("grace_hours", OfflineCodes.graceHours(bs));
            if (held != null && held.has("counter")) acct.put("counter", held.getLong("counter"));
            if (held != null && held.has("epoch")) acct.put("epoch", held.getString("epoch"));
            if (held != null && held.has("pending_counter")) acct.put("pending_counter", held.getLong("pending_counter"));
            report.put(acct);
        }
        SyncEngine.Response r = http.post("/device/v1/credentials/status", new JSONObject().put("accounts", report));
        if (r.status == 404 || r.status == 400) return; // an older server: no break-glass codes yet
        if (r.status != 200) throw new IllegalStateException("vault status: HTTP " + r.status);
        JSONArray told = new JSONObject(r.body).optJSONArray("accounts");

        for (String a : actions) {
            String reason = null;
            for (int i = 0; told != null && i < told.length(); i++) {
                JSONObject t = told.getJSONObject(i);
                if (account(a).equals(t.optString("account")) && t.optBoolean("rotate")) reason = t.optString("reason", "unknown");
            }
            JSONObject held = all.optJSONObject(a);
            if (held == null) held = new JSONObject();
            if (reason == null && held.has("pending_counter")) reason = "interrupted";
            if (reason == null && !held.has("counter")) reason = "initial";
            if (reason == null && OfflineCodes.spent(store, a)) reason = "used";
            if (reason == null && OfflineCodes.armedCounter(store, a) != held.getLong("counter")) reason = "local_change";
            if (reason == null) continue;
            try {
                rotate(store, http, st, key, a, held, reason);
            } catch (Exception e) {
                Log.w(TAG, "break-glass code for " + a + " not replaced; retried next run", e);
            }
        }
    }

    static String account(String action) {
        return "breakglass:" + action;
    }

    private static void rotate(AgentStore store, SyncEngine.Http http, SyncEngine.State st, JSONObject key,
                               String action, JSONObject held, String reason) throws Exception {
        String deviceId = store.config().getString("device_id");
        String code = Unlock.breakglassNew(RNG);
        String hash = Unlock.breakglassHash(deviceId, action, code);
        String epoch = hex16();
        JSONObject sealed = VaultSeal.seal(key.getString("kid"), B64.decode(key.getString("public_key")),
                VaultSeal.aad(st.trust.tenantId, deviceId, account(action)), code.getBytes(StandardCharsets.UTF_8));
        // 1. Escrow. Nothing is armed if this fails.
        JSONObject esc = new JSONObject().put("account", account(action)).put("epoch", epoch).put("sealed", sealed).put("reason", reason);
        if (held.has("counter")) esc.put("previous_counter", held.getLong("counter"));
        SyncEngine.Response e = http.post("/device/v1/credentials/escrow", esc);
        if (e.status != 200) throw new IllegalStateException("vault escrow: HTTP " + e.status);
        long counter = new JSONObject(e.body).getLong("counter");
        save(store, action, held.put("pending_counter", counter));
        // 2. Arm it (the old code stops working).
        boolean ok = true;
        String detail = null;
        try {
            OfflineCodes.arm(store, action, hash, counter);
        } catch (Exception ex) {
            ok = false;
            detail = "the device couldn't store the code: " + ex.getMessage();
        }
        held.remove("pending_counter");
        if (ok) {
            held.put("counter", counter);
            held.put("epoch", epoch);
        }
        save(store, action, held);
        // 3. Report; a lost answer is caught up by the next status report.
        JSONObject applied = new JSONObject().put("account", account(action)).put("counter", counter).put("ok", ok);
        if (detail != null) applied.put("detail", detail);
        try {
            http.post("/device/v1/credentials/applied", applied);
        } catch (Exception ex) {
            Log.w(TAG, "applied report lost; the next status report catches up", ex);
        }
        Log.i(TAG, "break-glass code for " + action + (ok ? " armed as version " + counter : " not armed") + " (" + reason + ")");
    }

    private static void save(AgentStore store, String action, JSONObject held) {
        JSONObject cfg = store.config();
        JSONObject all = cfg.optJSONObject(STATE);
        if (all == null) all = new JSONObject();
        all.put(action, held);
        cfg.put(STATE, all);
        store.saveConfig(cfg);
    }

    private static String hex16() {
        byte[] b = new byte[16];
        RNG.nextBytes(b);
        return B64.hex(b);
    }
}
