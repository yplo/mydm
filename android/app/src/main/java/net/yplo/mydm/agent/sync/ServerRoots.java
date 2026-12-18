// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.sync;

import android.util.Log;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.ServerTrust;
import net.yplo.mydm.core.SyncEngine;

import java.util.Collections;
import java.util.List;

/**
 * Follows the server's root CA when it is replaced (docs/contracts/v1.md §50): the pins of a
 * verified list are added at once, and the others dropped only after the server was reached with
 * the listed ones alone, so a mistake on the server never costs the device its connection. The
 * list's revoked CA certificates are refused at once (§50.1), kept under {@code ca_revoked}.
 */
final class ServerRoots {
    private static final String TAG = "mdm.roots";

    private ServerRoots() {}

    /** After a sync: work towards the list held in {@code st}; the caller saves the state. */
    static void follow(AgentStore store, SyncEngine.State st, String credential) throws Exception {
        ServerTrust list = st.serverTrust;
        if (list == null) return;
        JSONObject cfg = store.config();
        String revoked = ServerTrust.joinPins(list.revoked, Collections.emptyList());
        String keys = ServerTrust.joinPins(list.revokedKeys, Collections.emptyList());
        if (!revoked.equals(cfg.optString("ca_revoked", "")) || !keys.equals(cfg.optString("ca_revoked_keys", ""))) {
            cfg.put("ca_revoked", revoked);
            cfg.put("ca_revoked_keys", keys);
            store.saveConfig(cfg);
            Log.i(TAG, "revoked CA certificates of the server: " + list.revoked.size() + " (list " + list.version + ")");
        }
        HttpClient.setRevoked(list.revoked, list.revokedKeys);
        if (st.serverTrustDone == list.version) return;
        List<String> held = ServerTrust.parsePins(cfg.optString("ca_sha256", ""));
        if (!held.isEmpty()) { // no pin: a lab server over plain HTTP
            String both = ServerTrust.joinPins(list.pins, held);
            if (!both.equals(cfg.optString("ca_sha256"))) {
                cfg.put("ca_sha256", both);
                store.saveConfig(cfg);
            }
            if (!list.pins.containsAll(held)) {
                String only = ServerTrust.joinPins(list.pins, Collections.emptyList());
                try {
                    new HttpClient(cfg.getString("server_url"), only, credential).get("/device/discovery", null);
                } catch (java.io.IOException e) {
                    Log.w(TAG, "the server can't be reached with its new root CAs alone; keeping the old ones", e);
                    return;
                }
                cfg.put("ca_sha256", only);
                store.saveConfig(cfg);
                Log.i(TAG, "old root CAs of the server dropped (list " + list.version + ")");
            }
        }
        st.serverTrustDone = list.version;
    }
}
