// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.time.Duration;
import java.time.Instant;

/**
 * The signed discovery document (docs/contracts/v1.md §8). Agents that hold a key manifest use
 * only the copy in {@code signed}, verified against their trust store with a command key and a
 * recent {@code server_time}. Twin of {@code mdm_core::versions::DiscoveryDocument::open_signed}.
 */
public final class Discovery {
    /** How far {@code server_time} may be from the agent's time. */
    public static final Duration MAX_SKEW = Duration.ofHours(48);

    private Discovery() {}

    /** The verified signed copy of {@code doc}. */
    public static JSONObject openSigned(JSONObject doc, TrustStore trust, Instant now) throws VerifyException {
        JSONObject signed = doc.optJSONObject("signed");
        if (signed == null) throw new VerifyException(VerifyException.Code.MISSING_SIGNATURE, "the discovery document is not signed");
        Envelope env = Envelope.fromJson(signed);
        if (!"discovery".equals(env.type)) throw new VerifyException(VerifyException.Code.WRONG_ROLE, env.type);
        JSONObject p = trust.open(env, now);
        Instant t;
        try {
            t = Instant.parse(p.getString("server_time"));
        } catch (RuntimeException e) {
            throw new VerifyException(VerifyException.Code.PAYLOAD, "discovery without server_time");
        }
        if (Duration.between(t, now).abs().compareTo(MAX_SKEW) >= 0) {
            throw new VerifyException(VerifyException.Code.EXPIRED, "the signed discovery document is from " + t);
        }
        p.remove("signed");
        return p;
    }

    /**
     * A problem to report when the highest device API this agent speaks is deprecated or not
     * served at all, else null.
     */
    public static String warning(JSONObject signed, int[] ours) {
        JSONArray versions = signed.getJSONObject("device_api").getJSONArray("versions");
        JSONObject best = null;
        for (int i = 0; i < versions.length(); i++) {
            JSONObject v = versions.getJSONObject(i);
            for (int o : ours) {
                if (v.optInt("version") == o && (best == null || o > best.optInt("version"))) best = v;
            }
        }
        if (best == null) return "the server no longer serves a device API this agent speaks; update the agent";
        if (!"deprecated".equals(best.optString("status"))) return null;
        String sunset = best.isNull("sunset") ? "" : " on " + best.optString("sunset");
        return "the server will stop serving device API v" + best.optInt("version") + sunset + "; update the agent";
    }
}
