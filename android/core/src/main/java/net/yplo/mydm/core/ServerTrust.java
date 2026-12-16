// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;

/**
 * The signed list of root CAs a device trusts its server by ({@code server_trust@1},
 * docs/contracts/v1.md §50), the Java twin of {@code mdm_core::server_trust}. The agent trusts the
 * listed roots at once, and drops others only after a connection with the listed ones alone.
 */
public final class ServerTrust {
    public static final String FORMAT = "server_trust@1";

    public final long version;
    public final String payloadSha256;
    /** SHA-256 (lowercase hex) of the roots to trust, as listed. */
    public final List<String> pins;

    private ServerTrust(long version, String payloadSha256, List<String> pins) {
        this.version = version;
        this.payloadSha256 = payloadSha256;
        this.pins = Collections.unmodifiableList(pins);
    }

    /** Check a list against the held key manifest and the list held now; null when it is that one. */
    public static ServerTrust accept(TrustStore trust, ServerTrust held, Envelope env, Instant now) throws VerifyException {
        if (!"server_trust".equals(env.type)) throw new VerifyException(VerifyException.Code.WRONG_ROLE, env.type);
        JSONObject p = trust.open(env, now);
        if (!FORMAT.equals(p.optString("format"))) throw new VerifyException(VerifyException.Code.PAYLOAD, "unsupported format");
        if (!trust.tenantId.equals(p.optString("tenant_id"))) throw new VerifyException(VerifyException.Code.WRONG_TENANT, "server_trust");
        long version = p.optLong("version", 0);
        String sha = env.payloadSha256();
        if (held != null) {
            if (version < held.version) throw new VerifyException(VerifyException.Code.DOWNGRADE, "server_trust " + version + " < " + held.version);
            if (version == held.version) {
                if (held.payloadSha256.equals(sha)) return null;
                throw new VerifyException(VerifyException.Code.CONFLICT, "server_trust " + version);
            }
        }
        if (version < 1) throw new VerifyException(VerifyException.Code.PAYLOAD, "version must be at least 1");
        List<String> pins = new ArrayList<>();
        for (JSONObject r : SyncEngine.objects(p.optJSONArray("roots"))) {
            String pin = r.optString("sha256").toLowerCase(java.util.Locale.ROOT);
            if (!pin.equals(pemSha256(r.optString("certificate_pem")))) {
                throw new VerifyException(VerifyException.Code.PAYLOAD, "a root's hash is not that of its certificate");
            }
            String status = r.optString("status");
            if ("active".equals(status) || "next".equals(status) || "retiring".equals(status)) pins.add(pin);
        }
        if (pins.isEmpty()) throw new VerifyException(VerifyException.Code.PAYLOAD, "the list names no usable root");
        return new ServerTrust(version, sha, pins);
    }

    private static String pemSha256(String pem) {
        StringBuilder b = new StringBuilder();
        boolean in = false;
        for (String line : pem.split("\r?\n")) {
            String l = line.trim();
            if (l.startsWith("-----END")) break;
            if (in) b.append(l);
            if (l.equals("-----BEGIN CERTIFICATE-----")) in = true;
        }
        if (b.length() == 0) return "";
        try {
            return B64.sha256Hex(java.util.Base64.getDecoder().decode(b.toString()));
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    /**
     * Pins kept as one string, separated by commas: what an agent stores under {@code ca_sha256},
     * where a single pin has always been.
     */
    public static List<String> parsePins(String joined) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        if (joined != null) {
            for (String p : joined.split(",")) {
                String t = p.trim().toLowerCase(java.util.Locale.ROOT);
                if (!t.isEmpty()) out.add(t);
            }
        }
        return new ArrayList<>(out);
    }

    /** {@code first} and then {@code more}, each pin once, in the form of {@link #parsePins}. */
    public static String joinPins(List<String> first, List<String> more) {
        LinkedHashSet<String> out = new LinkedHashSet<>(first);
        out.addAll(more);
        return String.join(",", out);
    }

    public JSONObject toJson() {
        JSONObject o = new JSONObject();
        o.put("version", version);
        o.put("payload_sha256", payloadSha256);
        o.put("pins", new JSONArray(pins));
        return o;
    }

    public static ServerTrust fromJson(JSONObject o) {
        if (o == null) return null;
        List<String> pins = new ArrayList<>();
        JSONArray a = o.getJSONArray("pins");
        for (int i = 0; i < a.length(); i++) pins.add(a.getString(i));
        return new ServerTrust(o.getLong("version"), o.getString("payload_sha256"), pins);
    }
}
