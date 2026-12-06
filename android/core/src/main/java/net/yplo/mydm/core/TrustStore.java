// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Roots from enrollment plus the newest accepted key manifest (docs/contracts/v1.md §3-4). Java twin
 * of mdm_core::envelope::TrustStore; both are checked against schema/test-vectors.
 */
public final class TrustStore {
    public static final long VALID_FROM_SKEW_SECONDS = 24 * 3600;

    public final String tenantId;
    private List<JSONObject> roots;
    private JSONObject manifest; // parsed payload of the held manifest, or null
    private String manifestSha256;

    public TrustStore(String tenantId, JSONArray roots) {
        this.tenantId = tenantId;
        this.roots = toList(roots);
    }

    private static List<JSONObject> toList(JSONArray a) {
        List<JSONObject> out = new ArrayList<>();
        if (a == null) return out;
        for (int i = 0; i < a.length(); i++) {
            JSONObject o = a.optJSONObject(i);
            if (o != null) out.add(o);
        }
        return out;
    }

    /** The held, verified key manifest payload (null before the first one). */
    public JSONObject manifest() {
        return manifest;
    }

    public long manifestVersion() {
        return manifest == null ? 0 : manifest.optLong("version", 0);
    }

    private Set<String> revoked() {
        Set<String> s = new HashSet<>();
        if (manifest != null) {
            JSONArray r = manifest.optJSONArray("revoked");
            if (r != null) for (int i = 0; i < r.length(); i++) s.add(r.optString(i));
        }
        return s;
    }

    /** Accept a newer manifest signed by a trusted root. Returns false if the same one is held. */
    public boolean acceptManifest(Envelope env) throws VerifyException {
        if (!"key_manifest".equals(env.type)) {
            throw new VerifyException(VerifyException.Code.WRONG_ROLE, env.kid + " / " + env.type);
        }
        if (revoked().contains(env.kid)) throw new VerifyException(VerifyException.Code.REVOKED, env.kid);
        JSONObject root = null;
        for (JSONObject r : roots) if (env.kid.equals(r.optString("kid"))) root = r;
        if (root == null) throw new VerifyException(VerifyException.Code.UNKNOWN_KEY, env.kid);
        if (!KeyRole.statusVerifies(root.optString("status", "active"))) {
            throw new VerifyException(VerifyException.Code.REVOKED, env.kid);
        }
        if (!"ed25519".equals(root.optString("alg", "ed25519"))) {
            throw new VerifyException(VerifyException.Code.UNSUPPORTED_ALGORITHM, env.kid);
        }
        byte[] body = env.verifyWith(decodeKey(root.optString("public_key")));
        // The requirement of the manifest held now: a new one can't lift it without meeting it.
        final Set<String> heldRevoked = revoked();
        final List<JSONObject> heldRoots = roots;
        // Both keys are checked: once an ML-DSA root is active, its signature is mandatory too.
        JSONArray required = copy(manifest == null ? null : manifest.optJSONArray("require_algs"));
        for (JSONObject x : heldRoots) {
            if (PostQuantum.ALG.equals(x.optString("alg")) && "active".equals(x.optString("status", "active"))) {
                required.put(PostQuantum.ALG);
            }
        }
        env.verifyExtra(body, required, xkid -> {
            for (JSONObject x : heldRoots) {
                if (xkid.equals(x.optString("kid"))) {
                    if (!KeyRole.statusVerifies(x.optString("status", "active")) || heldRevoked.contains(xkid)) {
                        throw new VerifyException(VerifyException.Code.REVOKED, xkid);
                    }
                    return new String[] {x.optString("alg", "ed25519"), x.optString("public_key")};
                }
            }
            return null;
        });
        JSONObject m = Envelope.parse(body);
        if (!tenantId.equals(m.optString("tenant_id"))) {
            throw new VerifyException(VerifyException.Code.WRONG_TENANT, m.optString("tenant_id"));
        }
        String hash = B64.sha256Hex(body);
        long held = manifestVersion();
        long got = m.optLong("version", -1);
        if (got == held && held > 0) {
            if (hash.equals(manifestSha256)) return false;
            throw new VerifyException(VerifyException.Code.CONFLICT, "version " + held);
        }
        if (got < held) throw new VerifyException(VerifyException.Code.DOWNGRADE, held + " > " + got);
        Set<String> rev = new HashSet<>();
        JSONArray r = m.optJSONArray("revoked");
        if (r != null) for (int i = 0; i < r.length(); i++) rev.add(r.optString(i));
        List<JSONObject> newRoots = new ArrayList<>();
        for (JSONObject x : toList(m.optJSONArray("trust_roots"))) {
            if (KeyRole.statusVerifies(x.optString("status", "active")) && !rev.contains(x.optString("kid"))) {
                newRoots.add(x);
            }
        }
        if (newRoots.isEmpty()) throw new VerifyException(VerifyException.Code.PAYLOAD, "no usable trust root");
        roots = newRoots;
        manifest = m;
        manifestSha256 = hash;
        return true;
    }

    /** Full verification of a non-manifest envelope; returns the payload bytes. */
    public byte[] verify(Envelope env, Instant now) throws VerifyException {
        if (!Envelope.FORMAT.equals(env.format)) {
            throw new VerifyException(VerifyException.Code.UNSUPPORTED_FORMAT, env.format);
        }
        if (revoked().contains(env.kid)) throw new VerifyException(VerifyException.Code.REVOKED, env.kid);
        if (manifest == null) throw new VerifyException(VerifyException.Code.UNKNOWN_KEY, env.kid);
        JSONObject key = null;
        for (JSONObject k : toList(manifest.optJSONArray("keys"))) if (env.kid.equals(k.optString("kid"))) key = k;
        if (key == null) throw new VerifyException(VerifyException.Code.UNKNOWN_KEY, env.kid);
        if (!KeyRole.statusVerifies(key.optString("status"))) throw new VerifyException(VerifyException.Code.REVOKED, env.kid);
        KeyRole role = KeyRole.parse(key.optString("role"));
        if (role == KeyRole.TRUST_ROOT || !role.covers(env.type)) {
            throw new VerifyException(VerifyException.Code.WRONG_ROLE, env.kid + " may not sign " + env.type);
        }
        try {
            Instant from = Instant.parse(key.getString("valid_from"));
            Instant until = Instant.parse(key.getString("valid_until"));
            if (now.isAfter(until) || now.isBefore(from.minusSeconds(VALID_FROM_SKEW_SECONDS))) {
                throw new VerifyException(VerifyException.Code.KEY_NOT_VALID, env.kid);
            }
        } catch (java.time.format.DateTimeParseException | com.github.openjson.JSONException e) {
            throw new VerifyException(VerifyException.Code.PAYLOAD, "key validity dates");
        }
        if (!"ed25519".equals(key.optString("alg", "ed25519"))) {
            throw new VerifyException(VerifyException.Code.UNSUPPORTED_ALGORITHM, env.kid);
        }
        byte[] body = env.verifyWith(decodeKey(key.optString("public_key")));
        final Set<String> rev = revoked();
        final List<JSONObject> keys = toList(manifest.optJSONArray("keys"));
        // Both keys are checked: an active ML-DSA key of a role that signs this payload makes its
        // signature mandatory, besides what require_algs asks for fleet-wide.
        JSONArray required = copy(manifest.optJSONArray("require_algs"));
        for (JSONObject k : keys) {
            KeyRole r = KeyRole.parse(k.optString("role"));
            if (PostQuantum.ALG.equals(k.optString("alg")) && "active".equals(k.optString("status"))
                    && r != KeyRole.TRUST_ROOT && r.covers(env.type) && !rev.contains(k.optString("kid"))) {
                required.put(PostQuantum.ALG);
            }
        }
        env.verifyExtra(body, required, xkid -> {
            for (JSONObject k : keys) {
                if (!xkid.equals(k.optString("kid"))) continue;
                if (!KeyRole.statusVerifies(k.optString("status")) || rev.contains(xkid)) {
                    throw new VerifyException(VerifyException.Code.REVOKED, xkid);
                }
                KeyRole r = KeyRole.parse(k.optString("role"));
                if (r == KeyRole.TRUST_ROOT || !r.covers(env.type)) {
                    throw new VerifyException(VerifyException.Code.WRONG_ROLE, xkid + " may not sign " + env.type);
                }
                try {
                    Instant from = Instant.parse(k.getString("valid_from"));
                    Instant until = Instant.parse(k.getString("valid_until"));
                    if (now.isAfter(until) || now.isBefore(from.minusSeconds(VALID_FROM_SKEW_SECONDS))) {
                        throw new VerifyException(VerifyException.Code.KEY_NOT_VALID, xkid);
                    }
                } catch (java.time.format.DateTimeParseException | com.github.openjson.JSONException e) {
                    throw new VerifyException(VerifyException.Code.PAYLOAD, "key validity dates");
                }
                return new String[] {k.optString("alg", "ed25519"), k.optString("public_key")};
            }
            return null;
        });
        return body;
    }

    public JSONObject open(Envelope env, Instant now) throws VerifyException {
        return Envelope.parse(verify(env, now));
    }

    private static JSONArray copy(JSONArray a) {
        JSONArray out = new JSONArray();
        if (a != null) for (int i = 0; i < a.length(); i++) out.put(a.opt(i));
        return out;
    }

    private static byte[] decodeKey(String b64) throws VerifyException {
        try {
            byte[] k = B64.decode(b64);
            if (k.length != 32) throw new VerifyException(VerifyException.Code.ENCODING, "public key length");
            return k;
        } catch (IllegalArgumentException e) {
            throw new VerifyException(VerifyException.Code.ENCODING, "public key");
        }
    }

    // ---- persistence: the agent stores this in its private files ----

    public JSONObject toJson() {
        JSONObject o = new JSONObject();
        o.put("tenant_id", tenantId);
        o.put("roots", new JSONArray(roots));
        if (manifest != null) o.put("manifest", manifest);
        if (manifestSha256 != null) o.put("manifest_sha256", manifestSha256);
        return o;
    }

    public static TrustStore fromJson(JSONObject o) {
        TrustStore t = new TrustStore(o.getString("tenant_id"), o.optJSONArray("roots"));
        t.manifest = o.optJSONObject("manifest");
        t.manifestSha256 = o.optString("manifest_sha256", null);
        return t;
    }
}
