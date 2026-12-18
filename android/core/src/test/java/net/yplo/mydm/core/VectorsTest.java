// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** The Java agent must agree byte for byte with mdm-core on schema/test-vectors. */
public class VectorsTest {
    static JSONObject load(String name) throws Exception {
        Path p = Paths.get(System.getProperty("mdm.vectors", "../../schema/test-vectors"), name);
        return new JSONObject(new String(Files.readAllBytes(p), StandardCharsets.UTF_8));
    }

    @Test
    public void canonicalJson() throws Exception {
        JSONArray cases = load("canonical-json.json").getJSONArray("cases");
        for (int i = 0; i < cases.length(); i++) {
            JSONObject c = cases.getJSONObject(i);
            assertEquals("case " + i, c.getString("canonical"), Jcs.canonicalString(c.get("input")));
        }
    }

    @Test
    public void offlineUnlock() throws Exception {
        JSONObject v = load("offline-unlock.json");
        byte[] secret = B64.decode(v.getString("secret_b64url"));
        JSONArray cases = v.getJSONArray("cases");
        for (int i = 0; i < cases.length(); i++) {
            JSONObject c = cases.getJSONObject(i);
            String code = Unlock.code(secret, c.getString("device_id"), c.getString("action"), c.getString("challenge"));
            assertEquals(c.getString("code"), code);
            assertTrue(Unlock.verify(secret, c.getString("device_id"), c.getString("action"), c.getString("challenge"), code));
        }
        assertFalse(Unlock.verify(secret, "x", "format_disk", "12345678", Unlock.code(secret, "x", "format_disk", "12345678")));
        assertEquals(0, Unlock.lockoutSeconds(4, 5));
        assertEquals(60, Unlock.lockoutSeconds(5, 5));
        assertEquals(3600, Unlock.lockoutSeconds(30, 5));
    }

    @Test
    public void envelopesVerifyAndMergeMatches() throws Exception {
        JSONObject v = load("envelopes.json");
        Instant now = Instant.parse(v.getString("verify_at"));
        TrustStore t = new TrustStore(v.getString("tenant_id"), v.getJSONArray("trust_roots"));
        assertTrue(t.acceptManifest(Envelope.fromJson(v.getJSONObject("key_manifest"))));
        assertFalse(t.acceptManifest(Envelope.fromJson(v.getJSONObject("key_manifest"))));
        assertEquals(1, t.manifestVersion());

        JSONObject valid = v.getJSONObject("valid");
        JSONObject policy = t.open(Envelope.fromJson(valid.getJSONObject("policy_version")), now);
        JSONObject group = t.open(Envelope.fromJson(valid.getJSONObject("group_manifest")), now);
        JSONObject cmd = t.open(Envelope.fromJson(valid.getJSONObject("command")), now);
        assertEquals("lock", cmd.getString("type"));
        assertEquals(Envelope.fromJson(valid.getJSONObject("policy_version")).payloadSha256(),
                group.getJSONArray("policies").getJSONObject(0).getString("sha256"));

        JSONObject invalid = v.getJSONObject("invalid");
        expect(t, invalid.getJSONObject("wrong_role"), now, VerifyException.Code.WRONG_ROLE);
        expect(t, invalid.getJSONObject("tampered"), now, VerifyException.Code.BAD_SIGNATURE);
        // Expired key.
        expect(t, valid.getJSONObject("policy_version"), Instant.parse("2030-01-01T00:00:00Z"), VerifyException.Code.KEY_NOT_VALID);

        List<JSONObject> refs = new ArrayList<>();
        JSONArray pr = group.getJSONArray("policies");
        for (int i = 0; i < pr.length(); i++) refs.add(pr.getJSONObject(i));
        PolicyMerge.Result m = PolicyMerge.merge(refs, Collections.singletonList(policy), "android");
        assertEquals(v.getString("merged_settings_canonical"), new String(m.canonicalSettings(), StandardCharsets.UTF_8));
        assertEquals(v.getString("merged_policy_sha256"), m.sha256());
    }

    /** Dual signing with ML-DSA-65 (docs/contracts/v1.md §29), checked against the Rust vectors. */
    @Test
    public void dualSignaturesWithMlDsa() throws Exception {
        JSONObject v = load("dual-signing.json");
        Instant now = Instant.parse(v.getString("verify_at"));
        TrustStore t = new TrustStore(v.getString("tenant_id"), v.getJSONArray("trust_roots"));
        Envelope m = Envelope.fromJson(v.getJSONObject("key_manifest"));
        assertEquals(1, m.sigs.length());
        assertTrue(t.acceptManifest(m));
        JSONObject valid = v.getJSONObject("valid");
        Envelope dual = Envelope.fromJson(valid.getJSONObject("policy_version"));
        assertEquals("policy@1", t.open(dual, now).getString("format"));
        // Kept when stored: the stored copy verifies again.
        assertEquals("policy@1", t.open(Envelope.fromJson(dual.toJson()), now).getString("format"));
        JSONObject invalid = v.getJSONObject("invalid");
        expect(t, invalid.getJSONObject("missing_ml_dsa"), now, VerifyException.Code.MISSING_SIGNATURE);
        expect(t, invalid.getJSONObject("bad_ml_dsa"), now, VerifyException.Code.BAD_SIGNATURE);
        // Both keys are checked: active ML-DSA keys alone make ML-DSA mandatory.
        TrustStore implicit = new TrustStore(v.getString("tenant_id"), v.getJSONArray("trust_roots"));
        assertTrue(implicit.acceptManifest(Envelope.fromJson(v.getJSONObject("key_manifest_without_require"))));
        assertEquals("policy@1", implicit.open(dual, now).getString("format"));
        expect(implicit, invalid.getJSONObject("missing_ml_dsa"), now, VerifyException.Code.MISSING_SIGNATURE);
        // A held requirement survives persistence.
        TrustStore again = TrustStore.fromJson(t.toJson());
        expect(again, invalid.getJSONObject("missing_ml_dsa"), now, VerifyException.Code.MISSING_SIGNATURE);
    }

    /** The signed list of trusted root CAs (docs/contracts/v1.md §50). */
    @Test
    public void serverTrust() throws Exception {
        JSONObject v = load("server-trust.json");
        Instant now = Instant.parse(v.getString("verify_at"));
        TrustStore t = new TrustStore(v.getString("tenant_id"), v.getJSONArray("trust_roots"));
        assertTrue(t.acceptManifest(Envelope.fromJson(v.getJSONObject("key_manifest"))));
        ServerTrust held = null;
        ServerTrust switched = null;
        JSONArray valid = v.getJSONArray("valid");
        for (int i = 0; i < valid.length(); i++) {
            JSONObject c = valid.getJSONObject(i);
            Envelope env = Envelope.fromJson(c.getJSONObject("envelope"));
            ServerTrust got = ServerTrust.accept(t, held, env, now);
            assertEquals(c.getLong("version"), got.version);
            List<String> pins = new ArrayList<>();
            for (int j = 0; j < c.getJSONArray("pins").length(); j++) pins.add(c.getJSONArray("pins").getString(j));
            assertEquals(pins, got.pins);
            List<String> revoked = new ArrayList<>();
            JSONArray r = c.optJSONArray("revoked");
            if (r != null) for (int j = 0; j < r.length(); j++) revoked.add(r.getString(j));
            assertEquals(revoked, got.revoked);
            List<String> revokedKeys = new ArrayList<>();
            JSONArray k = c.optJSONArray("revoked_keys");
            if (k != null) for (int j = 0; j < k.length(); j++) revokedKeys.add(k.getString(j));
            assertEquals(revokedKeys, got.revokedKeys);
            // Kept when stored, and the same list again changes nothing.
            held = ServerTrust.fromJson(new JSONObject(got.toJson().toString()));
            assertEquals(revoked, held.revoked);
            assertEquals(revokedKeys, held.revokedKeys);
            assertEquals(null, ServerTrust.accept(t, held, env, now));
            if ("switched".equals(c.getString("name"))) switched = held;
        }
        refused(t, null, v.getJSONObject("invalid"), now);
        refused(t, switched, v.getJSONObject("while_held"), now);
        assertEquals("aa,bb,cc", ServerTrust.joinPins(ServerTrust.parsePins(" AA, bb"), ServerTrust.parsePins("bb,cc")));
        assertTrue(ServerTrust.parsePins("").isEmpty());
    }

    private static void refused(TrustStore t, ServerTrust held, JSONObject cases, Instant now) throws Exception {
        for (String name : cases.keySet()) {
            try {
                ServerTrust.accept(t, held, Envelope.fromJson(cases.getJSONObject(name)), now);
                fail(name + " was accepted");
            } catch (VerifyException expected) {
                // Refused, as it must be.
            }
        }
    }

    static void expect(TrustStore t, JSONObject env, Instant now, VerifyException.Code code) throws Exception {
        try {
            t.verify(Envelope.fromJson(env), now);
            fail("expected " + code);
        } catch (VerifyException e) {
            assertEquals(code, e.code);
        }
    }
}
