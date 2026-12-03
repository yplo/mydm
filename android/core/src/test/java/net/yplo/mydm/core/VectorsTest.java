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

    static void expect(TrustStore t, JSONObject env, Instant now, VerifyException.Code code) throws Exception {
        try {
            t.verify(Envelope.fromJson(env), now);
            fail("expected " + code);
        } catch (VerifyException e) {
            assertEquals(code, e.code);
        }
    }
}
