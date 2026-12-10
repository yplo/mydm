// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.junit.Before;
import org.junit.Test;

import java.time.Instant;

/** Signed discovery (§8): only a recent copy signed by a command key is used. */
public class DiscoveryTest {
    final byte[] rootSeed = SyncEngineTest.seed(1), commandSeed = SyncEngineTest.seed(3), policySeed = SyncEngineTest.seed(4);
    TrustStore trust;

    @Before
    public void setUp() throws Exception {
        JSONObject root = new JSONObject().put("kid", "root-1").put("public_key", SyncEngineTest.pub(rootSeed)).put("status", "active");
        JSONArray keys = new JSONArray()
                .put(key("command-1", "command", commandSeed))
                .put(key("policy-1", "policy", policySeed));
        JSONObject manifest = new JSONObject()
                .put("format", "key_manifest@1").put("tenant_id", SyncEngineTest.TENANT).put("version", 1).put("issued_at", "2026-12-01T00:00:00Z")
                .put("trust_roots", new JSONArray().put(root)).put("keys", keys).put("revoked", new JSONArray());
        trust = new TrustStore(SyncEngineTest.TENANT, new JSONArray().put(root));
        trust.acceptManifest(SyncEngineTest.sign("key_manifest", "root-1", rootSeed, manifest));
    }

    static JSONObject key(String kid, String role, byte[] seed) {
        return new JSONObject().put("kid", kid).put("role", role).put("alg", "ed25519")
                .put("public_key", SyncEngineTest.pub(seed)).put("status", "active")
                .put("valid_from", "2026-11-01T00:00:00Z").put("valid_until", "2027-06-01T00:00:00Z");
    }

    static JSONObject doc(String deprecatedSunset) {
        JSONObject v1 = new JSONObject().put("version", 1).put("path", "/device/v1")
                .put("status", deprecatedSunset == null ? "current" : "deprecated");
        if (deprecatedSunset != null) v1.put("sunset", deprecatedSunset);
        return new JSONObject().put("format", "discovery@1").put("server_time", "2026-12-06T00:00:00Z")
                .put("device_api", new JSONObject().put("current", 1).put("versions", new JSONArray().put(v1)))
                .put("mqtt_topic_versions", new JSONArray().put(1)).put("envelope_formats", new JSONArray().put("envelope@1"));
    }

    static JSONObject withSigned(JSONObject d, String type, String kid, byte[] seed) {
        return new JSONObject(d.toString()).put("signed", SyncEngineTest.sign(type, kid, seed, d).toJson());
    }

    void refused(JSONObject d, Instant now) {
        try {
            Discovery.openSigned(d, trust, now);
            fail("accepted");
        } catch (VerifyException expected) {
        }
    }

    @Test
    public void usesOnlyARecentCommandSignedCopy() throws Exception {
        Instant now = Instant.parse("2026-12-06T01:00:00Z");
        JSONObject d = doc(null);
        refused(d, now);
        JSONObject ok = withSigned(d, "discovery", "command-1", commandSeed);
        JSONObject opened = Discovery.openSigned(ok, trust, now);
        assertEquals(1, opened.getJSONObject("device_api").getInt("current"));
        assertNull(Discovery.warning(opened, new int[]{1}));
        refused(ok, Instant.parse("2026-12-09T00:00:00Z"));
        refused(withSigned(d, "discovery", "policy-1", policySeed), now);
        refused(withSigned(d, "command", "command-1", commandSeed), now);
    }

    @Test
    public void warnsBeforeOurVersionGoes() {
        assertTrue(Discovery.warning(doc("2028-06-30"), new int[]{1}).contains("v1 on 2028-06-30"));
        assertTrue(Discovery.warning(doc(null), new int[]{2}).contains("no longer"));
    }
}
