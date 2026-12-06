// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.fail;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.junit.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** Install plans (§38) against schema/test-vectors/install-plan.json, as mdm-core computes them. */
public class InstallPlanTest {
    static List<InstallPlan.Item> items(JSONArray a) {
        List<InstallPlan.Item> out = new ArrayList<>();
        for (int i = 0; i < a.length(); i++) out.add(InstallPlan.Item.fromJson(a.getJSONObject(i)));
        return out;
    }

    static TrustStore trust() throws Exception {
        JSONObject e = VectorsTest.load("envelopes.json");
        TrustStore t = new TrustStore(e.getString("tenant_id"), e.getJSONArray("trust_roots"));
        t.acceptManifest(Envelope.fromJson(e.getJSONObject("key_manifest")));
        return t;
    }

    @Test
    public void namesTheSameItems() throws Exception {
        JSONObject v = VectorsTest.load("install-plan.json");
        List<InstallPlan.Item> named = InstallPlan.namedItems(v.getJSONArray("settings"));
        List<InstallPlan.Item> want = items(v.getJSONArray("named_items"));
        assertEquals(want.size(), named.size());
        for (int i = 0; i < want.size(); i++) {
            assertEquals(want.get(i).toJson().toString(), named.get(i).toJson().toString());
        }
    }

    @Test
    public void verifiesTheAnswer() throws Exception {
        JSONObject v = VectorsTest.load("install-plan.json");
        TrustStore t = trust();
        JSONObject req = v.getJSONObject("request");
        List<InstallPlan.Item> sent = items(req.getJSONArray("items"));
        String device = v.getString("device_id");
        Instant at = Instant.parse(v.getString("verify_at"));
        InstallPlan.Approval a = InstallPlan.verify(t, Envelope.fromJson(v.getJSONObject("valid")), device,
                req.getString("nonce"), req.getString("merged_policy_sha256"), sent, at);
        assertEquals(v.getJSONArray("approved").length(), a.approved.size());
        assertEquals(v.getJSONArray("held").length(), a.held.size());
        JSONObject setting = new JSONObject().put("mode", "require");
        for (InstallPlan.Item i : items(v.getJSONArray("approved"))) {
            assertNull(InstallPlan.decide(setting, InstallPlan.Answer.VERIFIED, a, i, false));
        }
        for (InstallPlan.Item i : items(v.getJSONArray("held"))) {
            assertNotNull(InstallPlan.decide(setting, InstallPlan.Answer.VERIFIED, a, i, true));
        }
        JSONObject invalid = v.getJSONObject("invalid");
        for (String k : new String[]{"wrong_role", "wrong_device", "incomplete"}) {
            refused(t, invalid.getJSONObject(k), device, req, sent, at);
        }
        refused(t, v.getJSONObject("valid"), device, req, sent, Instant.parse(v.getString("expired_at")));
    }

    static void refused(TrustStore t, JSONObject env, String device, JSONObject req, List<InstallPlan.Item> sent, Instant at) {
        try {
            InstallPlan.verify(t, Envelope.fromJson(env), device, req.getString("nonce"),
                    req.getString("merged_policy_sha256"), sent, at);
            fail("accepted");
        } catch (VerifyException expected) {
        }
    }

    @Test
    public void modesWithoutAnAnswer() {
        InstallPlan.Item i = new InstallPlan.Item("app", "a", "1", null, null);
        assertNull(InstallPlan.decide(null, InstallPlan.Answer.UNAVAILABLE, null, i, false));
        JSONObject prefer = new JSONObject().put("mode", "prefer");
        assertNull(InstallPlan.decide(prefer, InstallPlan.Answer.UNAVAILABLE, null, i, false));
        assertNull(InstallPlan.decide(prefer, InstallPlan.Answer.NOT_SUPPORTED, null, i, false));
        JSONObject require = new JSONObject().put("mode", "require");
        assertNotNull(InstallPlan.decide(require, InstallPlan.Answer.UNAVAILABLE, null, i, false));
        assertNotNull(InstallPlan.decide(require, InstallPlan.Answer.NOT_SUPPORTED, null, i, false));
        assertEquals("prefer", InstallPlan.mode(new JSONObject().put("mode", "strict")));
        assertEquals(168, InstallPlan.approvalHours(new JSONObject().put("approval_hours", 1000)));
    }
}
