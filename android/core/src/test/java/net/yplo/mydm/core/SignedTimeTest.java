// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.junit.Before;
import org.junit.Test;

import java.time.Instant;

/** Signed server time (§33): checked at its own time, bound to device and nonce, never backwards. */
public class SignedTimeTest {
    static final String TENANT = SyncEngineTest.TENANT;
    static final String DEVICE = SyncEngineTest.DEVICE;
    final byte[] rootSeed = SyncEngineTest.seed(1), commandSeed = SyncEngineTest.seed(3), otherSeed = SyncEngineTest.seed(4);
    TrustStore trust;

    @Before
    public void setUp() throws Exception {
        JSONObject root = new JSONObject().put("kid", "root-1").put("public_key", SyncEngineTest.pub(rootSeed)).put("status", "active");
        JSONObject key = new JSONObject().put("kid", "command-1").put("role", "command").put("alg", "ed25519")
                .put("public_key", SyncEngineTest.pub(commandSeed)).put("status", "active")
                .put("valid_from", "2026-11-01T00:00:00Z").put("valid_until", "2027-01-01T00:00:00Z");
        JSONObject manifest = new JSONObject()
                .put("format", "key_manifest@1").put("tenant_id", TENANT).put("version", 1).put("issued_at", "2026-12-01T00:00:00Z")
                .put("trust_roots", new JSONArray().put(root)).put("keys", new JSONArray().put(key)).put("revoked", new JSONArray());
        trust = new TrustStore(TENANT, new JSONArray().put(root));
        trust.acceptManifest(SyncEngineTest.sign("key_manifest", "root-1", rootSeed, manifest));
    }

    Envelope stamp(byte[] seed, String time, String device, String nonce) {
        return SyncEngineTest.sign("timestamp", "command-1", seed, new JSONObject()
                .put("v", 1).put("time", time).put("device_id", device).put("nonce", nonce).put("kid_manifest_version", 1));
    }

    void refused(Envelope e, String device, String nonce, Instant lastGood) {
        try {
            SignedTime.verify(trust, e, device, nonce, lastGood);
            fail("accepted");
        } catch (VerifyException expected) {
        }
    }

    @Test
    public void verifiesAtItsOwnTime() throws Exception {
        String n = SignedTime.nonce();
        SignedTime.Stamp s = SignedTime.verify(trust, stamp(commandSeed, "2026-12-05T10:00:00Z", DEVICE, n), DEVICE, n, null);
        assertEquals(Instant.parse("2026-12-05T10:00:00Z"), s.time);
        refused(stamp(commandSeed, "2027-06-01T00:00:00Z", DEVICE, n), DEVICE, n, null);
        refused(stamp(commandSeed, "2026-12-05T10:00:00Z", "other", n), DEVICE, n, null);
        refused(stamp(commandSeed, "2026-12-05T10:00:00Z", DEVICE, "x" + n), DEVICE, n, null);
        refused(stamp(otherSeed, "2026-12-05T10:00:00Z", DEVICE, n), DEVICE, n, null);
        refused(stamp(commandSeed, "2026-12-05T10:00:00Z", DEVICE, n), DEVICE, n, Instant.parse("2026-12-06T00:00:00Z"));
        assertEquals(Instant.parse("2026-12-05T10:00:01Z"), SignedTime.estimate(s, 2000));
    }

    @Test
    public void asksTheServer() throws Exception {
        final String[] nonce = new String[1];
        SyncEngine.Http http = new SyncEngine.Http() {
            public SyncEngine.Response get(String p, String e) {
                return null;
            }

            public SyncEngine.Response post(String p, JSONObject body) {
                if (p.equals(SignedTime.PATH)) return new SyncEngine.Response(401, "", null);
                nonce[0] = body.getString("nonce");
                return new SyncEngine.Response(200, new JSONObject().put("timestamp",
                        stamp(commandSeed, "2026-12-05T10:00:00Z", DEVICE, nonce[0]).toJson()).toString(), null);
            }
        };
        long[] t = {1000};
        Instant e = SignedTime.ask(http, trust, DEVICE, null, () -> (t[0] += 400));
        assertEquals(Instant.parse("2026-12-05T10:00:00.200Z"), e);
        SyncEngine.Http old = new SyncEngine.Http() {
            public SyncEngine.Response get(String p, String e2) {
                return null;
            }

            public SyncEngine.Response post(String p, JSONObject body) {
                return new SyncEngine.Response(404, "", null);
            }
        };
        assertNull(SignedTime.ask(old, trust, DEVICE, null, () -> 0));
    }

    @Test
    public void floorsAndDecisions() {
        assertEquals(Instant.parse("2026-12-04T00:00:00Z"), SignedTime.buildFloor("26.12.5"));
        assertEquals(SignedTime.EPOCH_FLOOR, SignedTime.buildFloor("0.3.1"));
        Instant floor = SignedTime.knownFloor(SignedTime.buildFloor("26.12.5"), Instant.parse("2026-12-10T00:00:00Z"), 3_600_000);
        assertEquals(Instant.parse("2026-12-10T01:00:00Z"), floor);
        assertTrue(SignedTime.impossible(Instant.parse("2000-01-01T00:00:00Z"), floor));
        assertFalse(SignedTime.impossible(Instant.parse("2030-01-01T00:00:00Z"), floor));
        assertEquals("impossible", SignedTime.decide(null, true, false, -800_000_000));
        assertNull(SignedTime.decide(null, false, false, 3600));
        JSONObject skew = new JSONObject().put("set_clock", "when_no_time_source");
        assertEquals("skew", SignedTime.decide(skew, false, false, 3600));
        assertNull(SignedTime.decide(skew, false, true, 3600));
        assertNull(SignedTime.decide(new JSONObject().put("set_clock", "never"), true, false, -800_000_000));
        assertEquals("impossible", SignedTime.decide(new JSONObject().put("set_clock", "later"), true, false, -800_000_000));
    }
}
