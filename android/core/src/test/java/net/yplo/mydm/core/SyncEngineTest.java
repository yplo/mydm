// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.junit.Before;
import org.junit.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Sync rules on the device: downgrades, hash pinning, replays and wrong targets are refused. */
public class SyncEngineTest {
    static final String TENANT = "00000000-0000-0000-0000-000000000001";
    static final String DEVICE = "0193a5b0-0000-7000-8000-000000000001";
    static final String GROUP = "0193a5b0-0000-7000-8000-0000000000b1";
    static final Instant NOW = Instant.parse("2026-12-01T00:00:00Z");

    final byte[] rootSeed = seed(1), policySeed = seed(2), commandSeed = seed(3);
    final String rootKid = "trust_root-1-test", policyKid = "policy-1-test", commandKid = "command-1-test";

    static byte[] seed(int b) {
        byte[] s = new byte[32];
        Arrays.fill(s, (byte) b);
        return s;
    }

    static String pub(byte[] seed) {
        return B64.encode(new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded());
    }

    static Envelope sign(String type, String kid, byte[] seed, JSONObject payload) {
        return Envelope.sign(type, kid, seed, Jcs.canonicalize(payload));
    }

    /** Scripted server. */
    static final class FakeHttp implements SyncEngine.Http {
        JSONObject next;
        final List<JSONObject> posted = new ArrayList<>();
        String askedEtag;

        public SyncEngine.Response get(String path, String etag) {
            askedEtag = etag;
            return new SyncEngine.Response(200, next.toString(), "\"e\"");
        }

        public SyncEngine.Response post(String path, JSONObject body) {
            posted.add(body);
            return new SyncEngine.Response(200, "{}", null);
        }
    }

    SyncEngine.State state;
    FakeHttp http;
    SyncEngine engine;

    @Before
    public void setUp() throws Exception {
        JSONObject root = new JSONObject().put("kid", rootKid).put("public_key", pub(rootSeed)).put("status", "active");
        JSONObject manifest = new JSONObject()
                .put("format", "key_manifest@1").put("tenant_id", TENANT).put("version", 1).put("issued_at", "2026-11-25T00:00:00Z")
                .put("trust_roots", new JSONArray().put(root))
                .put("keys", new JSONArray().put(key(policyKid, "policy", policySeed)).put(key(commandKid, "command", commandSeed)))
                .put("revoked", new JSONArray());
        state = new SyncEngine.State();
        state.deviceId = DEVICE;
        state.trust = new TrustStore(TENANT, new JSONArray().put(root));
        state.trust.acceptManifest(sign("key_manifest", rootKid, rootSeed, manifest));
        http = new FakeHttp();
        engine = new SyncEngine(http, "android");
    }

    static JSONObject key(String kid, String role, byte[] seed) {
        return new JSONObject().put("kid", kid).put("role", role).put("public_key", pub(seed)).put("status", "active")
                .put("valid_from", "2026-11-01T00:00:00Z").put("valid_until", "2028-11-01T00:00:00Z");
    }

    JSONObject policy(String id, long version, int minLength) {
        return new JSONObject().put("format", "policy@1").put("tenant_id", TENANT).put("policy_id", id).put("version", version)
                .put("name", "p").put("published_at", "2026-11-25T00:00:00Z")
                .put("settings", new JSONArray().put(new JSONObject().put("type", "android.password@1")
                        .put("value", new JSONObject().put("passwordMinimumLength", minLength))));
    }

    JSONObject response(long revision, Envelope pol, String sha, JSONObject... cmds) throws Exception {
        JSONObject gm = new JSONObject().put("format", "group_manifest@1").put("tenant_id", TENANT).put("group_id", GROUP)
                .put("revision", revision).put("issued_at", "2026-11-25T00:00:00Z")
                .put("policies", new JSONArray().put(new JSONObject().put("policy_id", "p1").put("version", Envelope.parse(pol.payloadBytes()).getLong("version"))
                        .put("priority", 1).put("sha256", sha)));
        JSONArray c = new JSONArray();
        for (JSONObject x : cmds) c.put(sign("command", commandKid, commandSeed, x).toJson());
        return new JSONObject().put("server_time", NOW.toString()).put("key_manifests", new JSONArray())
                .put("group_manifests", new JSONArray().put(sign("group_manifest", policyKid, policySeed, gm).toJson()))
                .put("policies", new JSONArray().put(pol.toJson())).put("commands", c).put("cursor", "x").put("poll_interval_secs", 120);
    }

    JSONObject command(String id, String type, String device, String expires) {
        return new JSONObject().put("format", "command@1").put("tenant_id", TENANT).put("device_id", device).put("command_id", id)
                .put("type", type).put("params", new JSONObject()).put("issued_at", "2026-11-30T00:00:00Z").put("expires_at", expires);
    }

    @Test
    public void appliesPinnedPolicyAndRefusesDowngrade() throws Exception {
        Envelope p2 = sign("policy_version", policyKid, policySeed, policy("p1", 2, 8));
        http.next = response(5, p2, p2.payloadSha256());
        SyncEngine.Outcome o = engine.sync(state, NOW);
        assertTrue(o.problems.toString(), o.problems.isEmpty());
        assertEquals(1, o.merged.settings.size());
        assertEquals(8, ((JSONObject) o.merged.settings.get(0).setting.value).getInt("passwordMinimumLength"));
        assertEquals(120, state.pollIntervalSecs);

        // An older group revision (replayed manifest) is refused; the held policy stays.
        Envelope p1 = sign("policy_version", policyKid, policySeed, policy("p1", 1, 4));
        http.next = response(4, p1, p1.payloadSha256());
        o = engine.sync(state, NOW);
        assertTrue(o.problems.get(0), o.problems.get(0).contains("DOWNGRADE"));
        assertEquals(8, ((JSONObject) o.merged.settings.get(0).setting.value).getInt("passwordMinimumLength"));

        // Rollback is a newer revision pointing at the older version: accepted.
        http.next = response(6, p1, p1.payloadSha256());
        o = engine.sync(state, NOW);
        assertTrue(o.problems.isEmpty());
        assertEquals(4, ((JSONObject) o.merged.settings.get(0).setting.value).getInt("passwordMinimumLength"));
    }

    JSONObject empty() {
        return new JSONObject().put("server_time", NOW.toString()).put("key_manifests", new JSONArray())
                .put("group_manifests", new JSONArray()).put("policies", new JSONArray()).put("commands", new JSONArray())
                .put("cursor", "y").put("poll_interval_secs", 120);
    }

    /** A signed group list (group_membership@1) for {@code device}. */
    JSONObject membership(String device, long counter, String kid, byte[] seed, String... groups) {
        JSONArray ids = new JSONArray();
        for (String g : groups) ids.put(g);
        JSONObject m = new JSONObject().put("format", "group_membership@1").put("tenant_id", TENANT)
                .put("device_id", device).put("issued_at", "2026-12-01T00:00:00Z").put("counter", counter)
                .put("group_ids", ids);
        return sign("group_membership", kid, seed, m).toJson();
    }

    @Test
    public void dropsTheManifestsOfGroupsTheDeviceLeft() throws Exception {
        Envelope p2 = sign("policy_version", policyKid, policySeed, policy("p1", 2, 8));
        http.next = response(5, p2, p2.payloadSha256())
                .put("group_membership", membership(DEVICE, 10, commandKid, commandSeed, GROUP));
        SyncEngine.Outcome o = engine.sync(state, NOW);
        assertTrue(o.problems.toString(), o.problems.isEmpty());
        assertEquals(1, o.merged.settings.size());
        assertEquals(Long.valueOf(10), state.membershipCounter);

        // No list of groups (an older server): what is held stays.
        http.next = empty();
        o = engine.sync(state, NOW);
        assertEquals(1, o.merged.settings.size());
        assertEquals(1, state.groupManifests.size());

        // Lists the agent refuses, keeping what it holds: replayed (counter not newer), for another
        // device, signed with the policy key (its role doesn't cover the type), changed after signing.
        JSONObject forged = membership(DEVICE, 30, commandKid, commandSeed);
        forged.put("payload", membership(DEVICE, 31, commandKid, commandSeed).getString("payload"));
        JSONObject[] refused = {
            membership(DEVICE, 10, commandKid, commandSeed),
            membership("0193a5b0-0000-7000-8000-00000000ffff", 20, commandKid, commandSeed),
            membership(DEVICE, 21, policyKid, policySeed),
            forged,
        };
        for (JSONObject list : refused) {
            http.next = empty().put("group_membership", list);
            o = engine.sync(state, NOW);
            assertEquals(o.problems.toString(), 1, o.problems.size());
            assertTrue(o.problems.toString(), o.problems.get(0).startsWith("group_membership: "));
            assertEquals(1, o.merged.settings.size());
            assertEquals(1, state.groupManifests.size());
            assertEquals(Long.valueOf(10), state.membershipCounter);
        }

        // The device is in no group with a manifest now: the group's manifest and policy go.
        http.next = empty().put("group_membership", membership(DEVICE, 11, commandKid, commandSeed));
        o = engine.sync(state, NOW);
        assertTrue(o.problems.toString(), o.problems.isEmpty());
        assertTrue(o.merged.settings.isEmpty());
        assertTrue(state.groupManifests.isEmpty());
        assertTrue(state.policies.isEmpty());
        // The counter survives a restart of the agent.
        assertEquals(Long.valueOf(11), SyncEngine.State.fromJson(state.toJson()).membershipCounter);

        // The revision stays: an old manifest of that group is still refused when it comes back.
        Envelope p1 = sign("policy_version", policyKid, policySeed, policy("p1", 1, 4));
        http.next = response(4, p1, p1.payloadSha256())
                .put("group_membership", membership(DEVICE, 12, commandKid, commandSeed, GROUP));
        o = engine.sync(state, NOW);
        assertTrue(o.problems.toString(), o.problems.get(0).contains("DOWNGRADE"));
        assertTrue(o.merged.settings.isEmpty());
    }

    @Test
    public void policyMustMatchManifestHash() throws Exception {
        Envelope p = sign("policy_version", policyKid, policySeed, policy("p1", 1, 6));
        http.next = response(1, p, "00".repeat(32));
        SyncEngine.Outcome o = engine.sync(state, NOW);
        assertTrue(o.problems.toString(), o.problems.get(0).contains("HASH_MISMATCH"));
        assertTrue(o.merged.settings.isEmpty());
    }

    @Test
    public void commandsRunOnceAndOnlyForThisDevice() throws Exception {
        Envelope p = sign("policy_version", policyKid, policySeed, policy("p1", 1, 6));
        JSONObject lock = command("c1", "lock", DEVICE, "2026-12-02T00:00:00Z");
        JSONObject other = command("c2", "wipe", "0193a5b0-0000-7000-8000-00000000ffff", "2026-12-02T00:00:00Z");
        JSONObject expired = command("c3", "lock", DEVICE, "2026-11-30T12:00:00Z");
        JSONObject future = command("c4", "teleport", DEVICE, "2026-12-02T00:00:00Z");
        http.next = response(1, p, p.payloadSha256(), lock, other, expired, future);
        SyncEngine.Outcome o = engine.sync(state, NOW);
        assertEquals(1, o.commands.size());
        assertEquals("c1", o.commands.get(0).getString("command_id"));
        assertEquals(3, o.acks.size()); // wrong target and expired rejected, unknown type unsupported
        assertEquals("unsupported", o.acks.get(2).getString("status"));
        // The same command delivered again (no ack yet) is not run twice.
        o = engine.sync(state, NOW);
        assertTrue(o.commands.isEmpty());
        // A command signed with the policy key is refused.
        Envelope forged = sign("command", policyKid, policySeed, command("c5", "wipe", DEVICE, "2026-12-02T00:00:00Z"));
        JSONObject r = response(1, p, p.payloadSha256());
        r.put("commands", new JSONArray().put(forged.toJson()));
        http.next = r;
        o = engine.sync(state, NOW);
        assertTrue(o.commands.isEmpty());
        assertTrue(o.problems.get(0).contains("WRONG_ROLE"));
    }

    @Test
    public void anotherAgentVersionAsksForTheWholePolicyOnce() throws Exception {
        Envelope p = sign("policy_version", policyKid, policySeed, policy("p1", 1, 6));
        http.next = response(3, p, p.payloadSha256());
        engine.sync(state, NOW); // an agent that didn't keep its version
        for (String version : new String[]{"26.12.18", "26.12.19"}) {
            state.runBy(version);
            engine.sync(state, NOW);
            assertNull(http.askedEtag);
            state = SyncEngine.State.fromJson(new JSONObject(state.toJson().toString()));
            state.runBy(version);
            engine.sync(state, NOW);
            assertEquals("\"e\"", http.askedEtag);
        }
    }

    @Test
    public void stateSurvivesPersistence() throws Exception {
        Envelope p = sign("policy_version", policyKid, policySeed, policy("p1", 1, 6));
        http.next = response(3, p, p.payloadSha256(), command("c1", "lock", DEVICE, "2026-12-02T00:00:00Z"));
        engine.sync(state, NOW);
        SyncEngine.State back = SyncEngine.State.fromJson(new JSONObject(state.toJson().toString()));
        assertEquals(state.mergedSha256, back.mergedSha256);
        assertEquals(Long.valueOf(3), back.groupRevisions.get(GROUP));
        assertTrue(back.seenCommands.containsKey("c1"));
        assertEquals(1, back.trust.manifestVersion());
        assertNotNull(back.policies.get("p1#1"));
    }

    @Test
    public void commandsTheAppRunsAreKnown() {
        // Commands DpcBackend runs must pass the engine's list, or they are acked unsupported
        // before they reach the backend (pause_kiosk and app control's were, until 6 Dec 2026).
        for (String t : new String[] {"pause_kiosk", "pause_work_apps", "app_control_train", "app_control_allow", "app_control_suspend"}) {
            assertTrue(t, SyncEngine.COMMAND_TYPES.contains(t));
        }
    }
}
