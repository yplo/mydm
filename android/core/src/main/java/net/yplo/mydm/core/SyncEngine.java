// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * One HTTPS sync round (docs/contracts/v1.md §5-7): fetch, verify every envelope against the trust
 * store, refuse downgrades and replays, merge the group policies and hand back what to apply and
 * which commands to run. Platform code (the Android app, tests) supplies the transport and applies
 * the result; nothing here touches Android APIs.
 */
public final class SyncEngine {

    /** Minimal HTTP surface so the engine runs on the JVM in tests and on Android in the app. */
    public interface Http {
        /** Returns status, body (may be empty) and ETag (may be null). */
        Response get(String pathAndQuery, String ifNoneMatch) throws IOException;

        Response post(String path, JSONObject body) throws IOException;
    }

    public static final class Response {
        public final int status;
        public final String body;
        public final String etag;
        /** {@code Retry-After} in seconds, or -1 (contract §37). */
        public final long retryAfter;

        public Response(int status, String body, String etag) {
            this(status, body, etag, -1);
        }

        public Response(int status, String body, String etag, long retryAfter) {
            this.status = status;
            this.body = body;
            this.etag = etag;
            this.retryAfter = retryAfter;
        }
    }

    /**
     * The server is busy ({@code 503} or {@code 429} with {@code Retry-After}, contract §37):
     * nothing is wrong with the device; try again no sooner than {@link Backoff#afterBusy}.
     */
    public static final class Busy extends IOException {
        public final int status;
        public final long retryAfterSecs;

        public Busy(int status, long retryAfterSecs) {
            super("the server is busy (HTTP " + status + "); trying again in " + retryAfterSecs + " seconds");
            this.status = status;
            this.retryAfterSecs = retryAfterSecs;
        }

        /** {@code r} as a {@code Busy} when it is one, else null. */
        public static Busy of(Response r) {
            return (r.status == 503 || r.status == 429) && r.retryAfter >= 0 ? new Busy(r.status, r.retryAfter) : null;
        }
    }

    /** Everything the agent persists between syncs (besides secrets, which the app keeps in Keystore). */
    public static final class State {
        public TrustStore trust;
        public String deviceId;
        public String etag;
        /** group_id → accepted revision. */
        public final Map<String, Long> groupRevisions = new HashMap<>();
        /** group_id → accepted group manifest payload. */
        public final Map<String, JSONObject> groupManifests = new HashMap<>();
        /** "policy_id#version" → accepted policy payload. */
        public final Map<String, JSONObject> policies = new HashMap<>();
        /** command_id → expiry (epoch seconds); commands already run, kept until expiry. */
        public final Map<String, Long> seenCommands = new HashMap<>();
        public String mergedSha256;
        public long pollIntervalSecs = 300;
        /** The newest signed list of the server's root CAs (contract §50), and the version this device is done with. */
        public ServerTrust serverTrust;
        public long serverTrustDone;
        /** Counter of the last signed group list taken (group_membership@1, contract §7); null before the first. */
        public Long membershipCounter;
        /** The agent version that took the last sync answer; null in the state of agents that didn't keep it. */
        public String agentVersion;

        /**
         * Before a sync: another agent version asks for the whole answer again, since the one
         * before ignored what it didn't know and the server answers an unchanged state with 304.
         */
        public void runBy(String version) {
            if (version.equals(agentVersion)) return;
            etag = null;
            agentVersion = version;
        }

        public JSONObject toJson() {
            JSONObject o = new JSONObject();
            o.put("trust", trust.toJson());
            o.put("device_id", deviceId);
            if (etag != null) o.put("etag", etag);
            o.put("group_revisions", new JSONObject(groupRevisions));
            o.put("group_manifests", new JSONObject(groupManifests));
            o.put("policies", new JSONObject(policies));
            o.put("seen_commands", new JSONObject(seenCommands));
            if (mergedSha256 != null) o.put("merged_sha256", mergedSha256);
            o.put("poll_interval_secs", pollIntervalSecs);
            if (serverTrust != null) o.put("server_trust", serverTrust.toJson());
            o.put("server_trust_done", serverTrustDone);
            if (membershipCounter != null) o.put("membership_counter", membershipCounter.longValue());
            if (agentVersion != null) o.put("agent_version", agentVersion);
            return o;
        }

        public static State fromJson(JSONObject o) {
            State s = new State();
            s.trust = TrustStore.fromJson(o.getJSONObject("trust"));
            s.deviceId = o.getString("device_id");
            s.etag = o.optString("etag", null);
            JSONObject g = o.optJSONObject("group_revisions");
            if (g != null) for (Iterator<String> it = g.keys(); it.hasNext(); ) { String k = it.next(); s.groupRevisions.put(k, g.getLong(k)); }
            JSONObject gm = o.optJSONObject("group_manifests");
            if (gm != null) for (Iterator<String> it = gm.keys(); it.hasNext(); ) { String k = it.next(); s.groupManifests.put(k, gm.getJSONObject(k)); }
            JSONObject p = o.optJSONObject("policies");
            if (p != null) for (Iterator<String> it = p.keys(); it.hasNext(); ) { String k = it.next(); s.policies.put(k, p.getJSONObject(k)); }
            JSONObject c = o.optJSONObject("seen_commands");
            if (c != null) for (Iterator<String> it = c.keys(); it.hasNext(); ) { String k = it.next(); s.seenCommands.put(k, c.getLong(k)); }
            s.mergedSha256 = o.optString("merged_sha256", null);
            s.pollIntervalSecs = o.optLong("poll_interval_secs", 300);
            s.serverTrust = ServerTrust.fromJson(o.optJSONObject("server_trust"));
            s.serverTrustDone = o.optLong("server_trust_done", 0);
            if (o.has("membership_counter")) s.membershipCounter = o.getLong("membership_counter");
            s.agentVersion = o.optString("agent_version", null);
            return s;
        }
    }

    /** What one sync produced. */
    public static final class Outcome {
        public boolean notModified;
        /** Merged policy, recomputed from everything held (null when not modified). */
        public PolicyMerge.Result merged;
        /** Verified, new, unexpired commands for this device, oldest first. */
        public final List<JSONObject> commands = new ArrayList<>();
        /** Results to acknowledge without running (rejected or unsupported). */
        public final List<JSONObject> acks = new ArrayList<>();
        /** Verification problems worth reporting as events. */
        public final List<String> problems = new ArrayList<>();
    }

    public static final List<String> COMMAND_TYPES = java.util.Arrays.asList(
            "sync", "lock", "reboot", "wipe", "reset_password", "message", "unenroll",
            "remove_work_profile", "start_lost_mode", "stop_lost_mode", "locate", "pause_kiosk", "pause_work_apps",
            "app_control_train", "app_control_allow", "app_control_suspend", "compliance_check");

    private final Http http;
    private final String platform;

    public SyncEngine(Http http, String platform) {
        this.http = http;
        this.platform = platform;
    }

    /** Thrown when the server no longer accepts this device's credential or certificate (401/403). */
    public static final class Unauthorized extends IOException {
        public final int status;

        public Unauthorized(int status) {
            super("the server refused this device: HTTP " + status);
            this.status = status;
        }
    }

    public Outcome sync(State st, Instant now) throws IOException {
        return sync(st, now, "/device/v1/sync", st.etag);
    }

    /**
     * The recovery path for an expired device certificate: newer key manifests and the pending
     * unenroll and wipe commands only, verified exactly like a normal sync.
     */
    public Outcome recoverCommands(State st, Instant now) throws IOException {
        return sync(st, now, "/device/v1/recover/commands", null);
    }

    private Outcome sync(State st, Instant now, String path, String etag) throws IOException {
        Outcome out = new Outcome();
        Response r = http.get(path + "?km=" + st.trust.manifestVersion() + "&st=" + st.serverTrustDone, etag);
        if (r.status == 401 || r.status == 403) throw new Unauthorized(r.status);
        Busy busy = Busy.of(r);
        if (busy != null) throw busy;
        if (r.status == 304) {
            out.notModified = true;
            return out;
        }
        if (r.status != 200) throw new IOException("sync failed: HTTP " + r.status);
        JSONObject body = new JSONObject(r.body);
        st.pollIntervalSecs = body.optLong("poll_interval_secs", st.pollIntervalSecs);

        // 1. Key manifests first: everything after may be signed by keys they announce.
        for (JSONObject e : objects(body.optJSONArray("key_manifests"))) {
            try {
                st.trust.acceptManifest(Envelope.fromJson(e));
            } catch (VerifyException ex) {
                out.problems.add("key_manifest: " + ex.getMessage());
            }
        }

        // The server's root CAs, when they are being replaced (contract §50). The agent follows.
        JSONObject roots = body.optJSONObject("server_trust");
        if (roots != null) {
            try {
                ServerTrust t = ServerTrust.accept(st.trust, st.serverTrust, Envelope.fromJson(roots), now);
                if (t != null) st.serverTrust = t;
            } catch (VerifyException ex) {
                out.problems.add("server_trust: " + ex.getMessage());
            }
        }

        // 2. Group manifests: verified, same tenant, revision never goes back.
        for (JSONObject e : objects(body.optJSONArray("group_manifests"))) {
            try {
                Envelope env = Envelope.fromJson(e);
                if (!"group_manifest".equals(env.type)) throw new VerifyException(VerifyException.Code.WRONG_ROLE, env.type);
                JSONObject gm = st.trust.open(env, now);
                if (!st.trust.tenantId.equals(gm.optString("tenant_id"))) throw new VerifyException(VerifyException.Code.WRONG_TENANT, "group manifest");
                String gid = gm.getString("group_id");
                long rev = gm.getLong("revision");
                Long held = st.groupRevisions.get(gid);
                if (held != null && rev < held) throw new VerifyException(VerifyException.Code.DOWNGRADE, "group " + gid + " revision " + rev + " < " + held);
                st.groupRevisions.put(gid, rev);
                st.groupManifests.put(gid, gm);
            } catch (VerifyException | RuntimeException ex) {
                out.problems.add("group_manifest: " + ex.getMessage());
            }
        }
        // The server names every group the device is in now, signed for this device (contract
        // §7): manifests of groups the device left go, and with them those groups' policies. Their
        // revisions stay, so an old manifest of such a group is still refused. Without a list
        // (older server, the recovery path), or with one that fails to verify, names another
        // device or tenant, or isn't newer than the last one taken, everything held stays.
        JSONObject membership = body.optJSONObject("group_membership");
        if (membership != null) {
            try {
                Envelope env = Envelope.fromJson(membership);
                if (!"group_membership".equals(env.type)) throw new VerifyException(VerifyException.Code.WRONG_ROLE, env.type);
                JSONObject m = st.trust.open(env, now);
                if (!"group_membership@1".equals(m.optString("format"))) throw new VerifyException(VerifyException.Code.PAYLOAD, "unknown format " + m.optString("format"));
                if (!st.trust.tenantId.equals(m.optString("tenant_id"))) throw new VerifyException(VerifyException.Code.WRONG_TENANT, "group list");
                if (!st.deviceId.equals(m.optString("device_id"))) throw new VerifyException(VerifyException.Code.WRONG_TARGET, "the group list is for another device");
                long counter = m.getLong("counter");
                if (st.membershipCounter != null && counter <= st.membershipCounter) {
                    throw new VerifyException(VerifyException.Code.DOWNGRADE, "group list counter " + counter + " is not newer than " + st.membershipCounter);
                }
                Set<String> keep = new HashSet<>();
                JSONArray ids = m.getJSONArray("group_ids");
                for (int i = 0; i < ids.length(); i++) keep.add(ids.getString(i));
                st.membershipCounter = counter;
                st.groupManifests.keySet().retainAll(keep);
            } catch (VerifyException | RuntimeException ex) {
                out.problems.add("group_membership: " + ex.getMessage());
            }
        }

        // 3. Policies: kept only when an accepted group manifest references that exact hash.
        Map<String, String> wanted = new HashMap<>(); // policy_id#version -> sha256
        for (JSONObject gm : st.groupManifests.values()) {
            for (JSONObject ref : objects(gm.optJSONArray("policies"))) {
                wanted.put(ref.getString("policy_id") + "#" + ref.getLong("version"), ref.getString("sha256"));
            }
        }
        for (JSONObject e : objects(body.optJSONArray("policies"))) {
            try {
                Envelope env = Envelope.fromJson(e);
                if (!"policy_version".equals(env.type)) throw new VerifyException(VerifyException.Code.WRONG_ROLE, env.type);
                JSONObject p = st.trust.open(env, now);
                if (!st.trust.tenantId.equals(p.optString("tenant_id"))) throw new VerifyException(VerifyException.Code.WRONG_TENANT, "policy");
                String key = p.getString("policy_id") + "#" + p.getLong("version");
                String sha = wanted.get(key);
                if (sha == null) continue; // not referenced: ignore
                if (!sha.equals(env.payloadSha256())) throw new VerifyException(VerifyException.Code.HASH_MISMATCH, key);
                st.policies.put(key, p);
            } catch (VerifyException | RuntimeException ex) {
                out.problems.add("policy: " + ex.getMessage());
            }
        }
        st.policies.keySet().retainAll(wanted.keySet());

        // 4. Merge everything held.
        List<JSONObject> refs = new ArrayList<>();
        for (JSONObject gm : st.groupManifests.values()) refs.addAll(objects(gm.optJSONArray("policies")));
        List<JSONObject> held = new ArrayList<>();
        for (Map.Entry<String, JSONObject> en : st.policies.entrySet()) held.add(en.getValue());
        out.merged = PolicyMerge.merge(refs, held, platform);
        st.mergedSha256 = out.merged.sha256();

        // 5. Commands: verified, for this device, unexpired, never run twice.
        long nowSecs = now.getEpochSecond();
        st.seenCommands.values().removeIf(exp -> exp < nowSecs - 86400);
        for (JSONObject e : objects(body.optJSONArray("commands"))) {
            String cid = null;
            try {
                Envelope env = Envelope.fromJson(e);
                if (!"command".equals(env.type)) throw new VerifyException(VerifyException.Code.WRONG_ROLE, env.type);
                JSONObject c = st.trust.open(env, now);
                cid = c.getString("command_id");
                if (st.seenCommands.containsKey(cid)) continue;
                if (!st.deviceId.equals(c.optString("device_id")) || !st.trust.tenantId.equals(c.optString("tenant_id"))) {
                    throw new VerifyException(VerifyException.Code.WRONG_TARGET, cid);
                }
                long exp = Instant.parse(c.getString("expires_at")).getEpochSecond();
                if (exp < nowSecs) throw new VerifyException(VerifyException.Code.EXPIRED, cid);
                st.seenCommands.put(cid, exp);
                if (!COMMAND_TYPES.contains(c.optString("type"))) {
                    out.acks.add(ack(cid, "unsupported", "unknown command type " + c.optString("type"), now));
                    continue;
                }
                out.commands.add(c);
            } catch (VerifyException | RuntimeException ex) {
                out.problems.add("command: " + ex.getMessage());
                if (cid != null) out.acks.add(ack(cid, "rejected", ex.getMessage(), now));
            }
        }
        if (etag != null || path.endsWith("/sync")) st.etag = r.etag;
        return out;
    }

    public static JSONObject ack(String commandId, String status, String detail, Instant at) {
        JSONObject o = new JSONObject();
        o.put("command_id", commandId);
        o.put("status", status);
        if (detail != null) o.put("detail", detail.length() > 2000 ? detail.substring(0, 2000) : detail);
        o.put("at", at.toString());
        return o;
    }

    public void sendAcks(List<JSONObject> results) throws IOException {
        sendAcks(results, "/device/v1/acks");
    }

    public void sendAcks(List<JSONObject> results, String path) throws IOException {
        if (results.isEmpty()) return;
        JSONObject b = new JSONObject();
        b.put("results", new JSONArray(results));
        Response r = http.post(path, b);
        if (r.status != 200) throw new IOException("acks failed: HTTP " + r.status);
    }

    public void sendReport(JSONObject report) throws IOException {
        Response r = http.post("/device/v1/reports", report);
        if (r.status != 200) throw new IOException("report failed: HTTP " + r.status);
    }

    static List<JSONObject> objects(JSONArray a) {
        List<JSONObject> out = new ArrayList<>();
        if (a == null) return out;
        for (int i = 0; i < a.length(); i++) {
            JSONObject o = a.optJSONObject(i);
            if (o != null) out.add(o);
        }
        return out;
    }
}
