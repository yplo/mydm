// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.io.IOException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeMap;

/**
 * Install plans and short-lived approvals (docs/contracts/v1.md §38), the Java twin of
 * {@code mdm_core::install_plan}: {@link #namedItems} says which installable items a merged
 * policy names (the same rule as the server's check), {@link #verify} checks a
 * {@code plan_approval} envelope (command key at its issue time, this device, nonce and policy
 * hash, not expired, every item accounted for), {@link #decide} applies
 * {@code mdm.install_plan@1}. Platform code collects the new versions of a round, calls
 * {@link #ask} and reports held items {@code pending}.
 */
public final class InstallPlan {
    private InstallPlan() {
    }

    public static final String PATH = "/device/v1/install-plans";
    public static final String SETTING = "mdm.install_plan@1";
    public static final String FORMAT = "plan_approval@1";
    public static final int MAX_ITEMS = 200;
    public static final int DEFAULT_APPROVAL_HOURS = 24;

    /** One item of a plan. Kinds the reader doesn't know stay as their string. */
    public static final class Item {
        public final String kind, id, version, sha256;
        public final Long size;

        public Item(String kind, String id, String version, String sha256, Long size) {
            this.kind = kind;
            this.id = id;
            this.version = version;
            this.sha256 = sha256;
            this.size = size;
        }

        /** What identifies the item in an answer (the size is informational). */
        public String key() {
            return kind + "\u0000" + id + "\u0000" + (version == null ? "\u0001" : version) + "\u0000"
                    + (sha256 == null ? "\u0001" : sha256);
        }

        public JSONObject toJson() {
            JSONObject o = new JSONObject().put("kind", kind).put("id", id);
            if (version != null) o.put("version", version);
            if (sha256 != null) o.put("sha256", sha256);
            if (size != null) o.put("size", size);
            return o;
        }

        static Item fromJson(JSONObject o) {
            return new Item(knownKind(o.optString("kind")), o.optString("id"),
                    o.has("version") && !o.isNull("version") ? o.getString("version") : null,
                    o.has("sha256") && !o.isNull("sha256") ? o.getString("sha256") : null,
                    o.has("size") && !o.isNull("size") ? o.getLong("size") : null);
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Item && ((Item) other).key().equals(key());
        }

        @Override
        public int hashCode() {
            return key().hashCode();
        }

        @Override
        public String toString() {
            return toJson().toString();
        }
    }

    static final Set<String> KINDS = new HashSet<>(java.util.Arrays.asList(
            "app", "store_app", "app_upgrade", "os_update", "driver", "firmware", "android_app", "agent"));

    static String knownKind(String k) {
        return KINDS.contains(k) ? k : "unknown";
    }

    /** {@code mode} of the setting: {@code off}, {@code prefer} or {@code require}; later values count as prefer. */
    public static String mode(JSONObject setting) {
        if (setting == null) return "off";
        String m = setting.optString("mode", "off");
        if (m.equals("off") || m.equals("require")) return m;
        return "prefer";
    }

    public static int approvalHours(JSONObject setting) {
        int h = setting == null ? DEFAULT_APPROVAL_HOURS : setting.optInt("approval_hours", DEFAULT_APPROVAL_HOURS);
        return Math.max(1, Math.min(168, h));
    }

    private static String text(JSONObject o, String k) {
        if (o == null || !o.has(k) || o.isNull(k)) return null;
        Object v = o.get(k);
        if (v instanceof Number) {
            long l = ((Number) v).longValue();
            return ((Number) v).doubleValue() == l ? Long.toString(l) : v.toString();
        }
        String s = v.toString();
        return s.isEmpty() ? null : s;
    }

    private static String hash(JSONObject o) {
        String h = o == null ? null : text(o, "sha256");
        return h == null ? null : h.toLowerCase(Locale.ROOT);
    }

    private static Long size(JSONObject o) {
        return o != null && o.has("size") && o.get("size") instanceof Number ? o.getLong("size") : null;
    }

    /** The installable items a list of merged settings names, in the same order as mdm-core. */
    public static List<Item> namedItems(JSONArray settings) {
        TreeMap<String, Item> out = new TreeMap<>();
        for (int i = 0; i < settings.length(); i++) {
            JSONObject s = settings.getJSONObject(i);
            String type = s.optString("type");
            String sid = s.optString("id", "default");
            JSONObject v = s.optJSONObject("value");
            if (v == null) continue;
            JSONObject mdm = v.optJSONObject("mdm");
            String action = v.optString("action", "");
            boolean removing = action.equals("remove") || action.equals("absent") || action.equals("uninstall");
            switch (type) {
                case "desktop.applications@1":
                case "desktop.runtime@1":
                case "linux.k3s@1":
                case "linux.apk_package@1":
                case "freebsd.pkg_package@1":
                case "windows.archive_app@1":
                case "windows.msix_app@1":
                    if (!removing && hash(mdm) != null) add(out, new Item("app", sid, text(v, "version"), hash(mdm), size(mdm)));
                    break;
                case "desktop.store_app@1":
                    if (hash(mdm) != null) add(out, new Item("store_app", sid, text(v, "version"), hash(mdm), size(mdm)));
                    break;
                case "desktop.app_upgrade@1":
                    if (hash(mdm) != null) add(out, new Item("app_upgrade", sid, text(v, "version"), hash(mdm), size(mdm)));
                    break;
                case "android.applications@1":
                    if (hash(mdm) != null && !"BLOCKED".equals(v.optString("installType"))) {
                        add(out, new Item("android_app", sid, text(mdm, "versionCode"), hash(mdm), size(mdm)));
                    }
                    break;
                case "windows.updates@1": {
                    JSONArray list = v.optJSONArray("install");
                    for (int j = 0; list != null && j < list.length(); j++) {
                        String id = text(list.optJSONObject(j), "update_id");
                        if (id != null) add(out, new Item("os_update", id.toLowerCase(Locale.ROOT), null, null, null));
                    }
                    break;
                }
                case "linux.firmware_updates@1": {
                    JSONArray list = v.optJSONArray("firmware");
                    for (int j = 0; list != null && j < list.length(); j++) {
                        JSONObject f = list.optJSONObject(j);
                        String id = text(f, "release_id");
                        if (id != null) add(out, new Item("firmware", id, text(f, "version"), hash(f), size(f)));
                    }
                    break;
                }
                case "windows.driver_updates@1": {
                    JSONArray list = v.optJSONArray("drivers");
                    for (int j = 0; list != null && j < list.length(); j++) {
                        JSONObject d = list.optJSONObject(j);
                        String a = d == null ? "" : d.optString("action", "");
                        String id = text(d, "update_id");
                        if (id != null && !a.equals("rollback") && !a.equals("remove") && !a.equals("block") && !a.equals("uninstall")) {
                            add(out, new Item("driver", id.toLowerCase(Locale.ROOT), text(d, "version"), hash(d), size(d)));
                        }
                    }
                    break;
                }
                default:
                    break;
            }
        }
        return new ArrayList<>(out.values());
    }

    /** Kinds sort in the order mdm-core declares them, then id, version and hash. */
    private static final List<String> KIND_ORDER = java.util.Arrays.asList(
            "app", "store_app", "app_upgrade", "os_update", "driver", "firmware", "android_app", "agent", "unknown");

    private static void add(TreeMap<String, Item> out, Item i) {
        String sort = String.format(Locale.ROOT, "%02d", KIND_ORDER.indexOf(i.kind)) + "\u0000" + i.id + "\u0000"
                + (i.version == null ? "" : "\u0001" + i.version) + "\u0000" + (i.sha256 == null ? "" : "\u0001" + i.sha256)
                + "\u0000" + (i.size == null ? "" : "\u0001" + String.format(Locale.ROOT, "%020d", i.size));
        out.put(sort, i);
    }

    /** A verified answer. */
    public static final class Approval {
        public final Instant issuedAt, expiresAt;
        public final Set<String> approved = new HashSet<>();
        /** Held item key to {reason, retry_after or null}. */
        public final java.util.Map<String, String[]> held = new java.util.HashMap<>();

        Approval(Instant issuedAt, Instant expiresAt) {
            this.issuedAt = issuedAt;
            this.expiresAt = expiresAt;
        }
    }

    /** Check a {@code plan_approval} envelope against the plan that was sent. */
    public static Approval verify(TrustStore trust, Envelope env, String deviceId, String nonce,
                                  String mergedSha256, List<Item> sent, Instant now) throws VerifyException {
        if (!"plan_approval".equals(env.type)) throw new VerifyException(VerifyException.Code.PAYLOAD, "not a plan approval envelope");
        JSONObject claimed = Envelope.parse(env.payloadBytes());
        Instant at;
        try {
            at = Instant.parse(claimed.getString("issued_at"));
        } catch (RuntimeException e) {
            throw new VerifyException(VerifyException.Code.PAYLOAD, "plan approval without issued_at");
        }
        JSONObject p = Envelope.parse(trust.verify(env, at));
        if (!FORMAT.equals(p.optString("format"))) throw new VerifyException(VerifyException.Code.UNSUPPORTED_FORMAT, "unsupported plan approval format");
        if (!deviceId.equalsIgnoreCase(p.optString("device_id"))) throw new VerifyException(VerifyException.Code.WRONG_TARGET, "the approval names another device");
        if (!nonce.equals(p.optString("nonce"))) throw new VerifyException(VerifyException.Code.WRONG_TARGET, "the approval echoes another nonce");
        if (!mergedSha256.equals(p.optString("merged_policy_sha256"))) throw new VerifyException(VerifyException.Code.WRONG_TARGET, "the approval is for another policy");
        Instant issued = Instant.parse(p.getString("issued_at"));
        Instant expires = Instant.parse(p.getString("expires_at"));
        if (!expires.isAfter(now) || issued.isAfter(expires)) throw new VerifyException(VerifyException.Code.EXPIRED, "the approval expired");
        Set<String> want = new HashSet<>();
        for (Item i : sent) want.add(i.key());
        Approval a = new Approval(issued, expires);
        Set<String> got = new HashSet<>();
        JSONArray ok = p.optJSONArray("approved");
        for (int i = 0; ok != null && i < ok.length(); i++) {
            String k = Item.fromJson(ok.getJSONObject(i)).key();
            if (!want.contains(k) || !got.add(k)) throw new VerifyException(VerifyException.Code.PAYLOAD, "the approval doesn't match the plan");
            a.approved.add(k);
        }
        JSONArray held = p.optJSONArray("held");
        for (int i = 0; held != null && i < held.length(); i++) {
            JSONObject h = held.getJSONObject(i);
            String k = Item.fromJson(h).key();
            if (!want.contains(k) || !got.add(k)) throw new VerifyException(VerifyException.Code.PAYLOAD, "the approval doesn't match the plan");
            a.held.put(k, new String[]{h.optString("reason", "unknown"), h.isNull("retry_after") ? null : h.optString("retry_after", null)});
        }
        if (got.size() != want.size()) throw new VerifyException(VerifyException.Code.PAYLOAD, "the approval leaves out an item of the plan");
        return a;
    }

    /** Plain words for a hold reason (the {@code pending} detail). */
    public static String describe(String reason) {
        switch (reason) {
            case "stale_policy": return "the server has a newer policy for this device; syncing first";
            case "not_in_policy": return "the server's policy does not name this version";
            case "not_approved": return "this version is not approved yet";
            case "approval_revoked": return "the approval of this version was withdrawn";
            case "rollout_halted": return "the rollout of this version is halted";
            case "not_yet": return "this device's turn in the rollout has not come yet";
            case "wrong_architecture": return "this package is for another processor";
            default: return "the server held this install";
        }
    }

    /** How the server answered. */
    public enum Answer { VERIFIED, NOT_SUPPORTED, UNAVAILABLE }

    /**
     * The decision for one item: null to install, otherwise the {@code pending} detail.
     * {@code askedByPerson}: an install a person asked for in the store, never held under prefer.
     */
    public static String decide(JSONObject setting, Answer answer, Approval approval, Item item, boolean askedByPerson) {
        String mode = mode(setting);
        if (mode.equals("off")) return null;
        boolean require = mode.equals("require");
        switch (answer) {
            case VERIFIED:
                if (approval.approved.contains(item.key())) return null;
                if (!require && askedByPerson) return null;
                String[] h = approval.held.get(item.key());
                return describe(h == null ? "unknown" : h[0]);
            case NOT_SUPPORTED:
                return require ? "the server does not check install plans" : null;
            default:
                return require ? "the server could not confirm this install" : null;
        }
    }

    /** A fresh nonce: base64url of 32 random bytes. */
    public static String nonce() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return B64.encode(b);
    }

    /** The result of {@link #ask}. */
    public static final class Result {
        public final Answer answer;
        public final Approval approval;

        Result(Answer answer, Approval approval) {
            this.answer = answer;
            this.approval = approval;
        }
    }

    /**
     * Ask the server about {@code items} (at most {@link #MAX_ITEMS}) and verify the answer. Never
     * throws for the server's sake: an older server is {@code NOT_SUPPORTED}, anything else that
     * fails is {@code UNAVAILABLE} (§38.5).
     */
    public static Result ask(SyncEngine.Http http, TrustStore trust, String deviceId, String mergedSha256,
                             List<Item> items, Instant now) {
        String nonce = nonce();
        JSONArray list = new JSONArray();
        for (Item i : items) list.put(i.toJson());
        JSONObject body = new JSONObject().put("v", 1).put("nonce", nonce)
                .put("merged_policy_sha256", mergedSha256).put("items", list);
        try {
            SyncEngine.Response r = http.post(PATH, body);
            if (r.status == 404 || r.status == 405) return new Result(Answer.NOT_SUPPORTED, null);
            if (r.status < 200 || r.status >= 300) return new Result(Answer.UNAVAILABLE, null);
            Envelope env = Envelope.fromJson(new JSONObject(r.body).getJSONObject("approval"));
            return new Result(Answer.VERIFIED, verify(trust, env, deviceId, nonce, mergedSha256, items, now));
        } catch (IOException | VerifyException | RuntimeException e) {
            return new Result(Answer.UNAVAILABLE, null);
        }
    }
}
