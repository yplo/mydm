// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Deterministic merge of group policies (docs/contracts/v1.md §5.3). Java twin of
 * mdm_core::policy::merge; the merged-policy hash must match the server's byte for byte.
 */
public final class PolicyMerge {
    private PolicyMerge() {}

    /** One setting as the contract defines it; unknown fields of the wire form are dropped. */
    public static final class Setting {
        public final String type;
        public final String id;
        public final List<String> platforms;
        public final String scope;
        public final Object value;

        Setting(String type, String id, List<String> platforms, String scope, Object value) {
            this.type = type;
            this.id = id;
            this.platforms = platforms;
            this.scope = scope;
            this.value = value;
        }

        public static Setting fromJson(JSONObject o) {
            List<String> p = new ArrayList<>();
            JSONArray a = o.optJSONArray("platforms");
            if (a != null) for (int i = 0; i < a.length(); i++) p.add(a.optString(i));
            String scope = o.optString("scope", "device");
            if (!scope.equals("device") && !scope.equals("work_profile") && !scope.equals("personal")) scope = "unknown";
            return new Setting(o.getString("type"), o.optString("id", "default"), p, scope, o.opt("value"));
        }

        public String typeName() {
            int at = type.lastIndexOf('@');
            return at < 0 ? type : type.substring(0, at);
        }

        /** Major version, or -1 if missing. */
        public int major() {
            int at = type.lastIndexOf('@');
            if (at < 0) return -1;
            try {
                return Integer.parseInt(type.substring(at + 1));
            } catch (NumberFormatException e) {
                return -1;
            }
        }

        boolean appliesTo(String platform) {
            return platforms.isEmpty() || platforms.contains(platform);
        }

        /** Same shape as the Rust Setting serialisation (platforms omitted when empty). */
        public JSONObject toJson() {
            JSONObject o = new JSONObject();
            o.put("type", type);
            o.put("id", id);
            if (!platforms.isEmpty()) o.put("platforms", new JSONArray(platforms));
            o.put("scope", scope);
            o.put("value", value == null ? JSONObject.NULL : value);
            return o;
        }
    }

    public static final class Merged {
        public final Setting setting;
        public final String policyId;
        public final long policyVersion;
        public final int priority;

        public Merged(Setting s, String policyId, long policyVersion, int priority) {
            this.setting = s;
            this.policyId = policyId;
            this.policyVersion = policyVersion;
            this.priority = priority;
        }
    }

    public static final class Result {
        public final List<Merged> settings;
        public final List<Merged> overridden;

        Result(List<Merged> settings, List<Merged> overridden) {
            this.settings = settings;
            this.overridden = overridden;
        }

        public byte[] canonicalSettings() {
            JSONArray a = new JSONArray();
            for (Merged m : settings) a.put(m.setting.toJson());
            return Jcs.canonicalize(a);
        }

        public String sha256() {
            return B64.sha256Hex(canonicalSettings());
        }
    }

    private static int scopeOrder(String s) {
        switch (s) {
            case "device": return 0;
            case "work_profile": return 1;
            case "personal": return 2;
            default: return 3;
        }
    }

    /** Byte-wise UTF-8 comparison, as Rust orders str. */
    static int cmpUtf8(String a, String b) {
        byte[] x = a.getBytes(StandardCharsets.UTF_8), y = b.getBytes(StandardCharsets.UTF_8);
        int n = Math.min(x.length, y.length);
        for (int i = 0; i < n; i++) {
            int c = (x[i] & 0xff) - (y[i] & 0xff);
            if (c != 0) return c;
        }
        return x.length - y.length;
    }

    /**
     * @param refs     policy references from every group manifest (each: policy_id, version, priority)
     * @param policies verified policy payloads
     * @param platform "android", "windows" or "linux"
     */
    public static Result merge(List<JSONObject> refs, List<JSONObject> policies, String platform) {
        Map<String, Integer> prio = new HashMap<>();
        for (JSONObject r : refs) {
            String k = r.getString("policy_id") + "#" + r.getLong("version");
            int p = r.optInt("priority", 0);
            Integer old = prio.get(k);
            prio.put(k, old == null ? p : Math.max(old, p));
        }
        List<Merged> cands = new ArrayList<>();
        for (JSONObject p : policies) {
            String pid = p.getString("policy_id");
            long ver = p.getLong("version");
            Integer priority = prio.get(pid + "#" + ver);
            if (priority == null) continue;
            JSONArray s = p.optJSONArray("settings");
            if (s == null) continue;
            for (int i = 0; i < s.length(); i++) {
                Setting st = Setting.fromJson(s.getJSONObject(i));
                if (st.appliesTo(platform)) cands.add(new Merged(st, pid, ver, priority));
            }
        }
        Comparator<Merged> byIdentity = (a, b) -> {
            int c = cmpUtf8(a.setting.typeName(), b.setting.typeName());
            if (c != 0) return c;
            c = cmpUtf8(a.setting.id, b.setting.id);
            if (c != 0) return c;
            return Integer.compare(scopeOrder(a.setting.scope), scopeOrder(b.setting.scope));
        };
        cands.sort(byIdentity
                .thenComparing((a, b) -> Integer.compare(b.priority, a.priority))
                .thenComparing((a, b) -> cmpUtf8(a.policyId, b.policyId)));
        List<Merged> kept = new ArrayList<>();
        List<Merged> over = new ArrayList<>();
        Merged last = null;
        for (Merged c : cands) {
            if (last != null && byIdentity.compare(last, c) == 0) {
                over.add(c);
            } else {
                kept.add(c);
                last = c;
            }
        }
        kept.sort((a, b) -> {
            int c = cmpUtf8(a.setting.type, b.setting.type);
            if (c != 0) return c;
            c = cmpUtf8(a.setting.id, b.setting.id);
            if (c != 0) return c;
            return Integer.compare(scopeOrder(a.setting.scope), scopeOrder(b.setting.scope));
        });
        return new Result(kept, over);
    }
}
