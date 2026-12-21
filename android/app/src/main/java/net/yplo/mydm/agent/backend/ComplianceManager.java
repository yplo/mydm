// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;
import android.util.Log;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.core.B64;
import net.yplo.mydm.core.ComplianceFacts;
import net.yplo.mydm.core.ComplianceProfile;
import net.yplo.mydm.core.Jcs;
import net.yplo.mydm.core.ManagementMode;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.SyncEngine;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * {@code android.compliance_profile@1} (docs/contracts/v1.md §55): tests the phone against the
 * profile after the other settings of a round, and in enforce mode adds the fixes of failing rules
 * to the settings, so they are applied, kept and undone by the same code as the policy's own.
 *
 * <p>One record per setting id waits in the backend state under {@link #STATE}: when it was tested,
 * the result, the report until the server has it, and the rules whose fix is in place.
 */
public final class ComplianceManager {
    static final String STATE = "compliance";
    private static final String TAG = "mdm.compliance";

    /** Applies a list of settings as one round does, with one result per setting. */
    interface Pass {
        List<PolicyBackend.Result> apply(List<PolicyMerge.Merged> settings);
    }

    private final Context ctx;
    private final AgentStore store;
    /** Setting ids tested in this round. */
    private final Set<String> tested = new TreeSet<>();

    ComplianceManager(Context ctx, AgentStore store) {
        this.ctx = ctx;
        this.store = store;
    }

    /** One profile's fixes: the settings to add, and what to tell about those left out. */
    private static final class Fixes {
        final List<PolicyMerge.Merged> settings = new ArrayList<>();
        /** The rules behind each of {@link #settings}. */
        final List<Set<String>> rules = new ArrayList<>();
        final List<String> notes = new ArrayList<>();
    }

    private static boolean here(PolicyMerge.Merged m, String mode) {
        PolicyMerge.Setting s = m.setting;
        return ComplianceProfile.SETTING.equals(s.typeName()) && s.major() == 1 && s.value instanceof JSONObject
                && ManagementMode.place(mode, s.scope, s.typeName(), s.value).target != ManagementMode.Target.NOT_ALLOWED;
    }

    private static boolean enforces(JSONObject value) {
        return "enforce".equals(value.optString("mode", "audit"));
    }

    private static boolean known(JSONObject value) {
        return enforces(value) || "audit".equals(value.optString("mode", "audit"));
    }

    private static Set<String> strings(JSONArray a) {
        Set<String> out = new TreeSet<>();
        for (int i = 0; a != null && i < a.length(); i++) out.add(a.getString(i));
        return out;
    }

    /** The fixes of {@code rules}; setting types in {@code policy} or {@code taken} are left alone. */
    private static Fixes fixes(PolicyMerge.Merged m, Set<String> rules, Set<String> policy, Set<String> taken) {
        Fixes out = new Fixes();
        JSONObject profile = ((JSONObject) m.setting.value).getJSONObject("profile");
        JSONObject plan = ComplianceProfile.fixes(profile, rules);
        JSONArray conflicts = plan.getJSONArray("conflicts");
        for (int i = 0; i < conflicts.length(); i++) {
            JSONObject c = conflicts.getJSONObject(i);
            out.notes.add("rule " + c.getString("rule_id") + " wants a different " + c.getString("field") + " for " + c.getString("setting_type"));
        }
        JSONObject settings = plan.getJSONObject("settings");
        for (String type : new TreeSet<>(settings.keySet())) {
            String name = type.contains("@") ? type.substring(0, type.lastIndexOf('@')) : type;
            if (ComplianceProfile.SETTING.equals(name)) continue;
            if (policy.contains(name)) {
                out.notes.add("policy sets " + name + ", so its fix is not applied");
                continue;
            }
            if (!taken.add(name)) {
                out.notes.add("another profile already fixes " + name);
                continue;
            }
            JSONObject s = new JSONObject().put("type", type).put("id", "compliance:" + m.setting.id)
                    .put("scope", "device").put("value", settings.get(type));
            out.settings.add(new PolicyMerge.Merged(PolicyMerge.Setting.fromJson(s), m.policyId, m.policyVersion, m.priority));
            out.rules.add(ComplianceProfile.rulesFixedBy(profile, rules, type));
        }
        int manual = plan.getJSONArray("manual").length();
        if (manual > 0) out.notes.add(manual + (manual == 1 ? " failing rule" : " failing rules") + " without an automatic fix");
        return out;
    }

    private static List<PolicyMerge.Merged> with(List<PolicyMerge.Merged> settings, List<Fixes> fixes) {
        List<PolicyMerge.Merged> all = new ArrayList<>(settings);
        for (Fixes f : fixes) all.addAll(f.settings);
        return all;
    }

    private static boolean same(Fixes a, Fixes b) {
        if (a.settings.size() != b.settings.size()) return false;
        for (int i = 0; i < a.settings.size(); i++) {
            if (!Jcs.canonicalString(a.settings.get(i).setting.toJson()).equals(Jcs.canonicalString(b.settings.get(i).setting.toJson()))) return false;
        }
        return true;
    }

    /**
     * One round: the policy's settings with the fixes in place so far, then the tests that are due,
     * then once more with the fixes for what fails now.
     */
    List<PolicyBackend.Result> apply(List<PolicyMerge.Merged> settings, String mode, Pass pass) {
        Set<String> policy = new TreeSet<>();
        List<Integer> profiles = new ArrayList<>();
        for (int i = 0; i < settings.size(); i++) {
            policy.add(settings.get(i).setting.typeName());
            if (here(settings.get(i), mode)) profiles.add(i);
        }
        JSONObject held = records(store);
        Set<String> taken = new TreeSet<>();
        List<Fixes> inPlace = new ArrayList<>();
        for (int i : profiles) {
            PolicyMerge.Merged m = settings.get(i);
            JSONObject rec = held.optJSONObject(m.setting.id);
            Fixes f = new Fixes();
            try {
                if (rec != null && enforces((JSONObject) m.setting.value)) f = fixes(m, strings(rec.optJSONArray("fixed_rules")), policy, taken);
            } catch (RuntimeException e) {
                Log.w(TAG, "fixes of " + m.setting.id + " not read", e); // reported when it is tested
            }
            inPlace.add(f);
        }
        List<PolicyBackend.Result> results = pass.apply(with(settings, inPlace));

        // Test what is due; work out the fixes for what fails.
        Instant now = Instant.ofEpochMilli(HttpClient.nowMs());
        JSONObject records = new JSONObject();
        JSONObject[] reports = new JSONObject[profiles.size()];
        List<Fixes> wanted = new ArrayList<>();
        taken.clear();
        boolean again = false;
        for (int n = 0; n < profiles.size(); n++) {
            PolicyMerge.Merged m = settings.get(profiles.get(n));
            JSONObject value = (JSONObject) m.setting.value;
            JSONObject rec = held.optJSONObject(m.setting.id);
            if (rec == null) rec = new JSONObject();
            records.put(m.setting.id, rec);
            Fixes f = new Fixes();
            try {
                Set<String> rules = strings(rec.optJSONArray("fixed_rules"));
                if (!known(value)) {
                    rec.put("state", "unsupported").put("detail", "mode not supported by this agent");
                } else if (ComplianceProfile.due(rec, hash(value), value.optLong("check_interval_hours", 24), now)) {
                    reports[n] = test(value, mode, now);
                    rules.addAll(ComplianceProfile.failing(reports[n]));
                    rules.removeAll(ComplianceProfile.excused(reports[n]));
                }
                if (enforces(value)) f = fixes(m, rules, policy, taken);
            } catch (RuntimeException e) {
                reports[n] = null;
                rec.put("state", "failed").put("detail", "invalid profile: " + e);
                rec.remove("value_sha256");
                rec.remove("fixed_rules");
            }
            wanted.add(f);
            if (!same(f, inPlace.get(n))) again = true;
        }
        if (again) results = pass.apply(with(settings, wanted));

        List<PolicyBackend.Result> out = new ArrayList<>(results.subList(0, settings.size()));
        int at = settings.size();
        for (int n = 0; n < profiles.size(); n++) {
            PolicyMerge.Merged m = settings.get(profiles.get(n));
            JSONObject value = (JSONObject) m.setting.value;
            JSONObject rec = records.getJSONObject(m.setting.id);
            Fixes f = wanted.get(n);
            boolean changed = !same(f, inPlace.get(n));
            Set<String> fixed = new TreeSet<>();
            for (int k = 0; k < f.settings.size(); k++, at++) {
                PolicyBackend.Result r = results.get(at);
                if ("failed".equals(r.state) || "unsupported".equals(r.state) || "not_allowed".equals(r.state)) {
                    f.notes.add(f.settings.get(k).setting.type + ": " + (r.detail == null ? r.state : r.detail));
                } else {
                    fixed.addAll(f.rules.get(k)); // pending too: the person still has to choose a screen lock
                }
            }
            if (reports[n] != null) {
                keep(rec, value, changed ? test(value, mode, now) : reports[n], f.notes, changed, now);
                rec.put("fixed_rules", new JSONArray(fixed));
                tested.add(m.setting.id);
            }
            out.set(profiles.get(n), new PolicyBackend.Result(rec.optString("state", "unknown"), rec.optString("detail", null)));
        }
        save(records);
        SyncJobService.complianceOffline(ctx, !profiles.isEmpty());
        return out;
    }

    private static String hash(JSONObject value) {
        return B64.sha256Hex(Jcs.canonicalize(value));
    }

    private static void keep(JSONObject rec, JSONObject value, JSONObject report, List<String> notes, boolean changed, Instant now) {
        String state = report.getString("state");
        rec.put("state", "non_compliant".equals(state) ? "failed" : !"compliant".equals(state) ? "unknown" : changed ? "applied" : "compliant");
        StringBuilder d = new StringBuilder(ComplianceProfile.summary(report));
        for (String n : notes) d.append("; ").append(n);
        rec.put("detail", d.length() > 500 ? d.substring(0, 500) : d.toString());
        rec.put("value_sha256", hash(value));
        rec.put("last_run", now.toString());
        rec.put("report", report);
        rec.put("uploaded", false);
        rec.remove("force");
    }

    private JSONObject test(JSONObject value, String mode, Instant now) {
        return ComplianceProfile.evaluate(value, new ComplianceFacts(new CompliancePhone(ctx), mode, now),
                store.config().optString("device_id"), now);
    }

    private static JSONObject records(AgentStore store) {
        JSONObject r = store.backendState().optJSONObject(STATE);
        return r == null ? new JSONObject() : r;
    }

    private void save(JSONObject records) {
        JSONObject bs = store.backendState();
        if (records.length() > 0) bs.put(STATE, records);
        else if (bs.remove(STATE) == null) return;
        store.saveBackendState(bs);
    }

    /**
     * Without a connection (rounds need one): test what is due against the held policy and keep the
     * result for the server. Fixes wait for the next round, which tests again.
     */
    public static void offline(Context ctx, List<PolicyMerge.Merged> settings) {
        ComplianceManager me = new ComplianceManager(ctx, AgentStore.get(ctx));
        String mode = DpcBackend.currentMode(ctx);
        JSONObject records = records(me.store);
        Instant now = Instant.ofEpochMilli(HttpClient.nowMs());
        for (PolicyMerge.Merged m : settings) {
            JSONObject rec = here(m, mode) ? records.optJSONObject(m.setting.id) : null;
            if (rec == null || rec.optBoolean("force")) continue;
            JSONObject value = (JSONObject) m.setting.value;
            if (!known(value) || !ComplianceProfile.due(rec, hash(value), value.optLong("check_interval_hours", 24), now)) continue;
            keep(rec, value, me.test(value, mode, now), new ArrayList<>(), false, now);
            if (enforces(value) && "failed".equals(rec.getString("state"))) rec.put("force", true);
        }
        me.save(records);
    }

    private static String only(JSONObject command) {
        JSONObject p = command.optJSONObject("params");
        return p == null ? null : p.optString("setting_id", null);
    }

    /** {@code compliance_check}: test one setting, or all, in the round that is about to run. */
    public static void force(AgentStore store, JSONObject command) {
        JSONObject bs = store.backendState();
        JSONObject records = bs.optJSONObject(STATE);
        if (records == null) return;
        String only = only(command);
        for (String id : records.keySet()) if (only == null || only.equals(id)) records.getJSONObject(id).put("force", true);
        store.saveBackendState(bs);
    }

    /** The answer to {@code compliance_check}. One that waited for lost mode counts for the next round. */
    PolicyBackend.Result command(JSONObject command) {
        String only = only(command);
        JSONObject records = records(store);
        if (only == null ? records.length() == 0 : !records.has(only)) return new PolicyBackend.Result("failed", "no compliance profile in the policy");
        if (only == null ? !tested.isEmpty() : tested.contains(only)) return PolicyBackend.Result.of("done");
        force(store, command);
        return new PolicyBackend.Result("done", "tested at the next sync");
    }

    /** Sends waiting reports. An older server (404) or a refused report (400) isn't tried again. */
    public static void upload(AgentStore store, HttpClient http) throws Exception {
        JSONObject records = records(store);
        for (String id : records.keySet()) {
            JSONObject rec = records.getJSONObject(id);
            if (rec.isNull("report") || rec.optBoolean("uploaded")) continue;
            SyncEngine.Response r = http.post("/device/v1/compliance/results",
                    new JSONObject().put("setting_id", id).put("report", rec.getJSONObject("report")));
            if (r.status / 100 != 2 && r.status != 404 && r.status != 400) throw new java.io.IOException("compliance results: HTTP " + r.status);
            if (r.status == 400) Log.w(TAG, "results of " + id + " refused: " + r.body);
            JSONObject bs = store.backendState();
            bs.getJSONObject(STATE).getJSONObject(id).put("uploaded", true);
            store.saveBackendState(bs);
        }
    }
}
