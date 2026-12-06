// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.core.InstallPlan;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.SyncEngine;
import net.yplo.mydm.core.TrustStore;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.ToLongFunction;

/**
 * Install plans on Android ({@code mdm.install_plan@1}, docs/contracts/v1.md §38): before the
 * first new APK version of a round is installed, the agent asks the server once about every app
 * the policy names that needs installing (installed version below the policy's), verifies the
 * signed answer ({@code core/InstallPlan}) and installs only what it approves. Held apps report
 * {@code pending}; installed versions stay. Without the setting nothing is asked. Security path.
 */
public final class PlanGate {
    private final JSONObject setting;
    private final SyncEngine.Http http;
    private final TrustStore trust;
    private final String deviceId;
    private final String mergedSha256;
    /** android_app items by their APK hash, with the package and version they install. */
    private final Map<String, InstallPlan.Item> bySha = new HashMap<>();
    private final Map<String, String> pkgBySha = new HashMap<>();
    private final Map<String, Long> wantBySha = new HashMap<>();
    private final Map<String, Boolean> requestedBySha = new HashMap<>();
    private InstallPlan.Result result;

    public PlanGate(List<PolicyMerge.Merged> settings, SyncEngine.Http http, TrustStore trust,
                    String deviceId, String mergedSha256) {
        JSONObject s = null;
        for (PolicyMerge.Merged m : settings) {
            if (InstallPlan.SETTING.equals(m.setting.type) && s == null) s = (JSONObject) m.setting.value;
            if (!"android.applications@1".equals(m.setting.type)) continue;
            JSONArray one = new JSONArray().put(m.setting.toJson());
            for (InstallPlan.Item i : InstallPlan.namedItems(one)) {
                JSONObject v = (JSONObject) m.setting.value;
                JSONObject mdm = v.optJSONObject("mdm");
                bySha.put(i.sha256, i);
                pkgBySha.put(i.sha256, v.optString("packageName"));
                wantBySha.put(i.sha256, Math.max(v.optLong("minimumVersionCode", 0), mdm == null ? 0 : mdm.optLong("versionCode", 0)));
                requestedBySha.put(i.sha256, mdm != null && mdm.optBoolean("requested", false));
            }
        }
        this.setting = s;
        this.http = http;
        this.trust = trust;
        this.deviceId = deviceId;
        this.mergedSha256 = mergedSha256;
    }

    /**
     * Null to install the APK with this hash, otherwise the {@code pending} detail. The first
     * call of a round asks the server about every app that needs installing.
     */
    String held(String sha256, ToLongFunction<String> installedVersion) {
        if ("off".equals(InstallPlan.mode(setting)) || sha256 == null) return null;
        InstallPlan.Item item = bySha.get(sha256);
        if (item == null) return null;
        if (result == null) {
            List<InstallPlan.Item> needed = new ArrayList<>();
            for (Map.Entry<String, InstallPlan.Item> e : bySha.entrySet()) {
                String pkg = pkgBySha.get(e.getKey());
                if (installedVersion.applyAsLong(pkg) < wantBySha.get(e.getKey())) needed.add(e.getValue());
                if (needed.size() == InstallPlan.MAX_ITEMS) break;
            }
            if (!needed.contains(item)) needed.add(item);
            result = InstallPlan.ask(http, trust, deviceId, mergedSha256, needed,
                    Instant.ofEpochMilli(net.yplo.mydm.agent.net.HttpClient.nowMs()));
        }
        boolean asked = result.answer != InstallPlan.Answer.VERIFIED || result.approval.approved.contains(item.key())
                || result.approval.held.containsKey(item.key());
        InstallPlan.Result r = asked ? result
                : InstallPlan.ask(http, trust, deviceId, mergedSha256, java.util.Collections.singletonList(item),
                Instant.ofEpochMilli(net.yplo.mydm.agent.net.HttpClient.nowMs()));
        return InstallPlan.decide(setting, r.answer, r.approval, item, Boolean.TRUE.equals(requestedBySha.get(sha256)));
    }
}
