// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.sync;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.util.Log;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.backend.ComplianceManager;
import net.yplo.mydm.agent.backend.DpcBackend;
import net.yplo.mydm.agent.backend.PolicyBackend;
import net.yplo.mydm.agent.backend.RemovalManager;
import net.yplo.mydm.agent.net.DeviceIdentity;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.LostMode;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.SyncEngine;
import net.yplo.mydm.core.SyncRound;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * HTTPS polling as a scheduled job (PLAN.md, "HTTPS fallback polling"). Each run: sync, apply the
 * merged policy through the backend (which also fixes drift), run new commands, acknowledge them,
 * and send a compliance report. JobScheduler adds exponential backoff when a run fails; MQTT push
 * in a foreground service comes later in phase 3.
 */
public final class SyncJobService extends JobService {
    private static final String TAG = "mdm.sync";
    static final int PERIODIC_ID = 1001;
    static final int NOW_ID = 1002;
    /** One later run after the server said it was busy (contract §37). */
    static final int BUSY_ID = 1003;
    /** The next look at a sign-in the enrollment waits for. */
    static final int POLL_ID = 1004;
    /** After an app was installed, updated or removed. */
    static final int APPS_ID = 1005;
    /** Compliance tests while the device has no connection (contract §55.3). */
    static final int COMPLIANCE_ID = 1006;

    /** Looks once an hour, connected or not, whether a compliance test is due ({@code on}: the policy has a profile). */
    public static void complianceOffline(Context ctx, boolean on) {
        JobScheduler js = ctx.getSystemService(JobScheduler.class);
        boolean scheduled = js.getPendingJob(COMPLIANCE_ID) != null;
        if (!on) {
            if (scheduled) js.cancel(COMPLIANCE_ID);
        } else if (!scheduled) {
            js.schedule(new JobInfo.Builder(COMPLIANCE_ID, new ComponentName(ctx, SyncJobService.class))
                    .setPeriodic(60 * 60 * 1000L)
                    .setPersisted(true)
                    .build());
        }
    }

    /** Synchronized with the rounds: both write the agent's state. */
    private static synchronized void testOffline(Context ctx) {
        AgentStore store = AgentStore.get(ctx);
        SyncEngine.State st = store.isEnrolled() ? store.loadState() : null;
        if (st == null) return;
        ComplianceManager.offline(ctx, PolicyMerge.merge(refs(st), new ArrayList<>(st.policies.values()), "android").settings);
    }

    public static void schedulePeriodic(Context ctx) {
        JobScheduler js = ctx.getSystemService(JobScheduler.class);
        // 15 minutes is the platform minimum for periodic jobs; also the default drift-check interval.
        js.schedule(new JobInfo.Builder(PERIODIC_ID, new ComponentName(ctx, SyncJobService.class))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPeriodic(15 * 60 * 1000L)
                .setPersisted(true)
                .build());
        ContactLossJob.schedule(ctx);
    }

    /** What the round does now, and the check a person asked for (the status screen, the store). */
    public static final SyncRound ROUNDS = new SyncRound();

    /** A round for somebody who waits for it: now, also while a failed one waits for its next try. */
    public static void askedFor(Context ctx) {
        ctx.getSystemService(JobScheduler.class).cancel(NOW_ID);
        syncNow(ctx);
    }

    public static void syncNow(Context ctx) {
        JobScheduler js = ctx.getSystemService(JobScheduler.class);
        // Re-scheduling replaces a pending job and restarts its wait; keep the one already queued.
        if (js.getPendingJob(NOW_ID) != null) return;
        js.schedule(new JobInfo.Builder(NOW_ID, new ComponentName(ctx, SyncJobService.class))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setBackoffCriteria(60_000, JobInfo.BACKOFF_POLICY_EXPONENTIAL)
                .build());
    }

    /**
     * A round soon after an app changed, so the server hears of it and the policy is checked again
     * (an app it requires comes back). Changes often come together, and one app reaches many devices at
     * once: the round waits 20 to 60 seconds (Android may add more), and changes until then belong to it.
     */
    public static void appsChanged(Context ctx) {
        if (!AgentStore.get(ctx).isEnrolled()) return;
        JobScheduler js = ctx.getSystemService(JobScheduler.class);
        if (js.getPendingJob(APPS_ID) != null) return;
        js.schedule(new JobInfo.Builder(APPS_ID, new ComponentName(ctx, SyncJobService.class))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setMinimumLatency(20_000 + (long) (Math.random() * 40_000))
                .build());
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        if (params.getJobId() == COMPLIANCE_ID) {
            new Thread(() -> {
                try {
                    testOffline(getApplicationContext());
                } catch (Exception e) {
                    Log.w(TAG, "compliance test failed", e);
                }
                jobFinished(params, false);
            }, "mdm-compliance").start();
            return true;
        }
        new Thread(() -> {
            boolean retry = false;
            try {
                runOnce(getApplicationContext());
            } catch (Exception e) {
                Log.w(TAG, "sync failed", e);
                AgentStore s = AgentStore.get(getApplicationContext());
                if (s.isEnrolled()) {
                    String m = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                    s.recordRound(Instant.now(), m, null);
                }
                SyncEngine.Busy busy = busyIn(e);
                if (busy != null) {
                    // A busy server names the earliest retry (contract §37): the periodic job
                    // keeps its 15 minutes; an immediate run waits at least that long.
                    if (params.getJobId() == NOW_ID) {
                        retryAfterBusy(getApplicationContext(), busy.retryAfterSecs);
                    }
                } else {
                    // Immediate runs (enrollment, "sync now") retry with backoff; the periodic job just runs again.
                    retry = params.getJobId() == NOW_ID;
                }
            }
            jobFinished(params, retry);
        }, "mdm-sync").start();
        return true;
    }

    private static SyncEngine.Busy busyIn(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof SyncEngine.Busy) return (SyncEngine.Busy) t;
        }
        return null;
    }

    /** One run in {@code secs} seconds (a sign-in being waited for, follow-ups part 5). */
    public static void runIn(Context ctx, long secs) {
        ctx.getSystemService(JobScheduler.class).schedule(
                new JobInfo.Builder(POLL_ID, new ComponentName(ctx, SyncJobService.class))
                        .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                        .setMinimumLatency(Math.max(2, secs) * 1000L)
                        .build());
    }

    /** Run once more after a busy answer, no sooner than {@code Backoff.afterBusy}. */
    public static void retryAfterBusy(Context ctx, long retryAfterSecs) {
        long wait = net.yplo.mydm.core.Backoff.afterBusy(retryAfterSecs, 60, Math.random());
        ctx.getSystemService(JobScheduler.class).schedule(
                new JobInfo.Builder(BUSY_ID, new ComponentName(ctx, SyncJobService.class))
                        .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                        .setMinimumLatency(wait * 1000L)
                        .build());
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return true;
    }

    /** One full round. Synchronized: the periodic and immediate jobs never overlap. */
    public static synchronized void runOnce(Context ctx) throws Exception {
        ROUNDS.begin();
        try {
            round(ctx);
        } catch (Exception e) {
            ROUNDS.failed(SyncRound.kind(e));
            throw e;
        } finally {
            ROUNDS.end();
        }
    }

    private static void round(Context ctx) throws Exception {
        AgentStore store = AgentStore.get(ctx);
        if (!store.isEnrolled()) {
            net.yplo.mydm.agent.provisioning.Enrollment.runPending(ctx); // throws → job retried with backoff
            if (!store.isEnrolled()) return;
        }
        net.yplo.mydm.agent.backend.InstallSourceWindow.closeStale(ctx);
        JSONObject cfg = store.config();
        // The last policy's dns_memory_minutes, also right after the app restarted.
        net.yplo.mydm.agent.net.DeviceRoute.setMemoryMinutes(store.backendState()
                .optInt("dns_memory_minutes", net.yplo.mydm.agent.net.DeviceRoute.DEFAULT_MEMORY_MINUTES));
        String credential = new String(store.getSecret("credential"), StandardCharsets.UTF_8);
        HttpClient http = new HttpClient(cfg.getString("server_url"), cfg.optString("ca_sha256", null), credential);
        // Wrong clocks (contract §33): an impossible clock is replaced by the known floor or the
        // server's signed time, and corrected where mdm.signed_time@1 allows.
        SyncEngine.State held = store.loadState();
        ClockGuard.check(ctx, store, http, held, signedTimeSetting(held));
        Instant now = Instant.ofEpochMilli(HttpClient.nowMs());
        if (DeviceIdentity.renewalDue(new java.util.Date(now.toEpochMilli()))) {
            try {
                if (renewCertificate(http, "/device/v1/certificate/renew") == null) {
                    Log.i(TAG, "device certificate renewed");
                    http = new HttpClient(cfg.getString("server_url"), cfg.optString("ca_sha256", null), credential);
                }
            } catch (Exception e) {
                Log.w(TAG, "certificate renewal failed; will retry", e);
            }
        }
        SyncEngine engine = new SyncEngine(http, "android");
        SyncEngine.State st = store.loadState();
        st.runBy(net.yplo.mydm.agent.BuildConfig.VERSION_NAME); // saved only with the answer it asks for
        PolicyMerge.Result before = PolicyMerge.merge(refs(st), new ArrayList<>(st.policies.values()), "android");
        SyncEngine.Outcome o;
        try {
            o = engine.sync(st, now);
        } catch (SyncEngine.Unauthorized u) {
            if (!DeviceIdentity.hasCertificate()) throw u;
            // Most likely the certificate expired while the device was away: the recovery path.
            String refused = renewCertificate(http, "/device/v1/recover/renew");
            if (refused != null) {
                ROUNDS.failed(refused.contains("\"reenrollment_needed\"") ? SyncRound.Error.REENROLL : SyncRound.Error.REFUSED);
            }
            if (refused == null) {
                Log.i(TAG, "expired device certificate replaced through the recovery path");
                if (!recovered) {
                    recovered = true;
                    try {
                        round(ctx);
                    } finally {
                        recovered = false;
                    }
                }
                return;
            }
            recoverCommands(ctx, store, http, engine, st, now, refused.contains("\"reenrollment_needed\""));
            return;
        }
        // The answer was verified: the phone has contact (contract §57). Before anything else, so a
        // lock for lost contact is off when this round's settings and commands come.
        net.yplo.mydm.agent.backend.ContactLossGuard.contact(ctx);
        ServerRoots.follow(store, st, credential);
        store.saveState(st); // held manifests, revisions and seen commands survive a crash below

        DpcBackend backend = new DpcBackend(ctx, http);
        // Drift loop: the backend re-checks everything each run, even when nothing new arrived.
        PolicyMerge.Result merged = o.merged != null ? o.merged : PolicyMerge.merge(refs(st), new ArrayList<>(st.policies.values()), "android");
        // What somebody asked for is done; the installs of this round show on the apps themselves.
        ROUNDS.checked(SyncRound.changes(before, merged), System.currentTimeMillis());
        backend.plan = new net.yplo.mydm.agent.backend.PlanGate(merged.settings, http, st.trust, st.deviceId, merged.sha256());
        for (JSONObject c : o.commands) if ("compliance_check".equals(c.optString("type"))) ComplianceManager.force(store, c);
        // The store's history: what people or Google Play changed since, then what this round changes.
        net.yplo.mydm.agent.backend.StoreHistory.look(ctx, merged.settings);
        List<PolicyBackend.Result> results = backend.apply(merged.settings);
        net.yplo.mydm.agent.backend.StoreHistory.look(ctx, merged.settings);

        RemovalManager.remember(ctx, merged.settings);
        if (!o.notModified) {
            List<String> handedOut = new ArrayList<>();
            for (JSONObject c : o.commands) handedOut.add(c.optString("command_id"));
            RemovalManager.settle(ctx, handedOut);
        }

        List<JSONObject> acks = new ArrayList<>(o.acks);
        for (JSONObject c : commandsToRun(store, o.commands, now)) {
            // Lost mode (contract §42.2): only some commands run now; the rest wait, unacknowledged,
            // until it ends (they stay pending on the server).
            JSONObject lost = store.lostMode();
            if (!LostMode.runsNow(lost, c.optString("type")) && LostMode.hold(lost, c)) {
                store.saveLostMode(lost);
                continue;
            }
            if (waitsForNotice(ctx, store, st, c)) continue;
            PolicyBackend.Result r = backend.runCommand(c);
            acks.add(SyncEngine.ack(c.getString("command_id"), r.state, r.detail, Instant.now()));
        }
        // A wipe, profile removal or work-profile unenroll accepted above (contract §31).
        boolean wipe = backend.wipePending();
        engine.sendAcks(acks);
        try {
            finishRound(ctx, store, http, engine, backend, st, o, merged, results, cfg, now, wipe);
        } finally {
            // Acknowledged first: after this the device (or work profile) and its state are gone.
            // Run even when the rest of the round failed, since the server already counts it done.
            if (wipe) backend.wipe();
        }
    }

    private static void finishRound(Context ctx, AgentStore store, HttpClient http, SyncEngine engine, DpcBackend backend,
            SyncEngine.State st, SyncEngine.Outcome o, PolicyMerge.Result merged, List<PolicyBackend.Result> results,
            JSONObject cfg, Instant now, boolean wipe) throws Exception {
        JSONArray queued = store.events();
        JSONObject rep = report(merged, results, o, st, now);
        for (int i = 0; i < queued.length(); i++) rep.getJSONArray("events").put(queued.get(i));
        engine.sendReport(rep);
        if (store.status().has(AgentStore.REENROLL_SINCE)) net.yplo.mydm.agent.ui.Notifications.cancelReenroll(ctx);
        store.recordRound(Instant.now(), null, rep.getJSONArray("settings"));
        store.dropEvents(queued.length());
        try {
            ComplianceManager.upload(store, http);
        } catch (Exception e) {
            Log.w(TAG, "compliance results not sent", e); // kept for the next run
        }
        // App control: training data, blocks and users' requests.
        net.yplo.mydm.agent.backend.AppControlManager.sync(store, http);
        // The personal side's notice key from the setup's extras, registered once (work profiles).
        net.yplo.mydm.agent.provisioning.WorkProfileNotices.registerPending(ctx, http);
        try {
            RemovalManager.refresh(ctx, http);
        } catch (Exception e) {
            Log.w(TAG, "removal request not refreshed", e); // asked again on the next run
        }
        if (cfg.optBoolean("offline_secret_used", false)) rotateOfflineSecret(store, http);
        try {
            net.yplo.mydm.agent.location.LocationReporter.send(store, http);
        } catch (Exception e) {
            Log.w(TAG, "locations not sent", e); // kept for the next run
        }
        try {
            Inventory.sendIfChanged(ctx, store, http, now);
        } catch (Exception e) {
            Log.w(TAG, "inventory not sent", e); // retried on the next run
        }
        if (!wipe) {
            try {
                ResetTokenVault.run(store, http, backend, st, now);
            } catch (Exception e) {
                Log.w(TAG, "passcode reset token not rotated; retried next run", e);
            }
            try {
                BreakglassVault.run(store, http, st, now);
            } catch (Exception e) {
                Log.w(TAG, "break-glass codes not escrowed; retried next run", e);
            }
        }
    }

    /**
     * This round's commands, after those that waited for lost mode to end (unexpired ones only, in
     * the order they came).
     */
    static List<JSONObject> commandsToRun(AgentStore store, List<JSONObject> fresh, Instant now) {
        List<JSONObject> out = new ArrayList<>();
        if (!LostMode.active(store.lostMode())) {
            JSONObject bs = store.backendState();
            JSONArray w = bs.optJSONArray(net.yplo.mydm.agent.backend.LostModeManager.WAITING);
            if (w != null) {
                for (int i = 0; i < w.length(); i++) {
                    JSONObject c = w.optJSONObject(i);
                    try {
                        if (c != null && Instant.parse(c.getString("expires_at")).isAfter(now)) out.add(c);
                    } catch (RuntimeException ignored) {
                        // unreadable: dropped
                    }
                }
                bs.remove(net.yplo.mydm.agent.backend.LostModeManager.WAITING);
                store.saveBackendState(bs);
            }
        }
        out.addAll(fresh);
        return out;
    }

    /**
     * An approved removal request whose notice still runs: the command is neither run nor
     * acknowledged, and the server hands it out again in the round that this schedules.
     */
    private static boolean waitsForNotice(Context ctx, AgentStore store, SyncEngine.State st, JSONObject c) {
        long left = RemovalManager.hold(ctx, c);
        if (left <= 0) return false;
        st.seenCommands.remove(c.optString("command_id"));
        st.etag = null;
        store.saveState(st);
        runIn(ctx, left);
        return true;
    }

    private static boolean recovered;

    /** The held {@code mdm.signed_time@1} value, or null (the defaults). */
    static JSONObject signedTimeSetting(SyncEngine.State st) {
        try {
            for (PolicyMerge.Merged m : PolicyMerge.merge(refs(st), new ArrayList<>(st.policies.values()), "android").settings) {
                if (net.yplo.mydm.core.SignedTime.SETTING.equals(m.setting.type) && m.setting.value instanceof JSONObject) {
                    return (JSONObject) m.setting.value;
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "held policy not readable for the clock check", e);
        }
        return null;
    }

    /**
     * A new key under the other Keystore alias and its certificate from {@code path}; switches to it
     * only when the server issued one. Null when renewed, else the server's refusal (for example
     * {@code reenrollment_needed} beyond the grace window on the recovery path).
     */
    static String renewCertificate(HttpClient http, String path) throws Exception {
        String next = DeviceIdentity.nextAlias();
        JSONObject req = new JSONObject();
        req.put("csr", DeviceIdentity.newKeyAndCsr(next));
        SyncEngine.Response r = http.post(path, req);
        if (r.status != 200) {
            Log.w(TAG, "renewal at " + path + " refused: HTTP " + r.status);
            return r.body == null ? "" : r.body;
        }
        JSONArray chain = new JSONObject(r.body).getJSONArray("certificate_chain");
        List<String> pems = new ArrayList<>();
        for (int i = 0; i < chain.length(); i++) pems.add(chain.getString(i));
        DeviceIdentity.storeChain(next, DeviceIdentity.parsePems(pems));
        return null;
    }

    /** Beyond the grace window: collect and run only pending unenroll and wipe commands. */
    static void recoverCommands(Context ctx, AgentStore store, HttpClient http, SyncEngine engine, SyncEngine.State st, Instant now, boolean reenroll) throws Exception {
        // Told once, not every round: the device tries again every 15 minutes.
        if (reenroll && store.markReenrollNeeded(now)) {
            net.yplo.mydm.agent.ui.Notifications.reenrollNeeded(ctx);
            store.queueEvent("certificate_expired", now, new JSONObject().put("detail", "re-enrollment needed: the device certificate expired more than the grace window ago"));
        }
        SyncEngine.Outcome o = engine.recoverCommands(st, now);
        store.saveState(st);
        DpcBackend backend = new DpcBackend(ctx, http);
        List<JSONObject> acks = new ArrayList<>(o.acks);
        for (JSONObject c : o.commands) {
            String t = c.optString("type");
            if (!"unenroll".equals(t) && !"wipe".equals(t) && !"remove_work_profile".equals(t)) continue;
            if (waitsForNotice(ctx, store, st, c)) continue;
            PolicyBackend.Result r = backend.runCommand(c);
            acks.add(SyncEngine.ack(c.getString("command_id"), r.state, r.detail, Instant.now()));
        }
        engine.sendAcks(acks, "/device/v1/recover/acks");
        if (store.isEnrolled()) store.recordRound(Instant.now(), "the server refused the expired device certificate", null);
        if (backend.wipePending()) backend.wipe();
    }

    /** Fetch a fresh offline secret after a code was used (server keeps the old one for 7 days). */
    static void rotateOfflineSecret(AgentStore store, HttpClient http) {
        try {
            SyncEngine.Response r = http.post("/device/v1/offline-secret/rotate", new JSONObject());
            if (r.status != 200) return;
            store.putSecret("offline_secret", net.yplo.mydm.core.B64.decode(new JSONObject(r.body).getString("offline_secret")));
            JSONObject c = store.config();
            c.remove("offline_secret_used");
            store.saveConfig(c);
        } catch (Exception e) {
            Log.w(TAG, "offline secret rotation failed; retried next run", e);
        }
    }

    static List<JSONObject> refs(SyncEngine.State st) {
        List<JSONObject> refs = new ArrayList<>();
        for (JSONObject gm : st.groupManifests.values()) {
            JSONArray a = gm.optJSONArray("policies");
            if (a != null) for (int i = 0; i < a.length(); i++) refs.add(a.getJSONObject(i));
        }
        return refs;
    }

    static JSONObject report(PolicyMerge.Result merged, List<PolicyBackend.Result> results, SyncEngine.Outcome o,
                             SyncEngine.State st, Instant now) {
        JSONArray settings = new JSONArray();
        for (int i = 0; i < merged.settings.size(); i++) {
            PolicyMerge.Setting s = merged.settings.get(i).setting;
            PolicyBackend.Result r = results.get(i);
            JSONObject x = new JSONObject();
            x.put("type", s.type);
            x.put("id", s.id);
            x.put("scope", s.scope);
            x.put("state", r.state);
            if (r.detail != null) x.put("detail", r.detail);
            settings.put(x);
        }
        JSONArray events = new JSONArray();
        for (String p : o.problems) {
            JSONObject e = new JSONObject();
            e.put("type", "security.verification_failed");
            e.put("at", now.toString());
            e.put("data", new JSONObject().put("problem", p));
            events.put(e);
        }
        JSONObject r = new JSONObject();
        r.put("observed_at", now.toString());
        r.put("merged_policy_sha256", merged.sha256());
        r.put("settings", settings);
        r.put("events", events);
        return r;
    }
}
