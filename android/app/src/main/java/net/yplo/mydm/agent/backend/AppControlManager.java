// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.AppOpsManager;
import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.admin.DevicePolicyManager;
import android.app.usage.UsageEvents;
import android.app.usage.UsageStatsManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.UserManager;
import android.util.Log;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentApp;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.ui.Lang;
import net.yplo.mydm.core.AppControl;
import net.yplo.mydm.core.SyncEngine;

import java.security.MessageDigest;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/**
 * {@code android.app_control@1} on a device-owner phone (PLAN.md, "Application allow and block
 * lists (app control)"). Block lists suspend, hide or uninstall the listed apps; allow lists hide
 * every launchable app that isn't listed (system apps and the agent stay) and turn installs from
 * other sources off. Training and audit record the installed apps (once a day) and what would be
 * blocked. Everything this class changed is kept in the backend state under {@code app_control}
 * and undone when the setting or the entry goes (AGENTS.md: DpcBackend changes only what drifted
 * and undoes what a later policy drops). Users are told with a notification that offers Request
 * approval; the request and the observations go to /device/v1/app-control/* ({@link #sync}).
 */
public final class AppControlManager {
    private static final String TAG = "MyDM.AppControl";
    static final String KEY = "app_control";
    public static final String ACTION_REQUEST = "net.yplo.mydm.agent.APP_CONTROL_REQUEST";
    private static final int MAX_EVENTS = 500;
    private static final int MAX_OBS = 2000;

    private final Context ctx;
    private final DevicePolicyManager dpm;
    private final ComponentName admin;

    public AppControlManager(Context ctx, DevicePolicyManager dpm, ComponentName admin) {
        this.ctx = ctx;
        this.dpm = dpm;
        this.admin = admin;
    }

    static JSONObject state(JSONObject bs) {
        JSONObject s = bs.optJSONObject(KEY);
        if (s == null) {
            s = new JSONObject();
            bs.put(KEY, s);
        }
        return s;
    }

    /** The packages app control holds suspended now. */
    static Set<String> suspendedBy(JSONObject bs) {
        JSONObject s = bs.optJSONObject(KEY);
        return s == null ? new HashSet<>() : set(s, "suspended");
    }

    static Set<String> set(JSONObject s, String k) {
        Set<String> out = new HashSet<>();
        JSONArray a = s.optJSONArray(k);
        if (a != null) for (int i = 0; i < a.length(); i++) out.add(a.optString(i));
        return out;
    }

    static String certSha256(Signature sig) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(sig.toByteArray());
            return AgentStore.hex(d).toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return "";
        }
    }

    @SuppressWarnings("deprecation")
    static Set<String> certsOf(PackageInfo p) {
        Set<String> out = new HashSet<>();
        if (Build.VERSION.SDK_INT >= 28 && p.signingInfo != null) {
            Signature[] s = p.signingInfo.hasMultipleSigners() ? p.signingInfo.getApkContentsSigners() : p.signingInfo.getSigningCertificateHistory();
            if (s != null) for (Signature x : s) out.add(certSha256(x));
        } else if (p.signatures != null) {
            for (Signature x : p.signatures) out.add(certSha256(x));
        }
        return out;
    }

    @SuppressWarnings("deprecation")
    List<PackageInfo> installed() {
        PackageManager pm = ctx.getPackageManager();
        int flags = Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES;
        // Hidden apps too, or an app this class hid would look uninstalled.
        flags |= PackageManager.MATCH_UNINSTALLED_PACKAGES;
        return pm.getInstalledPackages(flags);
    }

    /**
     * Applies every held {@code android.app_control@1} value together; one result for all of
     * them. {@code values} empty: undo everything.
     */
    public PolicyBackend.Result apply(List<JSONObject> values, JSONObject bs, boolean deviceOwner) {
        long now = System.currentTimeMillis();
        JSONObject s = state(bs);
        AppControl.Effective e = AppControl.merge(values, now);
        String mode = e.mode;
        long trainUntil = s.optLong("train_until", 0);
        boolean override = trainUntil > now;
        if ("enforce".equals(mode) && s.optLong("suspend_until", 0) > now) mode = "audit";
        if (override && AppControl.rank(mode) < 1) mode = "train";
        boolean record = "train".equals(mode) || "audit".equals(mode) || override;
        Set<String> wantSuspended = new HashSet<>(), wantHidden = new HashSet<>(), wantGone = new HashSet<>();
        String today = LocalDate.now(ZoneOffset.UTC).toString();
        String own = ctx.getPackageName();
        PackageManager pm = ctx.getPackageManager();
        List<String> wouldBlock = new ArrayList<>();
        Set<String> hadHidden = set(s, "hidden"), hadSuspended = set(s, "suspended");
        Map<String, PackageInfo> recordable = new HashMap<>();
        InstallSource source = new InstallSource(ctx);
        if (!values.isEmpty() || override) {
            for (PackageInfo p : installed()) {
                ApplicationInfo ai = p.applicationInfo;
                boolean system = ai != null && (ai.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
                boolean ours = own.equals(p.packageName);
                Set<String> certs = certsOf(p);
                AppControl.Origin origin = source.of(p.packageName);
                AppControl.Verdict v = AppControl.decide(e, p.packageName, certs, origin, system, ours, exception(s, p.packageName, certs, now));
                // An allow list only hides apps a person can open; services and libraries stay. An app
                // this class hid has no launcher entry any more, so it still counts (found on the
                // emulator: it was unhidden the next round).
                boolean launchable = pm.getLaunchIntentForPackage(p.packageName) != null
                        || hadHidden.contains(p.packageName) || hadSuspended.contains(p.packageName);
                if (v.block && ("blocked".equals(v.reason) || launchable)) {
                    if ("enforce".equals(mode)) {
                        if ("blocked".equals(v.reason) && "uninstall".equals(e.blockAction)) wantGone.add(p.packageName);
                        else if ("hide".equals(e.blockAction) || "not_listed".equals(v.reason)) wantHidden.add(p.packageName);
                        else wantSuspended.add(p.packageName);
                    } else if ("audit".equals(mode)) {
                        wouldBlock.add(p.packageName);
                    }
                }
                if (record && !system && !ours) {
                    observe(s, today, p, certs, origin, v.block && AppControl.rank(mode) >= 2);
                    recordable.put(p.packageName, p);
                }
            }
        }
        boolean usage = false;
        if (record) usage = recordLaunches(s, recordable, now);
        else s.remove("usage_since");
        if (!deviceOwner && !(wantSuspended.isEmpty() && wantHidden.isEmpty() && wantGone.isEmpty())) {
            return new PolicyBackend.Result("not_allowed", "blocking apps needs device owner (work profiles: phase 3)");
        }
        List<String> newlyBlocked = new ArrayList<>();
        try {
            // Suspended apps.
            Set<String> had = set(s, "suspended");
            List<String> on = new ArrayList<>(), off = new ArrayList<>();
            for (String p : wantSuspended) if (!had.contains(p) || !suspended(p)) on.add(p);
            // A compliance pause of work apps keeps its own suspensions (WorkAppsPause).
            Set<String> paused = WorkAppsPause.packages(bs);
            for (String p : had) if (!wantSuspended.contains(p) && !paused.contains(p)) off.add(p);
            if (!on.isEmpty()) dpm.setPackagesSuspended(admin, on.toArray(new String[0]), true);
            if (!off.isEmpty()) dpm.setPackagesSuspended(admin, off.toArray(new String[0]), false);
            for (String p : on) if (!had.contains(p)) newlyBlocked.add(p);
            s.put("suspended", new JSONArray(wantSuspended));
            // Hidden apps.
            had = set(s, "hidden");
            for (String p : wantHidden) {
                if (!dpm.isApplicationHidden(admin, p)) dpm.setApplicationHidden(admin, p, true);
                if (!had.contains(p)) newlyBlocked.add(p);
            }
            for (String p : had) if (!wantHidden.contains(p)) dpm.setApplicationHidden(admin, p, false);
            s.put("hidden", new JSONArray(wantHidden));
            // Uninstalled (blocked, block_action uninstall): removed once; reinstalls are removed again.
            for (String p : wantGone) {
                uninstall(p);
                newlyBlocked.add(p);
            }
            // Installs from other sources, for an enforced allow list.
            boolean restrict = "enforce".equals(mode) && e.allowList && !e.allowInstallSources;
            boolean restricted = s.optBoolean("restricted_sources", false);
            if (restrict != restricted) {
                InstallSourceWindow.close(ctx); // puts back first what a question had lifted
                if (restrict) {
                    dpm.addUserRestriction(admin, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES);
                    if (Build.VERSION.SDK_INT >= 29) dpm.addUserRestriction(admin, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY);
                } else {
                    // A work profile has this block from Android itself, so it stays there.
                    if (deviceOwner) dpm.clearUserRestriction(admin, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES);
                    if (Build.VERSION.SDK_INT >= 29) dpm.clearUserRestriction(admin, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY);
                }
                s.put("restricted_sources", restrict);
            }
        } catch (SecurityException ex) {
            return new PolicyBackend.Result("not_allowed", ex.getMessage());
        }
        for (String p : newlyBlocked) {
            String name = label(p);
            event(s, "blocked", p, name, "enforce", e);
            recent(s, p, name);
            if (e.userStyles.contains("notification") || e.userStyles.contains("dialog")) notifyBlocked(p, name, e);
        }
        JSONObject would = s.optJSONObject("would");
        if (would == null) {
            would = new JSONObject();
            s.put("would", would);
        }
        for (String p : wouldBlock) {
            if (!today.equals(would.optString(p, ""))) {
                event(s, "would_block", p, label(p), "audit", e);
                would.put(p, today);
            }
        }
        s.put("exceptions_allowed", e.exceptionsAllowed);
        s.put("durations", new JSONArray(e.durations));
        if (values.isEmpty() && !override) return PolicyBackend.Result.of("compliant");
        String detail = mode + (e.allowList ? ", allow list" : ", block list")
                + (record ? (usage ? ", launches recorded" : ", installed apps only (usage access not given)") : "")
                + (wantSuspended.size() + wantHidden.size() > 0 ? ", " + (wantSuspended.size() + wantHidden.size()) + " apps blocked" : "");
        return new PolicyBackend.Result("compliant", detail);
    }

    private boolean suspended(String pkg) {
        try {
            return dpm.isPackageSuspended(admin, pkg);
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    private static boolean exception(JSONObject s, String pkg, Set<String> certs, long now) {
        JSONArray ex = s.optJSONArray("exceptions");
        if (ex == null) return false;
        for (int i = 0; i < ex.length(); i++) {
            JSONObject x = ex.optJSONObject(i);
            if (x == null || x.optLong("until", 0) <= now) continue;
            if (!pkg.equals(x.optString("package"))) continue;
            String c = x.optString("cert", "");
            if (c.isEmpty() || certs.contains(c)) return true;
        }
        return false;
    }

    private String label(String pkg) {
        try {
            PackageManager pm = ctx.getPackageManager();
            return pm.getApplicationLabel(pm.getApplicationInfo(pkg, PackageManager.MATCH_UNINSTALLED_PACKAGES)).toString();
        } catch (Exception e) {
            return pkg;
        }
    }

    /** Usage access (the user's "Usage access" switch, or granted when the device was set up). */
    boolean usageAccess() {
        try {
            AppOpsManager ops = (AppOpsManager) ctx.getSystemService(Context.APP_OPS_SERVICE);
            int uid = ctx.getApplicationInfo().uid;
            int m = Build.VERSION.SDK_INT >= 29
                    ? ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, uid, ctx.getPackageName())
                    : ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, uid, ctx.getPackageName());
            if (m == AppOpsManager.MODE_DEFAULT) {
                return ctx.checkSelfPermission(android.Manifest.permission.PACKAGE_USAGE_STATS) == PackageManager.PERMISSION_GRANTED;
            }
            return m == AppOpsManager.MODE_ALLOWED;
        } catch (RuntimeException ex) {
            return false;
        }
    }

    /**
     * Training from launches (PLAN.md, "Application allow and block lists (app control)"): with
     * usage access, every time an app came to the foreground since the last round counts as a run,
     * so training sees which apps are used, not only which are installed. Without it training keeps
     * to installed apps. Returns whether launches could be read.
     */
    boolean recordLaunches(JSONObject s, Map<String, PackageInfo> apps, long now) {
        if (!usageAccess()) {
            s.put("usage_access", false);
            return false;
        }
        s.put("usage_access", true);
        long since = s.optLong("usage_since", 0);
        // The first round looks back a day; never more than a week (the system keeps about that).
        if (since <= 0 || since > now) since = now - 86_400_000L;
        since = Math.max(since, now - 7 * 86_400_000L);
        UsageStatsManager usm = (UsageStatsManager) ctx.getSystemService(Context.USAGE_STATS_SERVICE);
        Map<String, long[]> runs = new HashMap<>();
        try {
            UsageEvents ev = usm.queryEvents(since, now);
            UsageEvents.Event e = new UsageEvents.Event();
            while (ev != null && ev.hasNextEvent()) {
                ev.getNextEvent(e);
                // 1 = ACTIVITY_RESUMED (MOVE_TO_FOREGROUND before API 29).
                if (e.getEventType() != 1 || !apps.containsKey(e.getPackageName())) continue;
                String day = Instant.ofEpochMilli(e.getTimeStamp()).atZone(ZoneOffset.UTC).toLocalDate().toString();
                long[] r = runs.computeIfAbsent(day + "|" + e.getPackageName(), k -> new long[]{0, Long.MAX_VALUE, 0});
                r[0]++;
                r[1] = Math.min(r[1], e.getTimeStamp());
                r[2] = Math.max(r[2], e.getTimeStamp());
            }
        } catch (RuntimeException ex) {
            Log.w(TAG, "usage events not read", ex);
            return false;
        }
        s.put("usage_since", now);
        JSONObject obs = s.optJSONObject("obs");
        if (obs == null) {
            obs = new JSONObject();
            s.put("obs", obs);
        }
        for (Map.Entry<String, long[]> r : runs.entrySet()) {
            String day = r.getKey().substring(0, r.getKey().indexOf('|'));
            String pkg = r.getKey().substring(r.getKey().indexOf('|') + 1);
            // Run counts add up on the server, so they have keys of their own.
            String key = r.getKey() + "|runs";
            JSONObject o = obs.optJSONObject(key);
            if (o == null) {
                if (obs.length() >= MAX_OBS) continue;
                PackageInfo p = apps.get(pkg);
                o = new JSONObject();
                o.put("day", day);
                o.put("program", program(p, certsOf(p), new InstallSource(ctx).of(p.packageName)));
                o.put("runs", 0);
                o.put("blocked", 0);
                o.put("first_seen", Instant.ofEpochMilli(r.getValue()[1]).toString());
                obs.put(key, o);
            }
            o.put("runs", o.optLong("runs", 0) + r.getValue()[0]);
            o.put("last_seen", Instant.ofEpochMilli(r.getValue()[2]).toString());
        }
        if (!runs.isEmpty()) Log.i(TAG, "launches recorded: " + runs.size() + " app-days");
        return true;
    }

    static JSONObject program(PackageInfo p, Set<String> certs, AppControl.Origin origin) {
        JSONObject o = new JSONObject();
        o.put("package", p.packageName);
        if (p.versionName != null) o.put("version", p.versionName);
        if (!certs.isEmpty()) o.put("signing_cert_sha256", certs.iterator().next());
        if (origin != null) o.put("origin", origin.json());
        return o;
    }

    private static void observe(JSONObject s, String day, PackageInfo p, Set<String> certs, AppControl.Origin origin, boolean blocked) {
        JSONObject obs = s.optJSONObject("obs");
        if (obs == null) {
            obs = new JSONObject();
            s.put("obs", obs);
        }
        String key = day + "|" + p.packageName;
        JSONObject sent = s.optJSONObject("obs_sent");
        if (obs.has(key) || (sent != null && sent.has(key)) || obs.length() >= MAX_OBS) return;
        JSONObject o = new JSONObject();
        o.put("day", day);
        o.put("program", program(p, certs, origin));
        o.put("runs", 0);
        o.put("blocked", blocked ? 1 : 0);
        o.put("installed_only", true);
        obs.put(key, o);
    }

    private void event(JSONObject s, String kind, String pkg, String name, String mode, AppControl.Effective e) {
        JSONArray ev = s.optJSONArray("events");
        if (ev == null) {
            ev = new JSONArray();
            s.put("events", ev);
        }
        if (ev.length() >= MAX_EVENTS) return;
        JSONObject x = new JSONObject();
        x.put("id", UUID.randomUUID().toString());
        x.put("at", Instant.now().toString());
        x.put("kind", kind);
        JSONObject prog = new JSONObject().put("package", pkg).put("product", name);
        x.put("program", prog);
        String entry = blockedBy(e, pkg);
        JSONObject reason = new JSONObject().put("kind", entry == null ? (e.allowList ? "not_listed" : "blocked") : "blocked");
        if (entry != null) {
            reason.put("entry", entry);
            x.put("entry", entry);
        }
        x.put("reason", reason);
        x.put("count", 1);
        x.put("mode", mode);
        x.put("mechanism", "dpc");
        ev.put(x);
    }

    /** The block entry naming the app, if any (the server's events name it). */
    private static String blockedBy(AppControl.Effective e, String pkg) {
        for (AppControl.Entry b : e.block) if (b.pkg.equals(pkg)) return b.id;
        return null;
    }

    private static void recent(JSONObject s, String pkg, String name) {
        JSONArray r = s.optJSONArray("recent");
        if (r == null) r = new JSONArray();
        JSONArray out = new JSONArray();
        out.put(new JSONObject().put("package", pkg).put("name", name).put("at", Instant.now().toString()));
        for (int i = 0; i < r.length() && out.length() < 50; i++) out.put(r.get(i));
        s.put("recent", out);
    }

    private void uninstall(String pkg) {
        try {
            Intent i = new Intent(ctx, InstallResultReceiver.class).setAction(AppInstaller.ACTION_RESULT).putExtra("package", pkg).putExtra("uninstall", true);
            PendingIntent p = PendingIntent.getBroadcast(ctx, pkg.hashCode(), i, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE);
            if (dpm.isUninstallBlocked(admin, pkg)) dpm.setUninstallBlocked(admin, pkg, false);
            ctx.getPackageManager().getPackageInstaller().uninstall(pkg, p.getIntentSender());
        } catch (RuntimeException e) {
            Log.w(TAG, "uninstall of a blocked app failed: " + pkg, e);
        }
    }

    /** A notification for a newly blocked app, with Request approval when the policy allows it. */
    private void notifyBlocked(String pkg, String name, AppControl.Effective e) {
        Context l = Lang.wrap(ctx);
        String body = l.getString(R.string.app_blocked_body, name);
        if (e.message != null) body = body + " " + e.message;
        Notification.Builder b = new Notification.Builder(ctx, AgentApp.CHANNEL)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle(l.getString(R.string.app_blocked_title))
                .setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setAutoCancel(true);
        if (e.exceptionsAllowed) {
            Intent i = new Intent(ctx, AppControlRequestReceiver.class).setAction(ACTION_REQUEST).putExtra("package", pkg).putExtra("name", name);
            PendingIntent pi = PendingIntent.getBroadcast(ctx, pkg.hashCode(), i, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            b.addAction(new Notification.Action.Builder(null, l.getString(R.string.app_request_approval), pi).build());
        }
        ctx.getSystemService(NotificationManager.class).notify(("ac:" + pkg).hashCode(), b.build());
    }

    /** A user's request for a blocked app (from the notification). The app comes from the agent's own list of recent blocks. */
    public static boolean request(Context ctx, String pkg) {
        AgentStore store = AgentStore.get(ctx);
        JSONObject bs = store.backendState();
        JSONObject s = state(bs);
        if (!s.optBoolean("exceptions_allowed", true)) return false;
        JSONArray r = s.optJSONArray("recent");
        JSONObject found = null;
        for (int i = 0; r != null && i < r.length(); i++) {
            if (pkg.equals(r.getJSONObject(i).optString("package"))) found = r.getJSONObject(i);
        }
        if (found == null) return false;
        JSONArray reqs = s.optJSONArray("requests");
        if (reqs == null) reqs = new JSONArray();
        if (reqs.length() >= 50) return false;
        JSONArray d = s.optJSONArray("durations");
        int minutes = d != null && d.length() > 0 ? d.optInt(0, 1440) : 1440;
        JSONObject req = new JSONObject();
        req.put("id", UUID.randomUUID().toString());
        req.put("at", Instant.now().toString());
        req.put("program", new JSONObject().put("package", pkg).put("product", found.optString("name", pkg)));
        req.put("minutes", minutes);
        reqs.put(req);
        s.put("requests", reqs);
        store.saveBackendState(bs);
        return true;
    }

    // ---- commands ----

    public static PolicyBackend.Result command(AgentStore store, String type, JSONObject params) {
        JSONObject bs = store.backendState();
        JSONObject s = state(bs);
        long now = System.currentTimeMillis();
        PolicyBackend.Result r;
        switch (type) {
            case "app_control_train": {
                int m = AppControl.clampTrainMinutes(params == null ? 0 : params.optInt("duration_minutes", 0));
                if (m == 0) s.remove("train_until");
                else s.put("train_until", now + m * 60_000L);
                r = new PolicyBackend.Result("done", m == 0 ? "training stopped" : "training for " + m + " minutes");
                break;
            }
            case "app_control_allow": {
                JSONObject match = params == null ? null : params.optJSONObject("match");
                long until = params == null ? 0 : AppControlTime.parse(params.optString("until", ""));
                if (match == null || !"android_package".equals(match.optString("kind")) || until <= now) {
                    return new PolicyBackend.Result("failed", "needs an android_package match and a future until");
                }
                until = Math.min(until, now + AppControl.MINUTES_ALLOW_MAX * 60_000L);
                JSONArray ex = s.optJSONArray("exceptions");
                if (ex == null) ex = new JSONArray();
                ex.put(new JSONObject().put("package", match.optString("package"))
                        .put("cert", match.optString("signing_cert_sha256", "").toLowerCase(Locale.ROOT)).put("until", until));
                s.put("exceptions", ex);
                r = new PolicyBackend.Result("done", match.optString("package") + " allowed");
                break;
            }
            case "app_control_suspend": {
                int m = Math.max(0, Math.min(AppControl.MINUTES_SUSPEND_MAX, params == null ? 0 : params.optInt("minutes", 0)));
                if (m == 0) s.remove("suspend_until");
                else s.put("suspend_until", now + m * 60_000L);
                r = new PolicyBackend.Result("done", m == 0 ? "enforcement back on" : "enforcement suspended for " + m + " minutes");
                break;
            }
            default:
                return null;
        }
        store.saveBackendState(bs);
        return r;
    }

    // ---- reporting ----

    /** Sends observations, events and requests; keeps them when the server can't take them yet. */
    public static void sync(AgentStore store, HttpClient http) {
        JSONObject bs = store.backendState();
        JSONObject s = state(bs);
        if (s.optBoolean("server_lacks", false)) return;
        JSONObject obs = s.optJSONObject("obs");
        JSONArray events = s.optJSONArray("events");
        JSONArray reqs = s.optJSONArray("requests");
        try {
            if (obs != null && obs.length() > 0) {
                JSONArray list = new JSONArray();
                for (Iterator<String> it = obs.keys(); it.hasNext(); ) list.put(obs.getJSONObject(it.next()));
                SyncEngine.Response r = http.post("/device/v1/app-control/observations", new JSONObject().put("v", 1).put("observations", list));
                Log.i(TAG, "observations sent: " + r.status);
                if (r.status == 404) {
                    s.put("server_lacks", true);
                } else if (r.status / 100 == 2) {
                    // Keep today's keys so the same apps aren't recorded twice a day.
                    JSONObject sent = new JSONObject();
                    for (Iterator<String> it = obs.keys(); it.hasNext(); ) sent.put(it.next(), true);
                    s.put("obs", new JSONObject());
                    s.put("obs_sent", sent);
                }
            }
            if (!s.optBoolean("server_lacks", false) && ((events != null && events.length() > 0) || (reqs != null && reqs.length() > 0))) {
                JSONObject body = new JSONObject().put("v", 1)
                        .put("events", events == null ? new JSONArray() : events)
                        .put("requests", reqs == null ? new JSONArray() : reqs);
                SyncEngine.Response r = http.post("/device/v1/app-control/events", body);
                Log.i(TAG, "events sent: " + r.status);
                if (r.status == 404) {
                    s.put("server_lacks", true);
                } else if (r.status / 100 == 2) {
                    s.put("events", new JSONArray());
                    s.put("requests", new JSONArray());
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "app control reports not sent; retried next run", e);
        }
        store.saveBackendState(bs);
    }

    /** RFC 3339 times from the server. */
    static final class AppControlTime {
        static long parse(String s) {
            try {
                return Instant.parse(s).toEpochMilli();
            } catch (RuntimeException e) {
                try {
                    return java.time.OffsetDateTime.parse(s).toInstant().toEpochMilli();
                } catch (RuntimeException e2) {
                    return 0;
                }
            }
        }
    }
}
