// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.PendingIntent;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.ui.InstallNotifications;
import net.yplo.mydm.agent.ui.KioskInstallBar;
import net.yplo.mydm.core.Abis;
import net.yplo.mydm.core.AppChoices;
import net.yplo.mydm.core.B64;
import net.yplo.mydm.core.InstallPrompts;
import net.yplo.mydm.core.KioskInstalls;
import net.yplo.mydm.core.DownloadTurn;
import net.yplo.mydm.core.SyncEngine;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * {@code android.applications@1} in offline mode (PLAN.md "App lifecycle"): installs from the
 * content store by SHA-256, silently as device owner. In a work profile (docs/design/android-management-modes.md,
 * "Build spec: work profiles") an app already on the personal side is copied in silently, and a
 * first install waits for the person to confirm it (notification), as Android requires there. Before installing, the APK's hash, package
 * name and signing certificate are checked against the signed policy, so a swapped file never
 * reaches PackageInstaller.
 */
public final class AppInstaller {
    static final String ACTION_RESULT = "net.yplo.mydm.agent.INSTALL_RESULT";
    private static final long MAX_APK = 2L * 1024 * 1024 * 1024;

    private final Context ctx;
    private final DevicePolicyManager dpm;
    private final ComponentName admin;
    private final HttpClient http;
    /** Business hours and activity holds for updates of installed apps; set per apply round. */
    UpdateGate gate;
    /** Asking before an update closes an app (contract §56); set per apply round. */
    PromptGate prompts;
    /** Install plans (contract §38); set per apply round, null: nothing asked. */
    PlanGate plan;
    /** Roaming, metered networks and the user's pause (contract §45); set per apply round, null: no rules. */
    DownloadGate downloads;
    /** Packages waiting for their turn to download (contract §37.1); set per apply round. */
    DownloadTurn turn;

    public AppInstaller(Context ctx, DevicePolicyManager dpm, ComponentName admin, HttpClient http) {
        this.ctx = ctx;
        this.dpm = dpm;
        this.admin = admin;
        this.http = http;
    }

    /** The name the policy gives the app ({@code mdm.name}), or null when it gives none. */
    public static String policyName(JSONObject v) {
        JSONObject mdm = v.optJSONObject("mdm");
        String n = mdm == null ? "" : mdm.optString("name", "").trim();
        return n.isEmpty() ? null : n;
    }

    /**
     * The app's name for people: the installed app's own label, else the name in the policy, else
     * the package name (older servers send no name).
     */
    public static String displayName(Context ctx, JSONObject v) {
        String pkg = v.optString("packageName");
        try {
            PackageManager pm = ctx.getPackageManager();
            CharSequence l = pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0));
            if (l != null && l.length() > 0) return l.toString();
        } catch (PackageManager.NameNotFoundException | RuntimeException e) {
            // not installed yet
        }
        String n = policyName(v);
        return n == null ? pkg : n;
    }

    /** Installed versionCode, or -1. */
    public long installedVersion(String pkg) {
        try {
            PackageInfo pi = ctx.getPackageManager().getPackageInfo(pkg, 0);
            return Build.VERSION.SDK_INT >= 28 ? pi.getLongVersionCode() : pi.versionCode;
        } catch (PackageManager.NameNotFoundException e) {
            return -1;
        }
    }

    boolean isInstalled(String pkg) {
        try {
            ctx.getPackageManager().getPackageInfo(pkg, 0);
            return true;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    PolicyBackend.Result apply(JSONObject v, JSONObject state) {
        String pkg = v.getString("packageName");
        String type = v.optString("installType", "INSTALL_TYPE_UNSPECIFIED");
        JSONObject mdm = v.optJSONObject("mdm");
        if (pkg.equals(ctx.getPackageName())) {
            return new PolicyBackend.Result("unsupported", "the agent updates itself through signed agent releases");
        }
        // An APK with native code for another processor is never installed: not for this device,
        // not a failure (core/Abis). An app already there stays managed (hidden, uninstall block).
        String wrongCpu = "BLOCKED".equals(type) ? null : Abis.mismatch(Build.SUPPORTED_ABIS, v);
        if (wrongCpu != null && !isInstalled(pkg)) {
            return new PolicyBackend.Result("unsupported", wrongCpu);
        }
        settleGoingBack(state, pkg, mdm == null ? 0 : mdm.optLong("versionCode", 0));
        switch (type) {
            case "BLOCKED":
                if (isInstalled(pkg)) {
                    uninstall(pkg);
                    return new PolicyBackend.Result("pending", "removing blocked app");
                }
                return PolicyBackend.Result.of("compliant");
            case "AVAILABLE":
            case "INSTALL_TYPE_UNSPECIFIED":
                // Offered in the app store screen: only a version that is there already, or one
                // the agent took away to go back, is the agent's to change.
                if (!goingBack(state, pkg, v)) {
                    if (!isInstalled(pkg)) return PolicyBackend.Result.of("compliant");
                    AppChoices.Step step = AppChoices.step(v, installedVersion(pkg));
                    if (step != AppChoices.Step.UPDATE && step != AppChoices.Step.GO_BACK) {
                        return extras(pkg, v, true);
                    }
                }
                return bring(pkg, v, state, type, wrongCpu);
            case "PREINSTALLED":
                if (state.optBoolean("preinstalled:" + pkg, false) || isInstalled(pkg)) {
                    state.put("preinstalled:" + pkg, true);
                    return extras(pkg, v, isInstalled(pkg));
                }
                // fall through: install once
            case "FORCE_INSTALLED":
            case "REQUIRED_FOR_SETUP":
            case "KIOSK":
                return bring(pkg, v, state, type, wrongCpu);
            default:
                return new PolicyBackend.Result("unsupported", "installType " + type);
        }
    }

    /** In the state of the rounds: the version an app was uninstalled for, and what was tried. */
    private static final String GOING_BACK = "going_back:", WENT_BACK = "went_back:";

    /** Forgets what an earlier round noted once the version is there or the policy names another. */
    private void settleGoingBack(JSONObject state, String pkg, long named) {
        if (state.has(GOING_BACK + pkg) && (state.optLong(GOING_BACK + pkg) != named || installedVersion(pkg) == named)) {
            state.remove(GOING_BACK + pkg);
        }
        if (state.has(WENT_BACK + pkg) && !state.optString(WENT_BACK + pkg).endsWith(">" + named)) {
            state.remove(WENT_BACK + pkg);
        }
    }

    /** Whether the agent uninstalled the app to go back to the version the policy names. */
    private boolean goingBack(JSONObject state, String pkg, JSONObject v) {
        if (!state.has(GOING_BACK + pkg)) return false;
        JSONObject mdm = v.optJSONObject("mdm");
        return !isInstalled(pkg) && mdm != null && mdm.has("sha256");
    }

    /** Installs the policy's version, updates to it or goes back to it, as far as the policy says. */
    private PolicyBackend.Result bring(String pkg, JSONObject v, JSONObject state, String type, String wrongCpu) {
        JSONObject mdm = v.optJSONObject("mdm");
        long want = Math.max(v.optLong("minimumVersionCode", 0), mdm == null ? 0 : mdm.optLong("versionCode", 0));
        long have = installedVersion(pkg);
        AppChoices.Step step = have < 0 ? AppChoices.Step.UPDATE : AppChoices.step(v, have);
        boolean back = step == AppChoices.Step.GO_BACK;
        String stays = back ? cantGoBack(pkg, wrongCpu) : null;
        if (have >= 0 && (step != AppChoices.Step.UPDATE && !back || stays != null)) {
            if ("PREINSTALLED".equals(type)) state.put("preinstalled:" + pkg, true);
            PolicyBackend.Result r = extras(pkg, v, true);
            if (stays != null) return new PolicyBackend.Result(r.state, "version " + have + " stays: " + stays);
            if (step == AppChoices.Step.PEOPLE_UPDATE) {
                return new PolicyBackend.Result(r.state, "version " + have + " stays until someone updates it in the app store");
            }
            return r;
        }
        // Once for each pair of versions: an app that something else updates again would
        // otherwise lose its data in every round.
        String pair = have + ">" + want;
        if (back && pair.equals(state.optString(WENT_BACK + pkg, ""))) {
            state.remove(GOING_BACK + pkg);
            extras(pkg, v, true);
            return new PolicyBackend.Result("failed", "version " + have + " is there again after going back to version " + want + "; it isn't tried twice, since the app's data is deleted each time");
        }
        // The agent took the newer version away: the approved one comes at once.
        if (goingBack(state, pkg, v)) {
            try {
                if (waitingForUser(ctx, pkg)) return new PolicyBackend.Result("pending", "waiting_for_user: the person must confirm the install (notification)");
                install(pkg, displayName(ctx, v), mdm, false);
                return new PolicyBackend.Result("pending", "going back: installing version " + want);
            } catch (SyncEngine.Busy e) {
                return new PolicyBackend.Result("pending", DownloadTurn.DETAIL);
            } catch (Exception e) {
                return new PolicyBackend.Result("failed", net.yplo.mydm.core.DeviceAddress.shownIn(e.getMessage()));
            }
        }
        // Work profile: an app the person already has on the personal side is copied in
        // without asking (same package, Android keeps one copy of the code).
        if (have < 0 && !dpm.isDeviceOwnerApp(ctx.getPackageName()) && Build.VERSION.SDK_INT >= 28) {
            try {
                if (dpm.installExistingPackage(admin, pkg) && installedVersion(pkg) >= want) {
                    return extras(pkg, v, true);
                }
            } catch (SecurityException | IllegalArgumentException ignored) {
                // not installed on the personal side, or not allowed: install it below
            }
        }
        if (mdm == null || !mdm.has("sha256")) {
            return new PolicyBackend.Result("failed", "no content-store APK in the policy (mdm.sha256)");
        }
        // An update of an installed app waits for business hours and activity
        // (mdm.update_schedule@1); a first install doesn't.
        String item = pkg + ":" + want, asked = "app:" + item, name = displayName(ctx, v);
        // Somebody using the phone is asked first (mdm.install_prompts@1, contract §56), below.
        boolean ask = have >= 0 && prompts != null && prompts.asks() && !mdm.optBoolean("critical", false);
        boolean overdue = false;
        if (have >= 0 && gate != null && !(ask && prompts.pastSchedule(asked))) {
            JSONObject d = ask ? gate.checkAsked("app", item) : gate.check("app", item, false);
            overdue = "deadline".equals(d.optString("decision"));
            if (!net.yplo.mydm.core.UpdateSchedule.goes(d)) {
                if (ask) prompts.heldBack(InstallPrompts.APP, asked, name, true);
                return new PolicyBackend.Result("pending", "update to version " + want + ": "
                        + net.yplo.mydm.core.UpdateSchedule.detail(d));
            }
        }
        // Roaming, metered networks and the person's pause (mdm.download_rules@1, contract
        // §45): installs and updates wait; `mdm.critical` goes when the rules let it.
        if (downloads != null) {
            String d = downloads.check("app", pkg, mdm.optBoolean("critical", false), mdm.optLong("size", -1));
            if (!net.yplo.mydm.core.DownloadRules.GO.equals(d)) {
                if (!net.yplo.mydm.core.DownloadRules.HELD_USER_PAUSE.equals(d)) {
                    KioskInstallBar.report(ctx, pkg, name, KioskInstalls.Phase.WAITING, -1);
                }
                if (ask) prompts.heldBack(InstallPrompts.APP, asked, name, false);
                return new PolicyBackend.Result("pending", downloads.detail(d));
            }
        }
        // Install plans (contract §38): the server may hold this version back.
        if (plan != null) {
            String why = plan.held(mdm.optString("sha256", null), this::installedVersion);
            if (why != null) {
                if (ask) prompts.heldBack(InstallPrompts.APP, asked, name, false);
                return new PolicyBackend.Result("pending", "version " + want + ": " + why);
            }
        }
        if (waitingForUser(ctx, pkg)) {
            return new PolicyBackend.Result("pending", "waiting_for_user: the person must confirm the install (notification)");
        }
        if (ask) {
            JSONObject d = prompts.check(InstallPrompts.APP, asked, name, overdue);
            if (!InstallPrompts.goes(d)) {
                return new PolicyBackend.Result("pending", "update to version " + want + ": " + prompts.detail(d));
            }
        }
        try {
            if (back) {
                // Everything that can be checked is, before anything is deleted.
                verifyVersion(fetch(pkg, name, mdm, false), want);
                state.put(WENT_BACK + pkg, pair).put(GOING_BACK + pkg, want);
                uninstall(pkg);
                return new PolicyBackend.Result("pending", "going back from version " + have + " to " + want + ": removing the app and its data");
            }
            install(pkg, name, mdm, false);
            return new PolicyBackend.Result("pending", "installing version " + mdm.optLong("versionCode"));
        } catch (SyncEngine.Busy e) {
            return new PolicyBackend.Result("pending", DownloadTurn.DETAIL);
        } catch (Exception e) {
            return new PolicyBackend.Result("failed", net.yplo.mydm.core.DeviceAddress.shownIn(e.getMessage()));
        }
    }

    /** Why a newer version stays although the policy goes back, or null when it can. */
    private String cantGoBack(String pkg, String wrongCpu) {
        if (wrongCpu != null) return wrongCpu;
        // In a work profile the person must confirm the install: the app would be gone until then,
        // and a newer copy on the personal side stops it altogether.
        if (!dpm.isDeviceOwnerApp(ctx.getPackageName())) {
            return "in a work profile Android doesn't let the agent put an app back by itself";
        }
        try {
            int f = ctx.getPackageManager().getApplicationInfo(pkg, 0).flags;
            if ((f & (android.content.pm.ApplicationInfo.FLAG_SYSTEM | android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0) {
                return "the app came with the device";
            }
        } catch (PackageManager.NameNotFoundException e) {
            return "the app isn't there";
        }
        return null;
    }

    /** The package is the version it was named as, and this Android installs it. */
    private void verifyVersion(File apk, long want) {
        PackageInfo info = ctx.getPackageManager().getPackageArchiveInfo(apk.getPath(), 0);
        if (info == null || info.applicationInfo == null) throw new IllegalStateException("not an installable APK");
        long code = Build.VERSION.SDK_INT >= 28 ? info.getLongVersionCode() : info.versionCode;
        if (code != want) throw new IllegalStateException("APK is version " + code + ", policy says " + want);
        int least = info.applicationInfo.minSdkVersion, made = info.applicationInfo.targetSdkVersion;
        // Android 14 refuses apps made for Android 5 and older, Android 15 those for 6.
        int accepted = Build.VERSION.SDK_INT >= 35 ? 24 : Build.VERSION.SDK_INT == 34 ? 23 : 0;
        if (least > Build.VERSION.SDK_INT || made < accepted) {
            throw new IllegalStateException("version " + want + " doesn't install on this Android; the newer version stays");
        }
    }

    private static final String CONFIRM_PREFS = "install_confirm";
    /** How long a confirmation the person hasn't answered holds back a new install session. */
    private static final long CONFIRM_WAIT_MS = 6 * 3600 * 1000L;

    /** Android asked the person to confirm an install of {@code pkg} (work profiles). */
    public static void markWaitingForUser(Context ctx, String pkg) {
        ctx.getSharedPreferences(CONFIRM_PREFS, Context.MODE_PRIVATE).edit().putLong(pkg, System.currentTimeMillis()).apply();
    }

    /** The install of {@code pkg} finished or failed: a later round may try again. */
    public static void clearWaitingForUser(Context ctx, String pkg) {
        ctx.getSharedPreferences(CONFIRM_PREFS, Context.MODE_PRIVATE).edit().remove(pkg).apply();
    }

    static boolean waitingForUser(Context ctx, String pkg) {
        long at = ctx.getSharedPreferences(CONFIRM_PREFS, Context.MODE_PRIVATE).getLong(pkg, 0);
        return at > 0 && System.currentTimeMillis() - at < CONFIRM_WAIT_MS;
    }

    /** disabled and uninstallBlocked, for an app that is (or isn't) installed. */
    private PolicyBackend.Result extras(String pkg, JSONObject v, boolean installed) {
        if (!installed) return PolicyBackend.Result.of("compliant");
        boolean changed = false;
        boolean hide = v.optBoolean("disabled", false);
        if (dpm.isApplicationHidden(admin, pkg) != hide) {
            dpm.setApplicationHidden(admin, pkg, hide);
            changed = true;
        }
        JSONObject mdm = v.optJSONObject("mdm");
        boolean block = mdm != null && mdm.optBoolean("uninstallBlocked", false);
        if (dpm.isUninstallBlocked(admin, pkg) != block) {
            dpm.setUninstallBlocked(admin, pkg, block);
            changed = true;
        }
        return PolicyBackend.Result.of(changed ? "applied" : "compliant");
    }

    /** Undo what the agent set on an app that is no longer in any policy (the app stays installed). */
    void release(String pkg) {
        try {
            if (dpm.isApplicationHidden(admin, pkg)) dpm.setApplicationHidden(admin, pkg, false);
            if (dpm.isUninstallBlocked(admin, pkg)) dpm.setUninstallBlocked(admin, pkg, false);
        } catch (RuntimeException ignored) {
            // App gone or not ours to manage; nothing to undo.
        }
    }

    /**
     * User-initiated install of an AVAILABLE app from the app store screen, or the update of an app
     * whose updates the policy leaves to people. The same checks as a
     * required install apply: hash, package name and signer from the signed policy.
     */
    public void installAvailable(JSONObject v) throws Exception {
        long have = installedVersion(v.getString("packageName"));
        boolean update = have >= 0 && AppChoices.step(v, have) == AppChoices.Step.PEOPLE_UPDATE;
        if (!"AVAILABLE".equals(v.optString("installType")) && !update) throw new IllegalArgumentException("not an available app");
        JSONObject mdm = v.optJSONObject("mdm");
        if (mdm == null || !mdm.has("sha256")) throw new IllegalStateException("no content-store APK in the policy");
        String wrongCpu = Abis.mismatch(Build.SUPPORTED_ABIS, v);
        if (wrongCpu != null) throw new IllegalStateException(wrongCpu);
        install(v.getString("packageName"), displayName(ctx, v), mdm, true);
    }

    /**
     * {@code title}: the app's name for the notifications, from the policy until the APK is
     * checked. {@code asked}: the user asked for it in the app store, so they also hear how it went.
     */
    private void install(String pkg, String title, JSONObject mdm, boolean asked) throws Exception {
        try {
            installWithProgress(pkg, title, mdm, asked);
        } catch (SyncEngine.Busy e) {
            InstallNotifications.drop(pkg);
            throw e; // its turn comes later: nobody needs to hear of it
        } catch (Exception e) {
            String why = net.yplo.mydm.core.DeviceAddress.shownIn(e.getMessage());
            InstallNotifications.finished(ctx, pkg, title, false, why, asked);
            StoreHistory.failed(ctx, pkg, title, mdm.optLong("versionCode", -1), why, asked);
            throw e;
        }
    }

    /** Downloads the policy's package and checks its hash, name and signer. */
    private File fetch(String pkg, String named, JSONObject mdm, boolean asked) throws Exception {
        String sha = mdm.getString("sha256");
        File dir = new File(ctx.getCacheDir(), "apk");
        //noinspection ResultOfMethodCallIgnored
        dir.mkdirs();
        File apk = new File(dir, sha + ".apk");
        if (!apk.exists()) {
            long max = mdm.optLong("size", MAX_APK);
            // Only a package the policy brings by itself waits its turn, never one a person asked for.
            boolean mayWait = !asked && turn != null && turn.mayWait(sha, mdm.optBoolean("critical", false));
            try {
                http.download(sha, apk, Math.min(max, MAX_APK), (done, total) -> InstallNotifications.downloading(ctx, pkg, named, done, total), mayWait);
            } catch (SyncEngine.Busy e) {
                if (mayWait) turn.busy(sha, e.retryAfterSecs);
                throw mayWait ? e : new java.io.IOException("the server is busy", null);
            }
            if (turn != null) turn.done(sha);
        } else if (!B64.sha256Hex(java.nio.file.Files.readAllBytes(apk.toPath())).equals(sha)) {
            //noinspection ResultOfMethodCallIgnored
            apk.delete();
            throw new IllegalStateException("cached APK was corrupted; will download again");
        }
        InstallNotifications.working(ctx, pkg, named, false);
        verifyArchive(apk, pkg, mdm.optString("signingCertSha256", null));
        return apk;
    }

    private void installWithProgress(String pkg, String named, JSONObject mdm, boolean asked) throws Exception {
        String sha = mdm.getString("sha256");
        File apk = fetch(pkg, named, mdm, asked);
        // The policy's name stays (it is what the store showed); the APK's own label otherwise.
        String title = named.equals(pkg) ? label(apk, pkg) : named;
        InstallNotifications.working(ctx, pkg, title, true);
        PackageInstaller pi = ctx.getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        params.setAppPackageName(pkg);
        if (Build.VERSION.SDK_INT >= 31) params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED);
        int id = pi.createSession(params);
        boolean lift = liftForSilentUpdate(pkg);
        try (PackageInstaller.Session s = pi.openSession(id)) {
            try (InputStream in = new FileInputStream(apk); OutputStream out = s.openWrite("base.apk", 0, apk.length())) {
                byte[] b = new byte[64 * 1024];
                int n;
                while ((n = in.read(b)) > 0) out.write(b, 0, n);
                s.fsync(out);
            }
            Intent i = new Intent(ctx, InstallResultReceiver.class).setAction(ACTION_RESULT).putExtra("package", pkg).putExtra("sha256", sha)
                    .putExtra("title", title).putExtra("asked", asked).putExtra("lifted", lift)
                    .putExtra("versionCode", mdm.optLong("versionCode", -1));
            PendingIntent p = PendingIntent.getBroadcast(ctx, id, i, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE);
            if (lift) InstallSourceWindow.open(ctx); // put back by InstallResultReceiver, or after MAX_MS
            try {
                s.commit(p.getIntentSender());
            } catch (RuntimeException e) {
                if (lift) InstallSourceWindow.close(ctx);
                throw e;
            }
        }
    }

    /**
     * In a work profile Android lets an update skip the person's confirmation only while installs from
     * other sources aren't blocked: PackageInstallerSession.computeUserActionRequirement checks
     * isInstallDisabledForPackage (no_install_unknown_sources, and the agent allowed as a source)
     * before UPDATE_PACKAGES_WITHOUT_USER_ACTION. So the block is lifted for one commit, and only where
     * that makes the update silent: an update of an app the agent installed, on Android 12+, with the
     * agent already allowed as a source. A device owner installs silently without it.
     */
    private boolean liftForSilentUpdate(String pkg) {
        if (Build.VERSION.SDK_INT < 31) return false;
        android.app.admin.DevicePolicyManager dpm = ctx.getSystemService(android.app.admin.DevicePolicyManager.class);
        String self = ctx.getPackageName();
        if (dpm == null || dpm.isDeviceOwnerApp(self) || !dpm.isProfileOwnerApp(self)) return false;
        PackageManager pm = ctx.getPackageManager();
        try {
            if (!self.equals(pm.getInstallSourceInfo(pkg).getInstallingPackageName())) return false;
        } catch (PackageManager.NameNotFoundException e) {
            return false; // a first install: the person confirms it
        }
        // The person's "Allow from this source" choice itself: canRequestPackageInstalls() answers false
        // whenever the block is on, so it can't tell whether lifting the block would help.
        android.app.AppOpsManager ops = ctx.getSystemService(android.app.AppOpsManager.class);
        return ops != null && ops.unsafeCheckOpNoThrow("android:request_install_packages",
                android.os.Process.myUid(), self) == android.app.AppOpsManager.MODE_ALLOWED;
    }

    /** The app's name from the downloaded APK, for the notification; the package name if it has none. */
    private String label(File apk, String pkg) {
        try {
            PackageManager pm = ctx.getPackageManager();
            PackageInfo info = pm.getPackageArchiveInfo(apk.getPath(), 0);
            if (info == null || info.applicationInfo == null) return pkg;
            info.applicationInfo.sourceDir = apk.getPath();
            info.applicationInfo.publicSourceDir = apk.getPath();
            CharSequence l = info.applicationInfo.loadLabel(pm);
            return l == null || l.length() == 0 ? pkg : l.toString();
        } catch (RuntimeException e) {
            return pkg;
        }
    }

    /** Package name and signer must match the signed policy before anything is installed. */
    private void verifyArchive(File apk, String pkg, String certSha256) {
        PackageManager pm = ctx.getPackageManager();
        int flags = Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES;
        PackageInfo info = pm.getPackageArchiveInfo(apk.getPath(), flags);
        if (info == null) throw new IllegalStateException("not an installable APK");
        if (!pkg.equals(info.packageName)) {
            //noinspection ResultOfMethodCallIgnored
            apk.delete();
            throw new IllegalStateException("APK is " + info.packageName + ", policy says " + pkg);
        }
        if (certSha256 == null) return;
        Signature[] sigs;
        if (Build.VERSION.SDK_INT >= 28) {
            sigs = info.signingInfo == null ? null
                    : (info.signingInfo.hasMultipleSigners() ? info.signingInfo.getApkContentsSigners() : info.signingInfo.getSigningCertificateHistory());
        } else {
            sigs = info.signatures;
        }
        if (sigs != null) {
            for (Signature s : sigs) if (B64.sha256Hex(s.toByteArray()).equals(certSha256)) return;
        }
        //noinspection ResultOfMethodCallIgnored
        apk.delete();
        throw new IllegalStateException("APK signer does not match the policy");
    }

    private void uninstall(String pkg) {
        Intent i = new Intent(ctx, InstallResultReceiver.class).setAction(ACTION_RESULT).putExtra("package", pkg).putExtra("uninstall", true);
        PendingIntent p = PendingIntent.getBroadcast(ctx, pkg.hashCode(), i, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE);
        if (dpm.isUninstallBlocked(admin, pkg)) dpm.setUninstallBlocked(admin, pkg, false);
        ctx.getPackageManager().getPackageInstaller().uninstall(pkg, p.getIntentSender());
    }
}
