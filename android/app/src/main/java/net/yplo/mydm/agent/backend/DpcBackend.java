// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.admin.DevicePolicyManager;
import android.app.admin.SystemUpdatePolicy;
import android.content.ComponentName;
import android.content.Context;
import android.os.Build;
import android.os.Bundle;
import android.os.UserManager;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.net.DeviceRoute;
import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.location.LocationReporter;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.agent.sync.ResetTokenVault;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.agent.ui.Notifications;
import net.yplo.mydm.agent.ui.KioskInstallBar;
import net.yplo.mydm.agent.ui.StoreLauncher;
import net.yplo.mydm.core.ManagedBookmarks;
import net.yplo.mydm.core.UsbAccess;
import net.yplo.mydm.core.DiskEncryption;
import net.yplo.mydm.core.EnterpriseWifi;
import net.yplo.mydm.core.DownloadTurn;
import net.yplo.mydm.core.ManagementMode;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.WebApps;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Offline mode: the agent is device owner (or profile owner) and applies AMAPI-shaped settings with
 * DevicePolicyManager (PLAN.md, "Google Android Management API (AMAPI) compatibility").
 * Each apply first checks the current value and only changes what drifted, so the result is
 * {@code compliant} or {@code applied}.
 */
public final class DpcBackend implements PolicyBackend {
    private final Context ctx;
    private final DevicePolicyManager dpm;
    private final ComponentName admin;
    private final AgentStore store;
    private final AppInstaller apps;
    /** Install plans for this round (contract §38), set by the sync job; null: nothing asked. */
    public PlanGate plan;
    private final PlayApps playApps;
    private final WebAppShortcuts webApps;
    private final NetworkSettings net;
    private final TimeSettings time;
    private final UsbControl usb;
    /** Restrictions android.usb@1 keeps on this round: android.restrictions@1 never turns them off. */
    private java.util.Set<String> usbForced = new java.util.HashSet<>();
    private final KioskManager kiosk;
    private final SigninManager signin;
    private final AppControlManager appControl;
    private final WorkAppsPause workApps;
    private final BrandingManager branding;
    private final KioskLookManager kioskLook;
    private final WorkProfileManager workProfile;
    private final ComplianceManager compliance;
    /**
     * Set by runCommand when a wipe, profile removal, work-profile unenroll or fully managed
     * unenroll ("release") was acked done; carried out by {@link #wipe()} after the acks.
     */
    private String pendingWipe;

    /** @param http content-store downloads for app installs (null: app settings report failed) */
    private final HttpClient http;

    public DpcBackend(Context ctx, HttpClient http) {
        this.ctx = ctx.getApplicationContext();
        this.dpm = ctx.getSystemService(DevicePolicyManager.class);
        this.admin = AdminReceiver.component(ctx);
        this.compliance = new ComplianceManager(ctx, AgentStore.get(ctx));
        this.store = AgentStore.get(ctx);
        this.apps = new AppInstaller(this.ctx, dpm, admin, http);
        this.playApps = new PlayApps(this.ctx, apps);
        this.webApps = new WebAppShortcuts(this.ctx, http);
        this.net = new NetworkSettings(this.ctx, dpm, admin);
        this.time = new TimeSettings(this.ctx, dpm, admin);
        this.usb = new UsbControl(dpm, admin);
        this.kiosk = new KioskManager(this.ctx, dpm, admin);
        this.signin = new SigninManager(this.ctx, dpm, admin);
        this.appControl = new AppControlManager(this.ctx, dpm, admin);
        this.workApps = new WorkAppsPause(this.ctx, dpm, admin);
        this.branding = new BrandingManager(this.ctx, http);
        this.kioskLook = new KioskLookManager(this.ctx, http);
        this.workProfile = new WorkProfileManager(this.ctx, dpm, admin);
        this.http = http;
    }

    /**
     * The mode the agent actually runs in, from Android's own state (docs/design/android-management-modes.md,
     * "Build spec: work profiles"): device owner = fully managed, profile owner of an
     * organization-owned profile = company-owned work profile, other profile owner = personal
     * phone. The enrollment's recorded mode only counts when the agent is neither (tests).
     */
    public static String currentMode(Context ctx) {
        DevicePolicyManager d = ctx.getSystemService(DevicePolicyManager.class);
        String pkg = ctx.getPackageName();
        if (d.isDeviceOwnerApp(pkg)) return ManagementMode.FULLY_MANAGED;
        if (d.isProfileOwnerApp(pkg)) {
            if (Build.VERSION.SDK_INT >= 30 && d.isOrganizationOwnedDeviceWithManagedProfile()) return ManagementMode.COPE;
            return ManagementMode.BYOD;
        }
        return ManagementMode.normalize(AgentStore.get(ctx).config().optString("management_mode", null));
    }

    /** The parent profile's policy manager (device lock; personal side on company-owned phones). */
    private DevicePolicyManager parent() {
        return dpm.getParentProfileInstance(admin);
    }

    @Override
    public String name() {
        return "dpc";
    }

    @Override
    public boolean supportsResetToken() {
        return isDeviceOwner() || isProfileOwner();
    }

    @Override
    public boolean setResetPasswordToken(byte[] token) {
        if (!isDeviceOwner() && !isProfileOwner()) return false;
        try {
            return dpm.setResetPasswordToken(admin, token);
        } catch (SecurityException | IllegalStateException e) {
            return false;
        }
    }

    @Override
    public boolean resetPasswordTokenActive() {
        try {
            return (isDeviceOwner() || isProfileOwner()) && dpm.isResetPasswordTokenActive(admin);
        } catch (SecurityException | IllegalStateException e) {
            return false;
        }
    }

    @Override
    public boolean resetPasswordWithToken(String passcode, byte[] token) {
        try {
            return token != null && dpm.resetPasswordWithToken(admin, passcode, token, 0);
        } catch (SecurityException | IllegalStateException | IllegalArgumentException e) {
            return false;
        }
    }

    boolean isDeviceOwner() {
        return dpm.isDeviceOwnerApp(ctx.getPackageName());
    }

    boolean isProfileOwner() {
        return dpm.isProfileOwnerApp(ctx.getPackageName());
    }

    /** AMAPI restriction field → Android user restriction. Booleans named *Disabled mean "add". */
    static final Map<String, String> USER_RESTRICTIONS = new LinkedHashMap<>();

    static {
        USER_RESTRICTIONS.put("factoryResetDisabled", UserManager.DISALLOW_FACTORY_RESET);
        USER_RESTRICTIONS.put("safeBootDisabled", UserManager.DISALLOW_SAFE_BOOT);
        USER_RESTRICTIONS.put("addUserDisabled", UserManager.DISALLOW_ADD_USER);
        USER_RESTRICTIONS.put("usbFileTransferDisabled", UserManager.DISALLOW_USB_FILE_TRANSFER);
        USER_RESTRICTIONS.put("mountPhysicalMediaDisabled", UserManager.DISALLOW_MOUNT_PHYSICAL_MEDIA);
        USER_RESTRICTIONS.put("bluetoothDisabled", UserManager.DISALLOW_BLUETOOTH);
        USER_RESTRICTIONS.put("bluetoothConfigDisabled", UserManager.DISALLOW_CONFIG_BLUETOOTH);
        USER_RESTRICTIONS.put("outgoingCallsDisabled", UserManager.DISALLOW_OUTGOING_CALLS);
        USER_RESTRICTIONS.put("smsDisabled", UserManager.DISALLOW_SMS);
        USER_RESTRICTIONS.put("adjustVolumeDisabled", UserManager.DISALLOW_ADJUST_VOLUME);
        USER_RESTRICTIONS.put("modifyAccountsDisabled", UserManager.DISALLOW_MODIFY_ACCOUNTS);
        USER_RESTRICTIONS.put("installAppsDisabled", UserManager.DISALLOW_INSTALL_APPS);
        USER_RESTRICTIONS.put("uninstallAppsDisabled", UserManager.DISALLOW_UNINSTALL_APPS);
        USER_RESTRICTIONS.put("networkResetDisabled", UserManager.DISALLOW_NETWORK_RESET);
        USER_RESTRICTIONS.put("funDisabled", UserManager.DISALLOW_FUN);
        USER_RESTRICTIONS.put("wifiConfigDisabled", UserManager.DISALLOW_CONFIG_WIFI);
        USER_RESTRICTIONS.put("shareLocationDisabled", UserManager.DISALLOW_SHARE_LOCATION);
        USER_RESTRICTIONS.put("setWallpaperDisabled", UserManager.DISALLOW_SET_WALLPAPER);
        USER_RESTRICTIONS.put("setUserIconDisabled", UserManager.DISALLOW_SET_USER_ICON);
        USER_RESTRICTIONS.put("createWindowsDisabled", UserManager.DISALLOW_CREATE_WINDOWS);
        USER_RESTRICTIONS.put("credentialsConfigDisabled", UserManager.DISALLOW_CONFIG_CREDENTIALS);
        USER_RESTRICTIONS.put("cellBroadcastsConfigDisabled", UserManager.DISALLOW_CONFIG_CELL_BROADCASTS);
        USER_RESTRICTIONS.put("tetheringConfigDisabled", UserManager.DISALLOW_CONFIG_TETHERING);
        USER_RESTRICTIONS.put("vpnConfigDisabled", UserManager.DISALLOW_CONFIG_VPN);
        USER_RESTRICTIONS.put("dataRoamingDisabled", UserManager.DISALLOW_DATA_ROAMING);
        USER_RESTRICTIONS.put("unmuteMicrophoneDisabled", UserManager.DISALLOW_UNMUTE_MICROPHONE);
        USER_RESTRICTIONS.put("mobileNetworksConfigDisabled", UserManager.DISALLOW_CONFIG_MOBILE_NETWORKS);
        USER_RESTRICTIONS.put("outgoingBeamDisabled", UserManager.DISALLOW_OUTGOING_BEAM);
    }

    @Override
    public List<Result> apply(List<PolicyMerge.Merged> settings) {
        // Compliance profiles test what the round left, and add their fixes to it (contract §55).
        return compliance.apply(settings, currentMode(ctx), this::applyAll);
    }

    private List<Result> applyAll(List<PolicyMerge.Merged> settings) {
        List<Result> out = new ArrayList<>();
        JSONObject bs = store.backendState();
        // Business hours and activity holds (mdm.update_schedule@1). A restart asked for with
        // `when: allowed` happens here, at the start of a round, once the schedule allows it.
        UpdateGate gate = UpdateGate.load(ctx, settings, bs);
        apps.gate = gate;
        // Asking the person first (mdm.install_prompts@1, contract §56).
        PromptGate prompts = PromptGate.load(ctx, settings);
        apps.prompts = prompts;
        apps.plan = plan;
        DownloadGate downloads = DownloadGate.load(ctx, settings);
        apps.downloads = downloads.rules == null ? null : downloads;
        DownloadTurn turn = new DownloadTurn(bs.optJSONObject("download_turns"), System.currentTimeMillis());
        apps.turn = turn;
        webApps.begin();
        bs.put("update_schedule", gate.schedule != null || prompts.asks());
        if (isDeviceOwner() && gate.restartDue(bs, prompts)) {
            bs.remove(UpdateGate.RESTART);
            store.saveBackendState(bs);
            PromptGate.restarted(ctx);
            try {
                dpm.reboot(admin);
            } catch (RuntimeException ignored) {
                // Not allowed right now (a call on some versions): the request is spent.
            }
        }
        int scheduleIndex = -1, downloadsIndex = -1, promptsIndex = -1;
        // Restrictions and DPM switches the agent turned on; undone when no policy asks for them any more.
        JSONObject wantRestrictions = new JSONObject();
        boolean sawLocation = false, sawServerAccess = false;
        boolean sawPassword = false, sawScreenLock = false, sawUpdate = false, sawKioskUnlock = false, sawKiosk = false, sawBranding = false, sawOfflineCodes = false, sawSources = false, games = false;
        // The parent profile (scope personal on work-profile phones), undone separately.
        boolean sawParentPassword = false, sawParentScreenLock = false, sawWorkProfile = false;
        JSONObject wantParentRestrictions = new JSONObject();
        String mode = currentMode(ctx);
        JSONObject appState = bs.optJSONObject("apps_state");
        if (appState == null) appState = new JSONObject();
        JSONArray managedApps = new JSONArray();
        // Package -> name from the policy, for the status screen while an app isn't installed yet.
        JSONObject appNames = new JSONObject();
        JSONObject wifiState = bs.optJSONObject("wifi");
        if (wifiState == null) wifiState = new JSONObject();
        JSONObject certState = bs.optJSONObject("ca_certs");
        if (certState == null) certState = new JSONObject();
        JSONObject wifiCert = bs.optJSONObject(WifiCertificate.STATE);
        if (wifiCert == null) wifiCert = new JSONObject();
        JSONObject timeBefore = bs.optJSONObject(TimeSettings.STATE);
        if (timeBefore == null) timeBefore = new JSONObject();
        boolean sawTime = false;
        // User sign-in first: while nobody has signed in, its screen holds the device and the kiosk
        // waits (PLAN.md, User sign-in on enrolled devices and kiosk hardening).
        boolean hasKiosk = false, signinPending = false;
        JSONObject signinValue = null;
        JSONObject userSyncValue = null;
        JSONObject storageValue = null;
        for (PolicyMerge.Merged m : settings) {
            if ("android.kiosk".equals(m.setting.typeName())) hasKiosk = true;
            if ("android.user_signin".equals(m.setting.typeName()) && m.setting.major() == 1) signinValue = (JSONObject) m.setting.value;
        }
        // The kiosk home screen's look goes to it together with its apps, so it is read first.
        kioskLook.look = null;
        Result lookResult = null;
        for (PolicyMerge.Merged m : settings) {
            PolicyMerge.Setting s = m.setting;
            if (!"android.kiosk_home".equals(s.typeName()) || s.major() != 1 || lookResult != null
                    || ManagementMode.place(mode, s.scope, s.typeName(), s.value).target == ManagementMode.Target.NOT_ALLOWED) continue;
            try {
                lookResult = kioskLook.prepare((JSONObject) s.value, bs);
            } catch (RuntimeException e) {
                lookResult = new Result("failed", String.valueOf(e.getMessage()));
            }
        }
        if (lookResult == null) kioskLook.release(bs);
        KioskInstallBar.STATE.roundStarts();
        if (signinValue != null && signinValue.optBoolean("enabled", true) && !bs.has(SigninManager.SIGNED_IN)) {
            signinPending = true;
        }
        // App control: every held setting is applied together after the loop.
        List<JSONObject> appControlValues = new ArrayList<>();
        List<Integer> appControlIndexes = new ArrayList<>();
        java.util.Set<String> wifiGuids = new java.util.HashSet<>();
        java.util.Set<String> certGuids = new java.util.HashSet<>();
        // Company Wi-Fi with a certificate: one for all of the phone's networks, fetched first.
        List<JSONObject> tlsNetworks = new ArrayList<>();
        if (isDeviceOwner() || isProfileOwner()) {
            for (PolicyMerge.Merged m : settings) {
                PolicyMerge.Setting s = m.setting;
                if ("android.wifi".equals(s.typeName()) && s.major() == 1 && EnterpriseWifi.needsCertificate((JSONObject) s.value)
                        && ManagementMode.place(mode, s.scope, s.typeName(), s.value).target != ManagementMode.Target.NOT_ALLOWED) {
                    tlsNetworks.add((JSONObject) s.value);
                }
            }
        }
        // USB (android.usb@1): what it keeps on is known before android.restrictions@1 runs, so a
        // restriction both ask for is never turned off and on again in one round.
        JSONObject usbState = bs.optJSONObject(UsbControl.STATE);
        if (usbState == null) usbState = new JSONObject();
        UsbAccess.Plan usbPlan = null;
        usbForced = new java.util.HashSet<>();
        for (PolicyMerge.Merged m : settings) {
            PolicyMerge.Setting s = m.setting;
            if (!"android.usb".equals(s.typeName()) || s.major() != 1 || usbPlan != null) continue;
            ManagementMode.Target t = ManagementMode.place(mode, s.scope, s.typeName(), s.value).target;
            if (t == ManagementMode.Target.DEVICE || t == ManagementMode.Target.PROFILE) {
                usbPlan = usb.plan((JSONObject) s.value, mode);
                usbForced.addAll(usbPlan.restrictions);
            }
        }
        boolean sawUsb = false;
        RuntimeException noCertificate = null;
        try {
            net.prepare(tlsNetworks, wifiState, wifiCert, http);
        } catch (RuntimeException e) {
            noCertificate = e;
        }
        for (PolicyMerge.Merged m : settings) {
            PolicyMerge.Setting s = m.setting;
            Result r;
            try {
                ManagementMode.Placement where = ManagementMode.place(mode, s.scope, s.typeName(), s.value);
                if (where.target == ManagementMode.Target.NOT_ALLOWED) {
                    r = new Result("not_allowed", where.reason);
                } else if (where.target == ManagementMode.Target.PARENT && !"android.system_update".equals(s.typeName())) {
                    // Scope personal on a work-profile phone: the device lock, and on company-owned
                    // phones the personal side.
                    switch (s.typeName()) {
                        case "android.password":
                            sawParentPassword = true;
                            r = s.major() == 1 ? password(parent(), (JSONObject) s.value, ManagementMode.BYOD.equals(mode)) : unsupportedMajor(s);
                            break;
                        case "android.screen_lock":
                            sawParentScreenLock = true;
                            r = s.major() == 1 ? screenLock(parent(), (JSONObject) s.value) : unsupportedMajor(s);
                            break;
                        case "android.restrictions":
                            r = s.major() == 1 ? restrictions(parent(), (JSONObject) s.value, wantParentRestrictions) : unsupportedMajor(s);
                            break;
                        default:
                            r = new Result("not_allowed", "not available for the personal side");
                    }
                } else {
                    switch (s.typeName()) {
                        case "android.password":
                            sawPassword = true;
                            r = s.major() == 1 ? password(dpm, (JSONObject) s.value, false) : unsupportedMajor(s);
                            break;
                        case "android.screen_lock":
                            sawScreenLock = true;
                            r = s.major() == 1 ? screenLock(dpm, (JSONObject) s.value) : unsupportedMajor(s);
                            break;
                        case "android.restrictions":
                            r = s.major() == 1 ? restrictions(dpm, (JSONObject) s.value, wantRestrictions) : unsupportedMajor(s);
                            break;
                        case "android.system_update":
                            sawUpdate = true;
                            r = s.major() == 1 ? systemUpdate((JSONObject) s.value) : unsupportedMajor(s);
                            break;
                        case "android.applications":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else if (!isDeviceOwner() && !isProfileOwner()) {
                                r = new Result("not_allowed", "app installs need device or profile owner");
                            } else {
                                JSONObject av = (JSONObject) s.value;
                                managedApps.put(av.getString("packageName"));
                                if (AppInstaller.policyName(av) != null) appNames.put(av.getString("packageName"), AppInstaller.policyName(av));
                                r = apps.apply(av, appState);
                            }
                            break;
                        case "android.play_app":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else if (!isDeviceOwner() && !isProfileOwner()) {
                                r = new Result("not_allowed", "managed apps need device or profile owner");
                            } else {
                                JSONObject pv = (JSONObject) s.value;
                                managedApps.put(pv.getString("packageName"));
                                if (AppInstaller.policyName(pv) != null) appNames.put(pv.getString("packageName"), AppInstaller.policyName(pv));
                                r = playApps.apply(pv, appState);
                            }
                            break;
                        case "android.web_app":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                JSONObject wv = (JSONObject) s.value;
                                WebApps.App wa = WebApps.of(wv);
                                appNames.put(wa.id, wa.title);
                                r = webApps.apply(wv, bs, hasKiosk);
                            }
                            break;
                        case "android.wifi":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else if (!isDeviceOwner() && !isProfileOwner()) {
                                // A work profile's owner may add networks too (follow-ups part 4); placement
                                // above already kept it off personal phones without the opt-in.
                                r = new Result("not_allowed", "Wi-Fi networks need device or profile owner");
                            } else {
                                wifiGuids.add(((JSONObject) s.value).getString("GUID"));
                                if (noCertificate != null && EnterpriseWifi.needsCertificate((JSONObject) s.value)) throw noCertificate;
                                r = net.wifi((JSONObject) s.value, wifiState);
                            }
                            break;
                        case "android.usb":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else if (sawUsb || usbPlan == null) {
                                r = Result.of("compliant"); // a second copy: the first one decides
                            } else {
                                sawUsb = true;
                                r = applyUsb(usbPlan, usbState, wantRestrictions);
                            }
                            break;
                        case "android.time":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                sawTime = true;
                                r = time.apply((JSONObject) s.value, timeBefore);
                            }
                            break;
                        case "android.ca_certificate":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                certGuids.add(((JSONObject) s.value).getString("GUID"));
                                r = net.caCert((JSONObject) s.value, certState);
                            }
                            break;
                        case "android.user_signin":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else if (LostModeManager.active(ctx)) {
                                r = new Result("pending", "waits until lost mode ends");
                            } else {
                                r = signin.apply((JSONObject) s.value, bs, hasKiosk && !signinPending);
                            }
                            break;
                        case "android.kiosk":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else if (signinPending) {
                                sawKiosk = true;
                                r = new Result("pending", "waits for the first person to sign in");
                            } else if (LostModeManager.active(ctx)) {
                                sawKiosk = true;
                                r = new Result("pending", "waits until lost mode ends");
                            } else {
                                sawKiosk = true;
                                r = kiosk.apply((JSONObject) s.value, kioskLook.look, bs);
                            }
                            break;
                        case "android.kiosk_home":
                            r = s.major() != 1 ? unsupportedMajor(s) : lookResult != null ? lookResult : Result.of("compliant");
                            break;
                        case "android.branding":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                sawBranding = true;
                                JSONObject bv = (JSONObject) s.value;
                                r = branding.apply(bv, bs);
                                // Only the device or profile owner may block the wallpaper picker.
                                // A default the person may change ("person_override": "allowed") is never locked.
                                if (bv.optBoolean("prevent_changes", true) && !BrandingManager.personMayOverride(bv)) {
                                    if (isDeviceOwner() || isProfileOwner()) {
                                        if (!dpm.getUserRestrictions(admin).getBoolean(UserManager.DISALLOW_SET_WALLPAPER)) {
                                            setRestriction(dpm, "setWallpaperDisabled", true);
                                            if ("compliant".equals(r.state)) r = Result.of("applied");
                                        }
                                        wantRestrictions.put("setWallpaperDisabled", true);
                                    } else if (!"failed".equals(r.state)) {
                                        r = new Result(r.state, "users can still change the wallpaper: blocking it needs device owner");
                                    }
                                }
                            }
                            break;
                        case "android.work_profile":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                sawWorkProfile = true;
                                r = workProfile.apply((JSONObject) s.value, bs, ManagementMode.COPE.equals(mode));
                            }
                            break;
                        case "mdm.kiosk_unlock":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                // Read by the unlock screen; never contains the secret itself.
                                JSONObject k = new JSONObject(((JSONObject) s.value).toString());
                                JSONObject prev = bs.optJSONObject("kiosk_unlock");
                                if (prev != null && prev.has("exit_minutes")) k.put("exit_minutes", prev.getInt("exit_minutes"));
                                bs.put("kiosk_unlock", k);
                                sawKioskUnlock = true;
                                r = Result.of("compliant");
                            }
                            break;
                        case "mdm.server_access":
                            // MyDM connection (docs/design/server-access-policy.md): the agent on a
                            // lockdown VPN's allow list; nothing else to open on Android.
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                sawServerAccess = true;
                                r = LockdownVpnAccess.apply(ctx, dpm, admin, bs);
                            }
                            break;
                        case "mdm.network_recovery":
                            // Read by the network troubleshooter; nothing to apply.
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
                            break;
                        case "mdm.signed_time":
                            // Wrong clocks (contract §33): read before each round by ClockGuard.
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                r = Result.of("compliant");
                            }
                            break;
                        case "mdm.install_plan":
                            // Install plans (contract §38): read by PlanGate before installs.
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                r = Result.of("compliant");
                            }
                            break;
                        case "mdm.offline_codes":
                            // Offline codes and break-glass codes (contract §27): read by the
                            // unlock screen and BreakglassVault; never contains a code.
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                bs.put(OfflineCodes.CONFIG, new JSONObject(((JSONObject) s.value).toString()));
                                sawOfflineCodes = true;
                                r = Result.of("compliant");
                            }
                            break;
                        case "mdm.disk_encryption":
                            // A check only: file-based encryption is unlocked by the screen lock.
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                android.app.KeyguardManager km = ctx.getSystemService(android.app.KeyguardManager.class);
                                DiskEncryption.Verdict v = DiskEncryption.check(
                                        (JSONObject) s.value, dpm.getStorageEncryptionStatus(),
                                        km != null && km.isDeviceSecure());
                                r = new Result(v.state, v.detail);
                            }
                            break;
                        case "android.app_control":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                appControlValues.add((JSONObject) s.value);
                                appControlIndexes.add(out.size());
                                r = Result.of("pending"); // replaced below
                            }
                            break;
                        case "mdm.agent_config":
                            // Push port for PushService (mqtt_port; older servers leave it out).
                            if (s.major() == 1) {
                                int mqttPort = ((JSONObject) s.value).optInt("mqtt_port", 0);
                                if (mqttPort > 0 && mqttPort < 65536) bs.put("mqtt_port", mqttPort);
                                else bs.remove("mqtt_port");
                                // How long a device address without a DNS record is remembered.
                                int dnsMemory = ((JSONObject) s.value).optInt("dns_memory_minutes",
                                        DeviceRoute.DEFAULT_MEMORY_MINUTES);
                                bs.put("dns_memory_minutes", dnsMemory);
                                DeviceRoute.setMemoryMinutes(dnsMemory);
                                // Installed games in the inventory (sync/Inventory); a policy without the
                                // setting ends it below.
                                games = ((JSONObject) s.value).optBoolean("report_games", false);
                            }
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
                            break;
                        case "mdm.content_sources":
                            // Branch edges to download content from before the server.
                            if (s.major() == 1) {
                                sawSources = true;
                                List<String> edges = new ArrayList<>();
                                JSONArray list = ((JSONObject) s.value).optJSONArray("sources");
                                for (int k = 0; list != null && k < list.length() && k < 20; k++) {
                                    JSONObject src = list.optJSONObject(k);
                                    String url = src == null ? "" : src.optString("url", "").trim();
                                    if (url.matches("https?://[^\\s/?#@]+(/[^\\s?#]*)?")) edges.add(url);
                                }
                                HttpClient.setEdges(edges);
                            }
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
                            break;
                        case "mdm.agent_ui":
                            // The admin's own icon pictures, fetched for the store (offline: next sync).
                            if (s.major() == 1) StoreIconOverrides.fetch(ctx, http, (JSONObject) s.value);
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
                            break;
                        case "mdm.contact_loss":
                            // Read by ContactLossGuard from the merged policy.
                            r = s.major() == 1
                                    ? ContactLossGuard.result(AgentStore.get(ctx), (JSONObject) s.value, ManagementMode.FULLY_MANAGED.equals(currentMode(ctx)))
                                    : unsupportedMajor(s);
                            break;
                        case "mdm.helpdesk":
                            // Read by the agent itself (status screen) from the merged policy.
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
                            break;
                        case "mdm.device_naming":
                            // Carried out by the server.
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
                            break;
                        case "mdm.removal_request":
                            // Read by RemovalManager (remembered by the sync round).
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
                            break;
                        case "mdm.update_schedule":
                            // Read by UpdateGate; reported after the loop with what it holds back.
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
                            if (s.major() == 1) scheduleIndex = out.size();
                            break;
                        case "mdm.download_rules":
                            // Read by DownloadGate; reported after the loop with what it holds back.
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
                            if (s.major() == 1) downloadsIndex = out.size();
                            break;
                        case "mdm.install_prompts":
                            // Read by PromptGate; reported after the loop with what waits for an answer.
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
                            if (s.major() == 1) promptsIndex = out.size();
                            break;
                        case "mdm.location":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                sawLocation = true;
                                r = location((JSONObject) s.value, mode);
                            }
                            break;
                        case "mdm.agent_storage":
                            // The budget is read by the storage job after the loop; the log fields
                            // don't apply (Android's log buffer has its own limit).
                            if (s.major() == 1) storageValue = (JSONObject) s.value;
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
                            break;
                        case "android.user_sync":
                            // Read by the My settings screen (ui/SyncActivity) from the merged policy.
                            if (s.major() == 1) userSyncValue = (JSONObject) s.value;
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
                            break;
                        case "android.compliance_profile":
                            // Tested after everything else (ComplianceManager), which sets the result.
                            r = s.major() == 1 ? Result.of("pending") : unsupportedMajor(s);
                            break;
                        default:
                            r = new Result("unsupported", "not supported by this agent version yet");
                    }
                }
            } catch (SecurityException e) {
                r = new Result("not_allowed", e.getMessage());
            } catch (RuntimeException e) {
                r = new Result("failed", e.toString());
            }
            out.add(r);
        }
        if (scheduleIndex >= 0 && gate.held > 0) {
            out.set(scheduleIndex, new Result("compliant", "holding back " + gate.held + " update(s)"));
        }
        prompts.finish();
        if (promptsIndex >= 0 && prompts.waiting() > 0) {
            out.set(promptsIndex, new Result("compliant", "waiting for the person: " + prompts.waiting() + " item(s)"));
        }
        downloads.finish(ctx);
        bs.put("download_turns", turn.state());
        if (turn.retryAfterSecs() >= 0) SyncJobService.retryAfterBusy(ctx, turn.retryAfterSecs());
        if (downloadsIndex >= 0 && downloads.heldCount() > 0) {
            out.set(downloadsIndex, new Result("compliant", "holding back " + downloads.heldCount() + " download(s)"));
        }
        // App control: all held lists together; also undoes what a dropped setting blocked.
        try {
            Result ac = appControl.apply(appControlValues, bs, isDeviceOwner());
            if (ManagementMode.isWorkProfile(mode) && !appControlValues.isEmpty() && ac.detail == null) {
                ac = new Result(ac.state, "work apps only");
            }
            for (int i : appControlIndexes) out.set(i, ac);
        } catch (RuntimeException e) {
            for (int i : appControlIndexes) out.set(i, new Result("failed", e.toString()));
        }
        // A compliance plan's pause of work apps holds until the server lifts it; apps installed
        // since are paused too.
        try {
            if (WorkAppsPause.paused(bs)) workApps.enforce(bs, mode, AppControlManager.suspendedBy(bs));
        } catch (RuntimeException e) {
            android.util.Log.w("mydm", "pausing work apps: " + e);
        }
        // The store's own icon in the launcher, unless the admin turned the store off.
        try {
            StoreLauncher.follow(ctx, settings);
        } catch (RuntimeException e) {
            android.util.Log.w("mydm", "app store launcher icon: " + e);
        }
        // Undo what the agent set earlier but no setting asks for now.
        try {
            JSONObject had = bs.optJSONObject("restrictions");
            if (had != null) {
                for (Iterator<String> it = had.keys(); it.hasNext(); ) {
                    String k = it.next();
                    if (!wantRestrictions.has(k)) setRestriction(dpm, k, false);
                }
            }
            if (!sawPassword && bs.optBoolean("password", false)) clearPassword(dpm, false);
            if (!sawScreenLock && bs.optBoolean("screen_lock", false)) {
                dpm.setMaximumTimeToLock(admin, 0);
                dpm.setKeyguardDisabledFeatures(admin, DevicePolicyManager.KEYGUARD_DISABLE_FEATURES_NONE);
            }
            if (!sawWorkProfile) workProfile.release(bs);
            if (isProfileOwner()) {
                JSONObject hadParent = bs.optJSONObject("parent_restrictions");
                if (hadParent != null) {
                    for (Iterator<String> it = hadParent.keys(); it.hasNext(); ) {
                        String k = it.next();
                        if (!wantParentRestrictions.has(k)) setRestriction(parent(), k, false);
                    }
                }
                if (!sawParentPassword && bs.optBoolean("parent_password", false)) clearPassword(parent(), true);
                if (!sawParentScreenLock && bs.optBoolean("parent_screen_lock", false)) {
                    parent().setMaximumTimeToLock(admin, 0);
                    parent().setKeyguardDisabledFeatures(admin, DevicePolicyManager.KEYGUARD_DISABLE_FEATURES_NONE);
                }
            }
            if (!sawUpdate && bs.optBoolean("system_update", false) && (isDeviceOwner() || isProfileOwner())) dpm.setSystemUpdatePolicy(admin, null);
            if (!sawBranding) branding.release(bs);
            webApps.finish(bs);
            bs.put("report_games", games);
            if (!sawSources) HttpClient.setEdges(new ArrayList<>());
            // What went wrong with the site's edges this round (devices report misbehaving edges).
            http.sendEdgeReports();
            if (!sawTime && timeBefore.length() > 0) time.apply(null, timeBefore);
            if (!sawUsb) {
                usb.signaling(UsbAccess.plan(null, mode, android.os.Build.VERSION.SDK_INT, false), usbState);
                usbState.remove("monitor");
            }
            if (isDeviceOwner() || isProfileOwner()) net.removeWifiExcept(wifiState, wifiGuids);
            if (noCertificate == null) net.finish(!tlsNetworks.isEmpty(), wifiState);
            net.removeCertsExcept(certState, certGuids);
            JSONArray hadApps = bs.optJSONArray("apps");
            if (hadApps != null) {
                java.util.Set<String> now = new java.util.HashSet<>();
                for (int i = 0; i < managedApps.length(); i++) now.add(managedApps.getString(i));
                for (int i = 0; i < hadApps.length(); i++) if (!now.contains(hadApps.getString(i))) apps.release(hadApps.getString(i));
            }
        } catch (RuntimeException ignored) {
            // Best effort; the next drift check retries.
        }
        bs.put("restrictions", wantRestrictions);
        bs.put("password", sawPassword);
        bs.put("screen_lock", sawScreenLock);
        bs.put("parent_restrictions", wantParentRestrictions);
        bs.put("parent_password", sawParentPassword);
        bs.put("parent_screen_lock", sawParentScreenLock);
        bs.put("system_update", sawUpdate);
        if (!sawKioskUnlock && !sawKiosk) bs.remove("kiosk_unlock");
        if (!sawOfflineCodes) bs.remove(OfflineCodes.CONFIG);
        if (!sawServerAccess) LockdownVpnAccess.release(ctx, dpm, admin, bs);
        if (signinValue == null) signin.release(bs, sawKiosk);
        // Synced bookmarks in Chrome (written by My settings): gone once the policy no longer allows them.
        if (userSyncValue == null || !ManagedBookmarks.allowedBy(userSyncValue)) {
            try {
                ChromeBookmarks.remove(ctx);
            } catch (RuntimeException ignored) {
                // Retried at the next round.
            }
        }
        KioskInstallBar.STATE.roundEnds();
        KioskInstallBar.refresh();
        if (!sawKiosk && bs.has(KioskManager.STATE)) {
            bs.remove(KioskManager.STATE);
            kiosk.release(true);
        }
        if (!sawLocation) {
            try {
                LocationReporter.configure(ctx, null, ManagementMode.FULLY_MANAGED.equals(mode));
            } catch (RuntimeException ignored) {
                // retried next round
            }
        }
        bs.put("apps", managedApps);
        bs.put("app_names", appNames);
        bs.put("wifi", wifiState);
        bs.put("ca_certs", certState);
        bs.put(WifiCertificate.STATE, wifiCert);
        bs.put(TimeSettings.STATE, timeBefore);
        bs.put(UsbControl.STATE, usbState);
        bs.put("apps_state", appState);
        // Storage budget (mdm.agent_storage@1, or its defaults), at most once an hour.
        try {
            StorageJob.run(ctx, storageValue, settings, out, bs, System.currentTimeMillis());
        } catch (RuntimeException e) {
            android.util.Log.w("mydm", "storage check: " + e);
        }
        store.saveBackendState(bs);
        // Lost mode holds the screen whatever this round changed (lock task, restrictions, home app).
        LostModeManager.enforce(ctx);
        // Last, since nothing waits for them: icons of the apps the App Store offers.
        try {
            StoreAppIcons.refresh(ctx, http, settings);
        } catch (RuntimeException e) {
            android.util.Log.w("mydm", "app store icons: " + e);
        }
        return out;
    }

    // ---- mdm.location@1 (contract §42.1) ----

    private Result location(JSONObject v, String mode) {
        boolean managed = ManagementMode.FULLY_MANAGED.equals(mode);
        LocationReporter.configure(ctx, v, managed);
        if (ManagementMode.BYOD.equals(mode)) return new Result("not_allowed", "a personal phone never reports its location");
        if (!managed) return new Result("not_allowed", "a company-owned work profile reports its location only in lost mode");
        if (!v.optBoolean("enabled", true)) return Result.of("compliant");
        boolean changed = false;
        if (ctx.checkSelfPermission(android.Manifest.permission.ACCESS_FINE_LOCATION) != android.content.pm.PackageManager.PERMISSION_GRANTED
                || (Build.VERSION.SDK_INT >= 29 && ctx.checkSelfPermission(android.Manifest.permission.ACCESS_BACKGROUND_LOCATION) != android.content.pm.PackageManager.PERMISSION_GRANTED)) {
            LostModeManager.grantLocation(dpm, admin, ctx.getPackageName());
            changed = true;
        }
        if (Build.VERSION.SDK_INT >= 30) {
            android.location.LocationManager lm = ctx.getSystemService(android.location.LocationManager.class);
            if (!lm.isLocationEnabled()) {
                dpm.setLocationEnabled(admin, true);
                changed = true;
            }
        }
        return Result.of(changed ? "applied" : "compliant");
    }

    private static Result unsupportedMajor(PolicyMerge.Setting s) {
        return new Result("unsupported", s.type + ": this agent knows only @1");
    }

    // ---- android.password@1 (AMAPI PasswordRequirements) ----

    /**
     * {@code d}: this profile's or device's manager, or the parent profile's (device lock).
     * {@code complexityOnly}: the parent of a personal phone's work profile, where Android 12+
     * lets a profile owner ask only for a complexity level.
     */
    @SuppressWarnings("deprecation")
    private Result password(DevicePolicyManager d, JSONObject v, boolean complexityOnly) {
        boolean changed = false;
        String q = v.optString("passwordQuality", "PASSWORD_QUALITY_UNSPECIFIED");
        if (complexityOnly && !(q.startsWith("COMPLEXITY_") && Build.VERSION.SDK_INT >= 31)) {
            return new Result("not_allowed", "on a personal phone only a COMPLEXITY_ level can be asked for the device lock (Android 12+)");
        }
        if (q.startsWith("COMPLEXITY_") && Build.VERSION.SDK_INT >= 31) {
            int want = q.equals("COMPLEXITY_HIGH") ? DevicePolicyManager.PASSWORD_COMPLEXITY_HIGH
                    : q.equals("COMPLEXITY_MEDIUM") ? DevicePolicyManager.PASSWORD_COMPLEXITY_MEDIUM
                    : DevicePolicyManager.PASSWORD_COMPLEXITY_LOW;
            if (d.getRequiredPasswordComplexity() != want) {
                d.setRequiredPasswordComplexity(want);
                changed = true;
            }
        } else {
            int want = quality(q);
            if (d.getPasswordQuality(admin) != want) {
                d.setPasswordQuality(admin, want);
                changed = true;
            }
            changed |= setIfDiff(d.getPasswordMinimumLength(admin), v.optInt("passwordMinimumLength", 0), x -> d.setPasswordMinimumLength(admin, x));
            // The per-character minimums count only with PASSWORD_QUALITY_COMPLEX, and Android
            // refuses to set them under any other quality (their defaults are 1, so even a 0 would
            // throw).
            if (want == DevicePolicyManager.PASSWORD_QUALITY_COMPLEX) {
                changed |= setIfDiff(d.getPasswordMinimumLetters(admin), v.optInt("passwordMinimumLetters", 1), x -> d.setPasswordMinimumLetters(admin, x));
                changed |= setIfDiff(d.getPasswordMinimumNumeric(admin), v.optInt("passwordMinimumNumeric", 1), x -> d.setPasswordMinimumNumeric(admin, x));
                changed |= setIfDiff(d.getPasswordMinimumSymbols(admin), v.optInt("passwordMinimumSymbols", 1), x -> d.setPasswordMinimumSymbols(admin, x));
                changed |= setIfDiff(d.getPasswordMinimumUpperCase(admin), v.optInt("passwordMinimumUpperCase", 0), x -> d.setPasswordMinimumUpperCase(admin, x));
                changed |= setIfDiff(d.getPasswordMinimumLowerCase(admin), v.optInt("passwordMinimumLowerCase", 0), x -> d.setPasswordMinimumLowerCase(admin, x));
                changed |= setIfDiff(d.getPasswordMinimumNonLetter(admin), v.optInt("passwordMinimumNonLetter", 0), x -> d.setPasswordMinimumNonLetter(admin, x));
            }
        }
        if (complexityOnly) {
            if (!d.isActivePasswordSufficient()) return new Result("pending", "the user must set a device screen lock that meets the policy");
            return Result.of(changed ? "applied" : "compliant");
        }
        changed |= setIfDiff(d.getPasswordHistoryLength(admin), v.optInt("passwordHistoryLength", 0), x -> d.setPasswordHistoryLength(admin, x));
        changed |= setIfDiff(d.getMaximumFailedPasswordsForWipe(admin), v.optInt("maximumFailedPasswordsForWipe", 0), x -> d.setMaximumFailedPasswordsForWipe(admin, x));
        long expiry = durationMillis(v.optString("passwordExpirationTimeout", "0s"));
        if (d.getPasswordExpirationTimeout(admin) != expiry) {
            d.setPasswordExpirationTimeout(admin, expiry);
            changed = true;
        }
        boolean sufficient = d.isActivePasswordSufficient();
        if (!sufficient) return new Result("pending", "the user must set a passcode that meets the policy");
        return Result.of(changed ? "applied" : "compliant");
    }

    @SuppressWarnings("deprecation")
    private void clearPassword(DevicePolicyManager d, boolean parentOfProfile) {
        if (Build.VERSION.SDK_INT >= 31) d.setRequiredPasswordComplexity(DevicePolicyManager.PASSWORD_COMPLEXITY_NONE);
        try {
            d.setPasswordQuality(admin, DevicePolicyManager.PASSWORD_QUALITY_UNSPECIFIED);
            d.setPasswordMinimumLength(admin, 0);
            d.setPasswordHistoryLength(admin, 0);
            d.setMaximumFailedPasswordsForWipe(admin, 0);
            d.setPasswordExpirationTimeout(admin, 0);
        } catch (SecurityException e) {
            // The parent of a personal phone's work profile takes only a complexity level.
            if (!parentOfProfile) throw e;
        }
    }

    @SuppressWarnings("deprecation")
    static int quality(String q) {
        switch (q) {
            case "BIOMETRIC_WEAK": return DevicePolicyManager.PASSWORD_QUALITY_BIOMETRIC_WEAK;
            case "SOMETHING": return DevicePolicyManager.PASSWORD_QUALITY_SOMETHING;
            case "NUMERIC": return DevicePolicyManager.PASSWORD_QUALITY_NUMERIC;
            case "NUMERIC_COMPLEX": return DevicePolicyManager.PASSWORD_QUALITY_NUMERIC_COMPLEX;
            case "ALPHABETIC": return DevicePolicyManager.PASSWORD_QUALITY_ALPHABETIC;
            case "ALPHANUMERIC": return DevicePolicyManager.PASSWORD_QUALITY_ALPHANUMERIC;
            case "COMPLEX": return DevicePolicyManager.PASSWORD_QUALITY_COMPLEX;
            case "COMPLEXITY_LOW": return DevicePolicyManager.PASSWORD_QUALITY_SOMETHING;
            case "COMPLEXITY_MEDIUM": return DevicePolicyManager.PASSWORD_QUALITY_NUMERIC_COMPLEX;
            case "COMPLEXITY_HIGH": return DevicePolicyManager.PASSWORD_QUALITY_ALPHANUMERIC;
            default: return DevicePolicyManager.PASSWORD_QUALITY_UNSPECIFIED;
        }
    }

    /** AMAPI Duration "123s" / "1.5s" → milliseconds. */
    static long durationMillis(String d) {
        if (d == null || !d.endsWith("s")) return 0;
        try {
            return Math.round(Double.parseDouble(d.substring(0, d.length() - 1)) * 1000);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    interface IntSetter {
        void set(int v);
    }

    private static boolean setIfDiff(int current, int want, IntSetter s) {
        if (current == want) return false;
        s.set(want);
        return true;
    }

    // ---- android.screen_lock@1 ----

    private Result screenLock(DevicePolicyManager d, JSONObject v) {
        boolean changed = false;
        long ms = 0;
        try {
            ms = Long.parseLong(v.optString("maximumTimeToLock", "0"));
        } catch (NumberFormatException ignored) {
            // schema-validated on the server; treat junk as "no limit"
        }
        if (d.getMaximumTimeToLock(admin) != ms) {
            d.setMaximumTimeToLock(admin, ms);
            changed = true;
        }
        int flags = keyguardFlags(v.optJSONArray("keyguardDisabledFeatures"));
        if (d.getKeyguardDisabledFeatures(admin) != flags) {
            d.setKeyguardDisabledFeatures(admin, flags);
            changed = true;
        }
        return Result.of(changed ? "applied" : "compliant");
    }

    static int keyguardFlags(JSONArray a) {
        int f = DevicePolicyManager.KEYGUARD_DISABLE_FEATURES_NONE;
        if (a == null) return f;
        for (int i = 0; i < a.length(); i++) {
            switch (a.optString(i)) {
                case "CAMERA": f |= DevicePolicyManager.KEYGUARD_DISABLE_SECURE_CAMERA; break;
                case "NOTIFICATIONS": f |= DevicePolicyManager.KEYGUARD_DISABLE_SECURE_NOTIFICATIONS; break;
                case "UNREDACTED_NOTIFICATIONS": f |= DevicePolicyManager.KEYGUARD_DISABLE_UNREDACTED_NOTIFICATIONS; break;
                case "TRUST_AGENTS": f |= DevicePolicyManager.KEYGUARD_DISABLE_TRUST_AGENTS; break;
                case "DISABLE_FINGERPRINT": f |= DevicePolicyManager.KEYGUARD_DISABLE_FINGERPRINT; break;
                case "DISABLE_REMOTE_INPUT": f |= DevicePolicyManager.KEYGUARD_DISABLE_REMOTE_INPUT; break;
                case "FACE": f |= DevicePolicyManager.KEYGUARD_DISABLE_FACE; break;
                case "IRIS": f |= DevicePolicyManager.KEYGUARD_DISABLE_IRIS; break;
                case "BIOMETRICS": f |= DevicePolicyManager.KEYGUARD_DISABLE_FINGERPRINT | DevicePolicyManager.KEYGUARD_DISABLE_FACE | DevicePolicyManager.KEYGUARD_DISABLE_IRIS; break;
                case "SHORTCUTS": if (Build.VERSION.SDK_INT >= 34) f |= DevicePolicyManager.KEYGUARD_DISABLE_SHORTCUTS_ALL; break;
                case "ALL_FEATURES": f |= DevicePolicyManager.KEYGUARD_DISABLE_FEATURES_ALL; break;
                default: break;
            }
        }
        return f;
    }

    // ---- android.usb@1 ----

    private Result applyUsb(UsbAccess.Plan plan, JSONObject state, JSONObject wanted) {
        if (!isDeviceOwner() && !isProfileOwner()) return new Result("not_allowed", "USB settings need device or profile owner");
        boolean changed = false;
        Bundle current = dpm.getUserRestrictions(admin);
        for (String k : plan.restrictions) {
            String r = USER_RESTRICTIONS.get(k);
            try {
                if (!current.getBoolean(r)) { setUserRestriction(dpm, r, true); changed = true; }
                wanted.put(k, true);
            } catch (SecurityException e) {
                return new Result("not_allowed", "Android refused " + k + " in this management mode");
            }
        }
        try {
            changed |= usb.signaling(plan, state);
        } catch (RuntimeException e) {
            return new Result("failed", "USB data signaling: " + e.getMessage());
        }
        if (plan.monitor) state.put("monitor", true);
        else state.remove("monitor");
        if (plan.unsupported != null) return new Result("unsupported", plan.unsupported);
        return Result.of(changed ? "applied" : "compliant");
    }

    // ---- android.restrictions@1 ----

    private Result restrictions(DevicePolicyManager d, JSONObject v, JSONObject wanted) {
        boolean changed = false;
        List<String> unsupported = new ArrayList<>();
        List<String> notAllowed = new ArrayList<>();
        Bundle current = d.getUserRestrictions(admin);
        for (Iterator<String> it = v.keys(); it.hasNext(); ) {
            String k = it.next();
            boolean on = v.optBoolean(k, false);
            // A profile owner may set only some restrictions (in its profile or on the parent);
            // one Android refuses must not stop the others.
            try {
            switch (k) {
                case "cameraDisabled":
                    if (d.getCameraDisabled(admin) != on) { d.setCameraDisabled(admin, on); changed = true; }
                    break;
                case "screenCaptureDisabled":
                    if (d.getScreenCaptureDisabled(admin) != on) { d.setScreenCaptureDisabled(admin, on); changed = true; }
                    break;
                case "statusBarDisabled":
                    if (isDeviceOwner()) { d.setStatusBarDisabled(admin, on); } else unsupported.add(k);
                    break;
                case "keyguardDisabled":
                    if (isDeviceOwner()) { d.setKeyguardDisabled(admin, on); } else unsupported.add(k);
                    break;
                case "debuggingFeaturesAllowed": {
                    // Inverse sense: false means "disallow debugging".
                    boolean disallow = !on;
                    if (current.getBoolean(UserManager.DISALLOW_DEBUGGING_FEATURES) != disallow) {
                        setUserRestriction(d, UserManager.DISALLOW_DEBUGGING_FEATURES, disallow);
                        changed = true;
                    }
                    if (disallow) wanted.put(k, true);
                    break;
                }
                default: {
                    String r = USER_RESTRICTIONS.get(k);
                    if (r == null) { unsupported.add(k); break; }
                    // android.usb@1 keeps it on this round: an "off" here leaves it as it is.
                    if (!on && d == dpm && usbForced.contains(k)) break;
                    if (current.getBoolean(r) != on) { setUserRestriction(d, r, on); changed = true; }
                    if (on) wanted.put(k, true);
                }
            }
            } catch (SecurityException e) {
                notAllowed.add(k);
            }
        }
        String detail = unsupported.isEmpty() ? null : "not applied: " + unsupported;
        if (!notAllowed.isEmpty()) detail = (detail == null ? "" : detail + "; ") + "not allowed in this management mode: " + notAllowed;
        return new Result(changed ? "applied" : "compliant", detail);
    }

    private void setRestriction(DevicePolicyManager d, String amapiField, boolean on) {
        if ("debuggingFeaturesAllowed".equals(amapiField)) {
            setUserRestriction(d, UserManager.DISALLOW_DEBUGGING_FEATURES, on);
            return;
        }
        String r = USER_RESTRICTIONS.get(amapiField);
        if (r != null) setUserRestriction(d, r, on);
    }

    private void setUserRestriction(DevicePolicyManager d, String r, boolean on) {
        if (on) d.addUserRestriction(admin, r);
        else d.clearUserRestriction(admin, r);
    }

    // ---- android.system_update@1 ----

    private Result systemUpdate(JSONObject v) {
        // Device owners, and profile owners of company-owned phones (Android 11+; placement keeps
        // personal phones out).
        if (!isDeviceOwner() && !isProfileOwner()) return new Result("not_allowed", "needs device owner");
        String t = v.optString("type", "SYSTEM_UPDATE_TYPE_UNSPECIFIED");
        SystemUpdatePolicy p;
        switch (t) {
            case "AUTOMATIC": p = SystemUpdatePolicy.createAutomaticInstallPolicy(); break;
            case "WINDOWED": p = SystemUpdatePolicy.createWindowedInstallPolicy(v.optInt("startMinutes", 0), v.optInt("endMinutes", 0)); break;
            case "POSTPONE": p = SystemUpdatePolicy.createPostponeInstallPolicy(); break;
            default: p = null;
        }
        SystemUpdatePolicy cur = dpm.getSystemUpdatePolicy();
        boolean same = (cur == null && p == null) || (cur != null && p != null && cur.toString().equals(p.toString()));
        if (same) return Result.of("compliant");
        dpm.setSystemUpdatePolicy(admin, p);
        return Result.of("applied");
    }

    // ---- commands ----

    @Override
    public Result runCommand(JSONObject c) {
        String type = c.optString("type");
        // Wipe, profile removal and unenroll depend on the mode (contract §31): a personal phone is
        // never factory reset; removing the work profile is all a profile owner can do there.
        String how = ManagementMode.command(currentMode(ctx), type);
        if ("not_allowed".equals(how)) {
            return new Result("not_allowed", type + " is not available in this management mode");
        }
        if ("factory_reset".equals(how) || "remove_profile".equals(how)) {
            // Acked first by the caller; wipe() runs after the acks are sent.
            pendingWipe = how;
            return new Result("done", "remove_profile".equals(how) ? "removing the work profile" : null);
        }
        if ("unenroll".equals(type)) {
            // Fully managed (work profiles are handled above): release, as the design's default
            // mode (docs/design/unenrollment-user-requests-and-remote-unenroll.md): every setting
            // the agent made is undone and device owner given up; apps and data stay.
            if (!isDeviceOwner()) return new Result("unsupported", "needs device owner");
            pendingWipe = "release";
            return new Result("done", "releasing the device: settings removed, apps and data kept");
        }
        if (type.startsWith("app_control_")) {
            Result r = AppControlManager.command(store, type, c.optJSONObject("params"));
            return r != null ? r : new Result("unsupported", type + " is not implemented in this agent version");
        }
        try {
            switch (type) {
                case "lock":
                    dpm.lockNow();
                    return Result.of("done");
                case "reboot": {
                    if (!isDeviceOwner()) return new Result("unsupported", "needs device owner");
                    // `when: allowed` with an update schedule: restart once it allows it
                    // (docs/design/business-hours-and-activity-aware-updates.md).
                    JSONObject p = c.optJSONObject("params");
                    JSONObject bs = store.backendState();
                    if (p != null && "allowed".equals(p.optString("when")) && bs.optBoolean("update_schedule", false)) {
                        if (!bs.has(UpdateGate.RESTART)) bs.put(UpdateGate.RESTART, System.currentTimeMillis());
                        store.saveBackendState(bs);
                        // The person is asked in a round of its own, right after this one.
                        SyncJobService.runIn(ctx, 5);
                        return new Result("done", "the restart waits until the update schedule allows it, or for the person's answer");
                    }
                    dpm.reboot(admin);
                    return Result.of("done");
                }
                case "compliance_check":
                    return compliance.command(c);
                case "sync":
                    return Result.of("done"); // the sync that delivered it is the sync
                case "start_lost_mode":
                    return LostModeManager.start(ctx, c);
                case "stop_lost_mode":
                    // Already off is fine: the admin's intent holds.
                    return LostModeManager.stop(ctx, "admin") ? Result.of("done") : new Result("done", "lost mode was not on");
                case "locate": {
                    String mode = currentMode(ctx);
                    boolean lost = LostModeManager.active(ctx);
                    if (ManagementMode.BYOD.equals(mode) || (ManagementMode.COPE.equals(mode) && !lost)) {
                        return new Result("not_allowed", "this management mode doesn't allow location reports");
                    }
                    LocationReporter.locate(ctx, c.optString("command_id", null));
                    return Result.of("done");
                }
                case "message":
                    Notifications.message(ctx, c.optString("command_id", null), c.optJSONObject("params"));
                    return Result.of("done");
                case "reset_password":
                    return resetPasscode();
                case "pause_work_apps": {
                    if (!isDeviceOwner() && !isProfileOwner()) return new Result("not_allowed", "needs device or profile owner");
                    JSONObject bs = store.backendState();
                    Result r = workApps.command(bs, currentMode(ctx), c.optJSONObject("params"), AppControlManager.suspendedBy(bs));
                    store.saveBackendState(bs);
                    return r;
                }
                case "pause_kiosk": {
                    // The remote twin of the exit_kiosk unlock code: KioskManager suspends the
                    // kiosk until then (0 ends a pause now); the next apply acts on it.
                    JSONObject p = c.optJSONObject("params");
                    int minutes = p == null ? -1 : p.optInt("minutes", -1);
                    if (minutes < 0 || minutes > 1440) return new Result("failed", "minutes must be 0-1440");
                    // Counted on the time since boot, not the clock (contract §27.1).
                    JSONObject bs = store.backendState();
                    OfflineCodes.pause(ctx, bs, minutes, false);
                    store.saveBackendState(bs);
                    return Result.of("done");
                }
                default:
                    return new Result("unsupported", type + " is not implemented in this agent version");
            }
        } catch (SecurityException e) {
            return new Result("failed", e.getMessage());
        }
    }

    /**
     * The online twin of the reset_passcode unlock code (contract §40): remove the passcode with
     * the reset token; a policy that requires one asks for it at once. No password travels: the
     * token is this phone's own.
     */
    private Result resetPasscode() {
        if (!isDeviceOwner()) return new Result("unsupported", "needs device owner");
        try {
            byte[] token = ResetTokenVault.token(store);
            if (token == null || !resetPasswordTokenActive()) {
                return new Result("failed", "the passcode reset token isn't active yet: the person has to unlock the phone with their passcode once first");
            }
            if (!resetPasswordWithToken("", token)) return new Result("failed", "Android refused the reset token");
            store.queueEvent("security.passcode_reset", java.time.Instant.now(), new JSONObject().put("via", "command"));
            Notifications.message(ctx, new JSONObject()
                    .put("title", ctx.getString(R.string.passcode_reset_title))
                    .put("body", ctx.getString(R.string.unlock_passcode_removed)));
            return new Result("done", "the passcode was removed");
        } catch (Exception e) {
            return new Result("failed", "the passcode reset token can't be read");
        }
    }

    /** Whether a command asked for a wipe or a profile removal this round (run it after the acks). */
    public boolean wipePending() {
        return pendingWipe != null;
    }

    /**
     * Carry out the wipe runCommand accepted: factory reset (device owner, or the parent of a
     * company-owned phone's work profile) or removal of the work profile (profile owner; on a
     * personal phone this is all a wipe ever does).
     */
    @SuppressWarnings("deprecation")
    public void wipe() {
        String how = pendingWipe == null ? "factory_reset" : pendingWipe;
        if ("release".equals(how)) {
            release();
            return;
        }
        if ("remove_profile".equals(how) || (!isDeviceOwner() && !ManagementMode.COPE.equals(currentMode(ctx)))) {
            dpm.wipeData(0); // a profile owner's wipe removes only its profile
            return;
        }
        if (isDeviceOwner()) {
            if (Build.VERSION.SDK_INT >= 34) dpm.wipeDevice(0);
            else dpm.wipeData(0);
            return;
        }
        // Company-owned work profile: reset the whole phone through the parent profile.
        if (Build.VERSION.SDK_INT >= 34) {
            try {
                dpm.wipeDevice(0);
                return;
            } catch (SecurityException e) {
                // older rule: the parent instance's wipeData
            }
        }
        parent().wipeData(0);
    }

    /**
     * Leave management keeping the person's data: undo everything the agent set (as when no
     * policy holds any setting), end lost mode, remove the agent's state, then give up device
     * owner. {@code clearDeviceOwnerApp} is deprecated but still works for the device owner itself
     * on Android 8 to 17 (phase 0 spike, docs/design/android-device-owner-spike.md); Android
     * removes the policies a device owner set when it goes, so a failure in the undo leaves none
     * behind. The app stays installed: only the person can remove it once it is no longer owner.
     */
    @SuppressWarnings("deprecation")
    public void release() {
        try {
            LostModeManager.stop(ctx, "unenroll");
        } catch (RuntimeException ignored) {
            // not in lost mode, or its state is gone: nothing to end
        }
        try {
            apply(new ArrayList<>());
        } catch (RuntimeException e) {
            android.util.Log.w("mydm", "undoing settings at release: " + e);
        }
        try {
            WebAppShortcuts.removeAll(ctx);
            StoreAppIcons.removeAll(ctx);
            StoreAppDetails.removeAll(ctx);
        } catch (RuntimeException ignored) {
            // best effort: shortcuts of a released device are harmless
        }
        if (isDeviceOwner()) {
            try {
                dpm.clearResetPasswordToken(admin);
            } catch (RuntimeException ignored) {
                // no token set
            }
        }
        store.clear();
        StoreLauncher.show(ctx, false); // nothing to offer on a phone that is no longer managed
        if (isDeviceOwner()) dpm.clearDeviceOwnerApp(ctx.getPackageName());
        else if (isProfileOwner()) dpm.clearProfileOwner(admin);
    }

    static Map<String, Object> asMap(JSONObject o) {
        Map<String, Object> m = new HashMap<>();
        for (Iterator<String> it = o.keys(); it.hasNext(); ) {
            String k = it.next();
            m.put(k, o.opt(k));
        }
        return m;
    }
}
