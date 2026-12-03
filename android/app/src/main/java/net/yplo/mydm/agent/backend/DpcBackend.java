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

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.ui.Notifications;
import net.yplo.mydm.core.DiskEncryption;
import net.yplo.mydm.core.PolicyMerge;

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
    private final PlayApps playApps;
    private final NetworkSettings net;
    private final KioskManager kiosk;
    private final SigninManager signin;
    private final AppControlManager appControl;
    private final BrandingManager branding;

    /** @param http content-store downloads for app installs (null: app settings report failed) */
    public DpcBackend(Context ctx, HttpClient http) {
        this.ctx = ctx.getApplicationContext();
        this.dpm = ctx.getSystemService(DevicePolicyManager.class);
        this.admin = AdminReceiver.component(ctx);
        this.store = AgentStore.get(ctx);
        this.apps = new AppInstaller(this.ctx, dpm, admin, http);
        this.playApps = new PlayApps(this.ctx, apps);
        this.net = new NetworkSettings(this.ctx, dpm, admin);
        this.kiosk = new KioskManager(this.ctx, dpm, admin);
        this.signin = new SigninManager(this.ctx, dpm, admin);
        this.appControl = new AppControlManager(this.ctx, dpm, admin);
        this.branding = new BrandingManager(this.ctx, http);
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
        List<Result> out = new ArrayList<>();
        JSONObject bs = store.backendState();
        // Restrictions and DPM switches the agent turned on; undone when no policy asks for them any more.
        JSONObject wantRestrictions = new JSONObject();
        boolean sawPassword = false, sawScreenLock = false, sawUpdate = false, sawKioskUnlock = false, sawKiosk = false, sawBranding = false;
        JSONObject appState = bs.optJSONObject("apps_state");
        if (appState == null) appState = new JSONObject();
        JSONArray managedApps = new JSONArray();
        // Package -> name from the policy, for the status screen while an app isn't installed yet.
        JSONObject appNames = new JSONObject();
        JSONObject wifiState = bs.optJSONObject("wifi");
        if (wifiState == null) wifiState = new JSONObject();
        JSONObject certState = bs.optJSONObject("ca_certs");
        if (certState == null) certState = new JSONObject();
        // User sign-in first: while nobody has signed in, its screen holds the device and the kiosk
        // waits (PLAN.md, User sign-in on enrolled devices and kiosk hardening).
        boolean hasKiosk = false, signinPending = false;
        JSONObject signinValue = null;
        for (PolicyMerge.Merged m : settings) {
            if ("android.kiosk".equals(m.setting.typeName())) hasKiosk = true;
            if ("android.user_signin".equals(m.setting.typeName()) && m.setting.major() == 1) signinValue = (JSONObject) m.setting.value;
        }
        if (signinValue != null && signinValue.optBoolean("enabled", true) && !bs.has(SigninManager.SIGNED_IN)) {
            signinPending = true;
        }
        // App control: every held setting is applied together after the loop.
        List<JSONObject> appControlValues = new ArrayList<>();
        List<Integer> appControlIndexes = new ArrayList<>();
        java.util.Set<String> wifiGuids = new java.util.HashSet<>();
        java.util.Set<String> certGuids = new java.util.HashSet<>();
        for (PolicyMerge.Merged m : settings) {
            PolicyMerge.Setting s = m.setting;
            Result r;
            try {
                if (!"device".equals(s.scope)) {
                    r = new Result("unsupported", "scope " + s.scope + " needs a work profile (phase 3)");
                } else {
                    switch (s.typeName()) {
                        case "android.password":
                            sawPassword = true;
                            r = s.major() == 1 ? password((JSONObject) s.value) : unsupportedMajor(s);
                            break;
                        case "android.screen_lock":
                            sawScreenLock = true;
                            r = s.major() == 1 ? screenLock((JSONObject) s.value) : unsupportedMajor(s);
                            break;
                        case "android.restrictions":
                            r = s.major() == 1 ? restrictions((JSONObject) s.value, wantRestrictions) : unsupportedMajor(s);
                            break;
                        case "android.system_update":
                            sawUpdate = true;
                            r = s.major() == 1 ? systemUpdate((JSONObject) s.value) : unsupportedMajor(s);
                            break;
                        case "android.applications":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else if (!isDeviceOwner()) {
                                r = new Result("not_allowed", "silent installs need device owner (work profiles: phase 3)");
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
                            } else if (!isDeviceOwner()) {
                                r = new Result("not_allowed", "managed apps need device owner (work profiles: phase 3)");
                            } else {
                                JSONObject pv = (JSONObject) s.value;
                                managedApps.put(pv.getString("packageName"));
                                if (AppInstaller.policyName(pv) != null) appNames.put(pv.getString("packageName"), AppInstaller.policyName(pv));
                                r = playApps.apply(pv, appState);
                            }
                            break;
                        case "android.wifi":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else if (!isDeviceOwner()) {
                                r = new Result("not_allowed", "device-wide Wi-Fi needs device owner");
                            } else {
                                wifiGuids.add(((JSONObject) s.value).getString("GUID"));
                                r = net.wifi((JSONObject) s.value, wifiState);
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
                            } else {
                                sawKiosk = true;
                                r = kiosk.apply((JSONObject) s.value, bs);
                            }
                            break;
                        case "android.branding":
                            if (s.major() != 1) {
                                r = unsupportedMajor(s);
                            } else {
                                sawBranding = true;
                                JSONObject bv = (JSONObject) s.value;
                                r = branding.apply(bv, bs);
                                // Only the device or profile owner may block the wallpaper picker.
                                if (bv.optBoolean("prevent_changes", true)) {
                                    if (isDeviceOwner() || isProfileOwner()) {
                                        if (!dpm.getUserRestrictions(admin).getBoolean(UserManager.DISALLOW_SET_WALLPAPER)) {
                                            setRestriction("setWallpaperDisabled", true);
                                            if ("compliant".equals(r.state)) r = Result.of("applied");
                                        }
                                        wantRestrictions.put("setWallpaperDisabled", true);
                                    } else if (!"failed".equals(r.state)) {
                                        r = new Result(r.state, "users can still change the wallpaper: blocking it needs device owner");
                                    }
                                }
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
                            }
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
                            break;
                        case "mdm.agent_ui":
                        case "mdm.helpdesk":
                            // Read by the agent itself (status screen) from the merged policy.
                            r = s.major() == 1 ? Result.of("compliant") : unsupportedMajor(s);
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
        // App control: all held lists together; also undoes what a dropped setting blocked.
        try {
            Result ac = appControl.apply(appControlValues, bs, isDeviceOwner());
            for (int i : appControlIndexes) out.set(i, ac);
        } catch (RuntimeException e) {
            for (int i : appControlIndexes) out.set(i, new Result("failed", e.toString()));
        }
        // Undo what the agent set earlier but no setting asks for now.
        try {
            JSONObject had = bs.optJSONObject("restrictions");
            if (had != null) {
                for (Iterator<String> it = had.keys(); it.hasNext(); ) {
                    String k = it.next();
                    if (!wantRestrictions.has(k)) setRestriction(k, false);
                }
            }
            if (!sawPassword && bs.optBoolean("password", false)) clearPassword();
            if (!sawScreenLock && bs.optBoolean("screen_lock", false)) {
                dpm.setMaximumTimeToLock(admin, 0);
                dpm.setKeyguardDisabledFeatures(admin, DevicePolicyManager.KEYGUARD_DISABLE_FEATURES_NONE);
            }
            if (!sawUpdate && bs.optBoolean("system_update", false) && isDeviceOwner()) dpm.setSystemUpdatePolicy(admin, null);
            if (!sawBranding) branding.release(bs);
            if (isDeviceOwner()) net.removeWifiExcept(wifiState, wifiGuids);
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
        bs.put("system_update", sawUpdate);
        if (!sawKioskUnlock && !sawKiosk) bs.remove("kiosk_unlock");
        if (signinValue == null) signin.release(bs, sawKiosk);
        if (!sawKiosk && bs.has(KioskManager.STATE)) {
            bs.remove(KioskManager.STATE);
            kiosk.release(true);
        }
        bs.put("apps", managedApps);
        bs.put("app_names", appNames);
        bs.put("wifi", wifiState);
        bs.put("ca_certs", certState);
        bs.put("apps_state", appState);
        store.saveBackendState(bs);
        return out;
    }

    private static Result unsupportedMajor(PolicyMerge.Setting s) {
        return new Result("unsupported", s.type + ": this agent knows only @1");
    }

    // ---- android.password@1 (AMAPI PasswordRequirements) ----

    @SuppressWarnings("deprecation")
    private Result password(JSONObject v) {
        boolean changed = false;
        String q = v.optString("passwordQuality", "PASSWORD_QUALITY_UNSPECIFIED");
        if (q.startsWith("COMPLEXITY_") && Build.VERSION.SDK_INT >= 31) {
            int want = q.equals("COMPLEXITY_HIGH") ? DevicePolicyManager.PASSWORD_COMPLEXITY_HIGH
                    : q.equals("COMPLEXITY_MEDIUM") ? DevicePolicyManager.PASSWORD_COMPLEXITY_MEDIUM
                    : DevicePolicyManager.PASSWORD_COMPLEXITY_LOW;
            if (dpm.getRequiredPasswordComplexity() != want) {
                dpm.setRequiredPasswordComplexity(want);
                changed = true;
            }
        } else {
            int want = quality(q);
            if (dpm.getPasswordQuality(admin) != want) {
                dpm.setPasswordQuality(admin, want);
                changed = true;
            }
            changed |= setIfDiff(dpm.getPasswordMinimumLength(admin), v.optInt("passwordMinimumLength", 0), x -> dpm.setPasswordMinimumLength(admin, x));
            changed |= setIfDiff(dpm.getPasswordMinimumLetters(admin), v.optInt("passwordMinimumLetters", 0), x -> dpm.setPasswordMinimumLetters(admin, x));
            changed |= setIfDiff(dpm.getPasswordMinimumNumeric(admin), v.optInt("passwordMinimumNumeric", 0), x -> dpm.setPasswordMinimumNumeric(admin, x));
            changed |= setIfDiff(dpm.getPasswordMinimumSymbols(admin), v.optInt("passwordMinimumSymbols", 0), x -> dpm.setPasswordMinimumSymbols(admin, x));
            changed |= setIfDiff(dpm.getPasswordMinimumUpperCase(admin), v.optInt("passwordMinimumUpperCase", 0), x -> dpm.setPasswordMinimumUpperCase(admin, x));
            changed |= setIfDiff(dpm.getPasswordMinimumLowerCase(admin), v.optInt("passwordMinimumLowerCase", 0), x -> dpm.setPasswordMinimumLowerCase(admin, x));
            changed |= setIfDiff(dpm.getPasswordMinimumNonLetter(admin), v.optInt("passwordMinimumNonLetter", 0), x -> dpm.setPasswordMinimumNonLetter(admin, x));
        }
        changed |= setIfDiff(dpm.getPasswordHistoryLength(admin), v.optInt("passwordHistoryLength", 0), x -> dpm.setPasswordHistoryLength(admin, x));
        changed |= setIfDiff(dpm.getMaximumFailedPasswordsForWipe(admin), v.optInt("maximumFailedPasswordsForWipe", 0), x -> dpm.setMaximumFailedPasswordsForWipe(admin, x));
        long expiry = durationMillis(v.optString("passwordExpirationTimeout", "0s"));
        if (dpm.getPasswordExpirationTimeout(admin) != expiry) {
            dpm.setPasswordExpirationTimeout(admin, expiry);
            changed = true;
        }
        boolean sufficient = dpm.isActivePasswordSufficient();
        if (!sufficient) return new Result("pending", "the user must set a passcode that meets the policy");
        return Result.of(changed ? "applied" : "compliant");
    }

    @SuppressWarnings("deprecation")
    private void clearPassword() {
        dpm.setPasswordQuality(admin, DevicePolicyManager.PASSWORD_QUALITY_UNSPECIFIED);
        dpm.setPasswordMinimumLength(admin, 0);
        dpm.setPasswordHistoryLength(admin, 0);
        dpm.setMaximumFailedPasswordsForWipe(admin, 0);
        dpm.setPasswordExpirationTimeout(admin, 0);
        if (Build.VERSION.SDK_INT >= 31) dpm.setRequiredPasswordComplexity(DevicePolicyManager.PASSWORD_COMPLEXITY_NONE);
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

    private Result screenLock(JSONObject v) {
        boolean changed = false;
        long ms = 0;
        try {
            ms = Long.parseLong(v.optString("maximumTimeToLock", "0"));
        } catch (NumberFormatException ignored) {
            // schema-validated on the server; treat junk as "no limit"
        }
        if (dpm.getMaximumTimeToLock(admin) != ms) {
            dpm.setMaximumTimeToLock(admin, ms);
            changed = true;
        }
        int flags = keyguardFlags(v.optJSONArray("keyguardDisabledFeatures"));
        if (dpm.getKeyguardDisabledFeatures(admin) != flags) {
            dpm.setKeyguardDisabledFeatures(admin, flags);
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

    // ---- android.restrictions@1 ----

    private Result restrictions(JSONObject v, JSONObject wanted) {
        boolean changed = false;
        List<String> unsupported = new ArrayList<>();
        Bundle current = dpm.getUserRestrictions(admin);
        for (Iterator<String> it = v.keys(); it.hasNext(); ) {
            String k = it.next();
            boolean on = v.optBoolean(k, false);
            switch (k) {
                case "cameraDisabled":
                    if (dpm.getCameraDisabled(admin) != on) { dpm.setCameraDisabled(admin, on); changed = true; }
                    break;
                case "screenCaptureDisabled":
                    if (dpm.getScreenCaptureDisabled(admin) != on) { dpm.setScreenCaptureDisabled(admin, on); changed = true; }
                    break;
                case "statusBarDisabled":
                    if (isDeviceOwner()) { dpm.setStatusBarDisabled(admin, on); } else unsupported.add(k);
                    break;
                case "keyguardDisabled":
                    if (isDeviceOwner()) { dpm.setKeyguardDisabled(admin, on); } else unsupported.add(k);
                    break;
                case "debuggingFeaturesAllowed": {
                    // Inverse sense: false means "disallow debugging".
                    boolean disallow = !on;
                    if (current.getBoolean(UserManager.DISALLOW_DEBUGGING_FEATURES) != disallow) {
                        setUserRestriction(UserManager.DISALLOW_DEBUGGING_FEATURES, disallow);
                        changed = true;
                    }
                    if (disallow) wanted.put(k, true);
                    break;
                }
                default: {
                    String r = USER_RESTRICTIONS.get(k);
                    if (r == null) { unsupported.add(k); break; }
                    if (current.getBoolean(r) != on) { setUserRestriction(r, on); changed = true; }
                    if (on) wanted.put(k, true);
                }
            }
        }
        String detail = unsupported.isEmpty() ? null : "not applied: " + unsupported;
        return new Result(changed ? "applied" : "compliant", detail);
    }

    private void setRestriction(String amapiField, boolean on) {
        if ("debuggingFeaturesAllowed".equals(amapiField)) {
            setUserRestriction(UserManager.DISALLOW_DEBUGGING_FEATURES, on);
            return;
        }
        String r = USER_RESTRICTIONS.get(amapiField);
        if (r != null) setUserRestriction(r, on);
    }

    private void setUserRestriction(String r, boolean on) {
        if (on) dpm.addUserRestriction(admin, r);
        else dpm.clearUserRestriction(admin, r);
    }

    // ---- android.system_update@1 ----

    private Result systemUpdate(JSONObject v) {
        if (!isDeviceOwner()) return new Result("not_allowed", "needs device owner");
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
        if (type.startsWith("app_control_")) {
            Result r = AppControlManager.command(store, type, c.optJSONObject("params"));
            return r != null ? r : new Result("unsupported", type + " is not implemented in this agent version");
        }
        try {
            switch (type) {
                case "lock":
                    dpm.lockNow();
                    return Result.of("done");
                case "reboot":
                    if (!isDeviceOwner()) return new Result("unsupported", "needs device owner");
                    dpm.reboot(admin);
                    return Result.of("done");
                case "sync":
                    return Result.of("done"); // the sync that delivered it is the sync
                case "wipe":
                case "remove_work_profile":
                    // Caller acks before calling wipe(); the device is gone afterwards.
                    return Result.of("done");
                case "message":
                    Notifications.message(ctx, c.optJSONObject("params"));
                    return Result.of("done");
                case "pause_kiosk": {
                    // The remote twin of the exit_kiosk unlock code: KioskManager suspends the
                    // kiosk until then (0 ends a pause now); the next apply acts on it.
                    JSONObject p = c.optJSONObject("params");
                    int minutes = p == null ? -1 : p.optInt("minutes", -1);
                    if (minutes < 0 || minutes > 1440) return new Result("failed", "minutes must be 0-1440");
                    JSONObject bs = store.backendState();
                    bs.put("kiosk_exit_until", minutes == 0 ? 0 : System.currentTimeMillis() + minutes * 60_000L);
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

    /** Factory reset (device owner) or remove the work profile (profile owner). */
    @SuppressWarnings("deprecation")
    public void wipe() {
        if (Build.VERSION.SDK_INT >= 34 && isDeviceOwner()) {
            dpm.wipeDevice(0);
        } else {
            dpm.wipeData(0);
        }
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
