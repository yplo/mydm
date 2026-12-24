// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.sync;

import android.app.ActivityManager;
import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Environment;
import android.os.StatFs;
import android.provider.Settings;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.BuildConfig;
import net.yplo.mydm.core.UsbAccess;
import net.yplo.mydm.core.B64;
import net.yplo.mydm.core.Jcs;
import net.yplo.mydm.core.ManagementMode;
import net.yplo.mydm.core.Provenance;
import net.yplo.mydm.core.SecurityTools;
import net.yplo.mydm.core.SyncEngine;

import java.net.NetworkInterface;
import java.time.Instant;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;

/**
 * Inventory for Android (PLAN.md, "Device inventory and change history"): hardware, OS, apps,
 * security posture, network and MDM facts. Only sections that changed since the last accepted
 * report are sent; the server keeps the current copy and the change history.
 * Privacy (docs/design/android-management-modes.md, "Build spec: work profiles"): in a work
 * profile the agent sees only work apps; on a personal phone it never reads the serial number or
 * IMEIs and sends no network section (ManagementMode.stripInventory).
 */
public final class Inventory {
    private Inventory() {}

    static JSONObject collect(Context ctx, JSONObject cfg) {
        String mode = net.yplo.mydm.agent.backend.DpcBackend.currentMode(ctx);
        boolean personal = ManagementMode.BYOD.equals(mode);
        JSONObject s = new JSONObject();
        s.put("hardware", hardware(ctx, personal));
        JSONObject os = os();
        JSONObject clock = ClockGuard.report(AgentStore.get(ctx));
        if (clock != null) os.put("clock", clock); // contract §33.4; older servers ignore it
        s.put("os", os);
        JSONArray apps = apps(ctx);
        s.put("apps", apps);
        s.put(SecurityTools.SECTION, securityTools(apps));
        JSONObject origins = net.yplo.mydm.agent.backend.AppProvenance.look(ctx);
        if (origins != null) s.put(Provenance.SECTION, origins);
        s.put("security", security(ctx));
        s.put("network", network());
        JSONObject downloads = net.yplo.mydm.agent.backend.DownloadGate.inventory(ctx);
        if (downloads != null) s.put("downloads", downloads); // contract §45.4; only with the setting
        JSONObject usb = net.yplo.mydm.agent.backend.UsbControl.inventory(ctx);
        if (usb != null) s.put(UsbAccess.SECTION, usb); // only while android.usb@1 asks to monitor
        JSONObject games = games(ctx);
        if (games != null) s.put(GAMES, games); // only while mdm.agent_config@1 asks for it
        JSONObject mdm = new JSONObject();
        mdm.put("agent_version", BuildConfig.VERSION_NAME);
        mdm.put("agent_flavor", BuildConfig.FLAVOR);
        mdm.put("management_mode", mode);
        mdm.put("backend", "dpc");
        JSONArray caps = new JSONArray(java.util.Arrays.asList(
                "app_control", "app_control_train", "app_control_allow", "app_control_suspend", "work_profile"));
        // Location reports and lost mode (contract §42.3): never on a personal phone.
        if (!ManagementMode.BYOD.equals(ManagementMode.normalize(mode))) caps.put("location").put("lost_mode");
        mdm.put("capabilities", caps);
        // The storage job's last check, in the desktop agent's shape (older servers keep it as part of the section).
        JSONObject storage = net.yplo.mydm.agent.backend.StorageJob.report(AgentStore.get(ctx).backendState());
        if (storage != null) mdm.put("storage", storage);
        s.put("mdm", mdm);
        ManagementMode.stripInventory(mode, s);
        return s;
    }

    /** {@code personal}: a personal phone's work profile, where hardware IDs are never read. */
    static JSONObject hardware(Context ctx, boolean personal) {
        JSONObject h = new JSONObject();
        h.put("manufacturer", Build.MANUFACTURER);
        h.put("model", Build.MODEL);
        h.put("brand", Build.BRAND);
        h.put("device", Build.DEVICE);
        h.put("cpu_abis", new JSONArray(java.util.Arrays.asList(Build.SUPPORTED_ABIS)));
        ActivityManager.MemoryInfo mi = new ActivityManager.MemoryInfo();
        ctx.getSystemService(ActivityManager.class).getMemoryInfo(mi);
        h.put("memory_bytes", mi.totalMem);
        StatFs fs = new StatFs(Environment.getDataDirectory().getPath());
        h.put("storage_bytes", fs.getTotalBytes());
        if (personal) return h;
        net.yplo.mydm.agent.AgentApp.allowDeviceIds(ctx);
        try {
            // Device owners may read the serial number (with READ_PHONE_STATE).
            h.put("serial", Build.getSerial());
        } catch (SecurityException ignored) {
            // not device owner (work profile): no serial
        }
        // IMEIs of every SIM slot (device owners may read them; devices without a modem have none).
        try {
            android.telephony.TelephonyManager tm = ctx.getSystemService(android.telephony.TelephonyManager.class);
            if (tm != null) {
                JSONArray imeis = new JSONArray();
                int slots = Build.VERSION.SDK_INT >= 30 ? tm.getActiveModemCount() : tm.getPhoneCount();
                for (int slot = 0; slot < slots; slot++) {
                    String imei = tm.getImei(slot);
                    if (imei != null && !imei.isEmpty()) imeis.put(imei);
                }
                if (imeis.length() > 0) h.put("imeis", imeis);
            }
        } catch (SecurityException | UnsupportedOperationException ignored) {
            // not allowed here or no telephony
        }
        return h;
    }

    static JSONObject os() {
        JSONObject o = new JSONObject();
        o.put("platform", "android");
        o.put("hostname", Build.MODEL);
        o.put("version", "Android " + Build.VERSION.RELEASE);
        o.put("sdk", Build.VERSION.SDK_INT);
        o.put("security_patch", Build.VERSION.SECURITY_PATCH);
        o.put("build_id", Build.ID);
        o.put("fingerprint", Build.FINGERPRINT);
        return o;
    }

    @SuppressWarnings("deprecation")
    static JSONArray apps(Context ctx) {
        PackageManager pm = ctx.getPackageManager();
        List<PackageInfo> list = pm.getInstalledPackages(0);
        Collections.sort(list, (a, b) -> a.packageName.compareTo(b.packageName));
        JSONArray out = new JSONArray();
        net.yplo.mydm.agent.backend.InstallSource source = new net.yplo.mydm.agent.backend.InstallSource(ctx);
        AppIconFiles icons = new AppIconFiles(ctx);
        for (PackageInfo p : list) {
            ApplicationInfo ai = p.applicationInfo;
            boolean system = ai != null && (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
            boolean updated = ai != null && (ai.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;
            if (system && !updated && pm.getLaunchIntentForPackage(p.packageName) == null) continue; // plumbing
            JSONObject a = new JSONObject();
            a.put("app_key", p.packageName);
            a.put("name", ai == null ? p.packageName : String.valueOf(pm.getApplicationLabel(ai)));
            if (p.versionName != null) a.put("version", p.versionName);
            long code = Build.VERSION.SDK_INT >= 28 ? p.getLongVersionCode() : p.versionCode;
            a.put("version_code", code);
            // Contract §62; the picture follows when the server asks for it. Older servers ignore it.
            String icon = ai == null ? null : icons.of(ai, code);
            if (icon != null) a.put("icon", icon);
            a.put("source", system ? "os" : "user");
            // How it got here (docs/design/app-provenance-tracing.md, "Step 1"); older servers ignore it.
            net.yplo.mydm.core.AppControl.Origin origin = system ? null : source.of(p.packageName);
            if (origin != null) a.put("origin", origin.json());
            out.put(a);
        }
        icons.save();
        return out;
    }

    /** The inventory section of installed games (docs/design/games-inventory.md). */
    static final String GAMES = "games";
    private static final int MAX_GAMES = 2000;

    /** Whether this phone reports its games; its status screen says so. */
    public static boolean reportsGames(Context ctx) {
        return AgentStore.get(ctx).backendState().optBoolean("report_games", false)
                && !ManagementMode.BYOD.equals(ManagementMode.normalize(net.yplo.mydm.agent.backend.DpcBackend.currentMode(ctx)));
    }

    /**
     * Apps whose own manifest calls them games. {@code null}: not asked for. Turned off again, a
     * phone that had reported games says so once, which takes its list off the server.
     */
    static JSONObject games(Context ctx) {
        if (!reportsGames(ctx)) {
            JSONObject sent = AgentStore.get(ctx).backendState().optJSONObject("inventory_hashes");
            return sent != null && sent.has(GAMES) ? new JSONObject().put("off", true) : null;
        }
        PackageManager pm = ctx.getPackageManager();
        List<PackageInfo> list = pm.getInstalledPackages(0);
        Collections.sort(list, (a, b) -> a.packageName.compareTo(b.packageName));
        JSONArray out = new JSONArray();
        boolean truncated = false;
        for (PackageInfo p : list) {
            if (p.applicationInfo == null || !isGame(p.applicationInfo)) continue;
            if (out.length() == MAX_GAMES) {
                truncated = true;
                break;
            }
            String name = String.valueOf(pm.getApplicationLabel(p.applicationInfo)).trim();
            if (name.codePointCount(0, name.length()) > 200) name = name.substring(0, name.offsetByCodePoints(0, 200));
            JSONObject g = new JSONObject();
            g.put("launcher", "android");
            g.put("id", p.packageName);
            g.put("name", name.isEmpty() ? p.packageName : name);
            g.put("app_key", p.packageName);
            out.put(g);
        }
        JSONObject s = new JSONObject();
        s.put("launchers", new JSONArray().put(new JSONObject().put("id", "android").put("state", "read")));
        s.put("games", out);
        if (truncated) s.put("truncated", true);
        return s;
    }

    @SuppressWarnings("deprecation") // FLAG_IS_GAME is what older apps still set
    private static boolean isGame(ApplicationInfo ai) {
        return (Build.VERSION.SDK_INT >= 26 && ai.category == ApplicationInfo.CATEGORY_GAME)
                || (ai.flags & ApplicationInfo.FLAG_IS_GAME) != 0;
    }

    /** Security apps from the shared catalog, matched against the installed packages. */
    static JSONArray securityTools(JSONArray apps) {
        java.util.Map<String, String> pkgs = new java.util.HashMap<>();
        for (int i = 0; i < apps.length(); i++) {
            JSONObject a = apps.getJSONObject(i);
            pkgs.put(a.getString("app_key"), a.has("version") ? a.getString("version") : null);
        }
        return SecurityTools.fromPackages(pkgs);
    }

    static JSONObject security(Context ctx) {
        DevicePolicyManager dpm = ctx.getSystemService(DevicePolicyManager.class);
        JSONObject s = new JSONObject();
        s.put("device_owner", dpm.isDeviceOwnerApp(ctx.getPackageName()));
        s.put("profile_owner", dpm.isProfileOwnerApp(ctx.getPackageName()));
        int enc = dpm.getStorageEncryptionStatus();
        s.put("encryption", enc == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER ? "file_based"
                : enc == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ? "active"
                : enc == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY ? "default_key" : "inactive");
        s.put("keyguard_secure", ctx.getSystemService(KeyguardManager.class).isDeviceSecure());
        s.put("adb_enabled", Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.ADB_ENABLED, 0) == 1);
        s.put("developer_options", Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1);
        s.put("security_patch", Build.VERSION.SECURITY_PATCH);
        return s;
    }

    static JSONObject network() {
        JSONObject n = new JSONObject();
        JSONArray ifs = new JSONArray();
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (ni.isLoopback() || !ni.isUp()) continue;
                JSONObject i = new JSONObject();
                i.put("name", ni.getName());
                JSONArray addrs = new JSONArray();
                for (java.net.InetAddress a : Collections.list(ni.getInetAddresses())) {
                    String h = a.getHostAddress();
                    if (h != null) addrs.put(h.replaceAll("%.*$", ""));
                }
                i.put("addresses", addrs);
                ifs.put(i);
            }
        } catch (Exception ignored) {
            // no interfaces visible
        }
        n.put("interfaces", ifs);
        return n;
    }

    /**
     * Send the sections whose content changed since the last accepted report (plus everything once
     * a day, so a server that lost data recovers).
     */
    static void sendIfChanged(Context ctx, AgentStore store, SyncEngine.Http http, Instant now) throws Exception {
        JSONObject cfg = store.config();
        JSONObject sections = collect(ctx, cfg);
        JSONObject bs = store.backendState();
        JSONObject sent = bs.optJSONObject("inventory_hashes");
        if (sent == null) sent = new JSONObject();
        boolean full = now.getEpochSecond() - bs.optLong("inventory_full_at", 0) > 24 * 3600;
        JSONObject changed = new JSONObject();
        JSONObject hashes = new JSONObject();
        for (Iterator<String> it = sections.keys(); it.hasNext(); ) {
            String k = it.next();
            String h = B64.sha256Hex(Jcs.canonicalize(sections.get(k)));
            hashes.put(k, h);
            if (full || !h.equals(sent.optString(k))) changed.put(k, sections.get(k));
        }
        if (changed.length() == 0) return;
        JSONObject body = new JSONObject();
        body.put("observed_at", now.toString());
        body.put("sections", changed);
        SyncEngine.Response r = http.post("/device/v1/inventory", body);
        for (String newer : new String[]{GAMES, UsbAccess.SECTION, "downloads", Provenance.SECTION, SecurityTools.SECTION}) {
            // A server older than these sections refuses them: send the rest without, the newest
            // left out first (newer servers ignore unknown sections).
            if (r.status != 400 || !changed.has(newer) || changed.length() < 2) continue;
            changed.remove(newer);
            hashes.remove(newer);
            r = http.post("/device/v1/inventory", body);
        }
        if (r.status != 200) throw new java.io.IOException("inventory: HTTP " + r.status + " " + r.body);
        bs = store.backendState(); // re-read: apply() may have saved meanwhile
        bs.put("inventory_hashes", hashes);
        if (full) bs.put("inventory_full_at", now.getEpochSecond());
        store.saveBackendState(bs);
        if (http instanceof net.yplo.mydm.agent.net.HttpClient) {
            AppIconFiles.send(ctx, (net.yplo.mydm.agent.net.HttpClient) http, r.body);
        }
    }
}
