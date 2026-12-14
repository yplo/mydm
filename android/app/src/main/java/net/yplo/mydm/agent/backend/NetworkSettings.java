// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.Manifest;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.net.wifi.WifiConfiguration;
import android.net.wifi.WifiManager;
import android.os.Build;

import com.github.openjson.JSONObject;

import net.yplo.mydm.core.B64;
import net.yplo.mydm.core.Jcs;

import java.util.Base64;
import java.util.List;

/**
 * {@code android.wifi@1} (ONC NetworkConfiguration, as in AMAPI openNetworkConfiguration) and
 * {@code android.ca_certificate@1} in offline mode. The agent remembers, per setting GUID, the
 * network ID it created and a hash of the settings it applied (passphrases can't be read back),
 * so it can detect drift, update a changed network and remove networks a policy drops.
 */
@SuppressWarnings("deprecation") // WifiConfiguration: still the device-owner API for saved networks
final class NetworkSettings {
    private final Context ctx;
    private final DevicePolicyManager dpm;
    private final ComponentName admin;
    private final WifiManager wifi;

    NetworkSettings(Context ctx, DevicePolicyManager dpm, ComponentName admin) {
        this.ctx = ctx;
        this.dpm = dpm;
        this.admin = admin;
        this.wifi = ctx.getSystemService(WifiManager.class);
    }

    private void ensureLocationPermission() {
        // getConfiguredNetworks needs fine location on Android 10+; a device owner grants it to itself.
        // A work profile on a personal phone may not grant itself location: then the list below
        // may come back empty, and the held record is trusted instead.
        if (Build.VERSION.SDK_INT >= 29) {
            try {
                dpm.setPermissionGrantState(admin, ctx.getPackageName(), Manifest.permission.ACCESS_FINE_LOCATION,
                        DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED);
            } catch (RuntimeException e) {
                // not allowed for this owner
            }
        }
    }

    static String quoted(String s) {
        return "\"" + s + "\"";
    }

    /** Apply one Wi-Fi setting. {@code state} maps GUID → {net_id, hash}. */
    PolicyBackend.Result wifi(JSONObject v, JSONObject state) {
        String guid = v.getString("GUID");
        JSONObject w = v.getJSONObject("WiFi");
        String ssid = w.getString("SSID");
        String security = w.optString("Security", "None");
        if ("WPA-EAP".equals(security)) {
            return new PolicyBackend.Result("unsupported", "WPA-Enterprise needs client certificates (phase 3)");
        }
        if ("WEP-PSK".equals(security)) {
            return new PolicyBackend.Result("unsupported", "WEP is not supported");
        }
        ensureLocationPermission();
        String hash = B64.sha256Hex(Jcs.canonicalize(v));
        JSONObject held = state.optJSONObject(guid);
        List<WifiConfiguration> configured = wifi.getConfiguredNetworks();
        boolean unseen = configured == null || configured.isEmpty();
        if (held != null && hash.equals(held.optString("hash"))
                && (unseen || present(configured, held.optInt("net_id", -1), ssid))) {
            return PolicyBackend.Result.of("compliant");
        }
        if (held != null) wifi.removeNetwork(held.optInt("net_id", -1));
        WifiConfiguration c = new WifiConfiguration();
        c.SSID = quoted(ssid);
        c.hiddenSSID = w.optBoolean("HiddenSSID", false);
        switch (security) {
            case "WPA-PSK":
                c.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.WPA_PSK);
                c.preSharedKey = quoted(w.getString("Passphrase"));
                break;
            case "WPA3-PSK":
                if (Build.VERSION.SDK_INT < 30) return new PolicyBackend.Result("unsupported", "WPA3 needs Android 11");
                c.setSecurityParams(WifiConfiguration.SECURITY_TYPE_SAE);
                c.preSharedKey = quoted(w.getString("Passphrase"));
                break;
            default:
                c.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.NONE);
        }
        int id = wifi.addNetwork(c);
        if (id < 0) return new PolicyBackend.Result("failed", "the system refused the network");
        if (w.optBoolean("AutoConnect", true)) wifi.enableNetwork(id, false);
        JSONObject rec = new JSONObject();
        rec.put("net_id", id);
        rec.put("hash", hash);
        rec.put("ssid", ssid);
        state.put(guid, rec);
        return PolicyBackend.Result.of("applied");
    }

    private static boolean present(List<WifiConfiguration> list, int id, String ssid) {
        if (list == null) return false;
        for (WifiConfiguration c : list) if (c.networkId == id && quoted(ssid).equals(c.SSID)) return true;
        return false;
    }

    /** Remove networks the agent added for GUIDs no policy mentions any more. */
    void removeWifiExcept(JSONObject state, java.util.Set<String> keep) {
        for (java.util.Iterator<String> it = state.keys(); it.hasNext(); ) {
            String guid = it.next();
            if (keep.contains(guid)) continue;
            JSONObject rec = state.optJSONObject(guid);
            if (rec != null) wifi.removeNetwork(rec.optInt("net_id", -1));
            it.remove();
        }
    }

    /** Install a CA certificate; {@code state} maps GUID → the DER (base64) the agent installed. */
    PolicyBackend.Result caCert(JSONObject v, JSONObject state) {
        byte[] der;
        try {
            der = Base64.getMimeDecoder().decode(v.getString("X509"));
        } catch (IllegalArgumentException e) {
            return new PolicyBackend.Result("failed", "X509 is not base64");
        }
        String guid = v.getString("GUID");
        String old = state.optString(guid, null);
        String mine = Base64.getEncoder().encodeToString(der);
        if (old != null && !old.equals(mine)) {
            // Same GUID, new certificate (CA rotation): drop the one the agent installed before.
            dpm.uninstallCaCert(admin, Base64.getDecoder().decode(old));
        }
        if (dpm.hasCaCertInstalled(admin, der)) {
            state.put(guid, mine);
            return PolicyBackend.Result.of("compliant");
        }
        if (!dpm.installCaCert(admin, der)) return new PolicyBackend.Result("failed", "the system refused the certificate");
        state.put(guid, mine);
        return PolicyBackend.Result.of("applied");
    }

    /** Uninstall CA certificates the agent installed for GUIDs no policy mentions any more. */
    void removeCertsExcept(JSONObject state, java.util.Set<String> keep) {
        for (java.util.Iterator<String> it = state.keys(); it.hasNext(); ) {
            String guid = it.next();
            if (keep.contains(guid)) continue;
            String b64 = state.optString(guid, null);
            if (b64 != null) {
                try {
                    dpm.uninstallCaCert(admin, Base64.getDecoder().decode(b64));
                } catch (RuntimeException ignored) {
                    // already gone
                }
            }
            it.remove();
        }
    }
}
