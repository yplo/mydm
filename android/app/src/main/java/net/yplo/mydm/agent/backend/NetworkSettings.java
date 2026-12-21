// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.Manifest;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.net.wifi.WifiConfiguration;
import android.net.wifi.WifiEnterpriseConfig;
import android.net.wifi.WifiManager;
import android.os.Build;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.B64;
import net.yplo.mydm.core.EnterpriseWifi;
import net.yplo.mydm.core.Jcs;

import java.io.ByteArrayInputStream;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * {@code android.wifi@1} (ONC NetworkConfiguration, as in AMAPI openNetworkConfiguration) and
 * {@code android.ca_certificate@1} in offline mode. The agent remembers, per setting GUID, the
 * network ID it created and a hash of the settings it applied (passphrases can't be read back),
 * so it can detect drift, update a changed network and remove networks a policy drops. Enterprise
 * networks that sign in with a certificate (contract §54) get it from {@link WifiCertificate}.
 */
@SuppressWarnings("deprecation") // WifiConfiguration: still the device-owner API for saved networks
final class NetworkSettings {
    private final Context ctx;
    private final DevicePolicyManager dpm;
    private final ComponentName admin;
    private final WifiManager wifi;
    private WifiCertificate certificate;
    /** Why networks with a certificate wait this round; null: they can go ahead. */
    private PolicyBackend.Result waits;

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

    /**
     * Before the networks of a round: make sure the certificate for those that need one
     * ({@code values}) is there. {@code held}: what {@link WifiCertificate} remembers.
     */
    void prepare(List<JSONObject> values, JSONObject state, JSONObject held, HttpClient http) {
        certificate = new WifiCertificate(dpm, admin, http, held);
        waits = null;
        if (values.isEmpty()) return;
        ensureLocationPermission();
        boolean write = false;
        for (JSONObject v : values) write |= !upToDate(v, state, hash(v, true));
        waits = certificate.ensure(write);
    }

    /** After the networks of a round: remove keys nothing uses any more. */
    void finish(boolean wanted, JSONObject state) {
        if (certificate == null) return;
        Set<String> inUse = new HashSet<>();
        for (java.util.Iterator<String> it = state.keys(); it.hasNext(); ) {
            JSONObject rec = state.optJSONObject(it.next());
            if (rec != null && rec.has("alias")) inUse.add(rec.getString("alias"));
        }
        certificate.cleanUp(wanted, inUse);
    }

    /** What a saved network was made from, with the certificate it signs in with. */
    private String hash(JSONObject v, boolean withCertificate) {
        byte[] canonical = Jcs.canonicalize(v);
        if (!withCertificate) return B64.sha256Hex(canonical);
        return B64.sha256Hex((B64.sha256Hex(canonical) + certificate.sha256()).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
    }

    private boolean upToDate(JSONObject v, JSONObject state, String hash) {
        JSONObject held = state.optJSONObject(v.getString("GUID"));
        if (held == null || !hash.equals(held.optString("hash"))) return false;
        List<WifiConfiguration> configured = wifi.getConfiguredNetworks();
        // The list may stay empty on a personal phone: the record is trusted then.
        return configured == null || configured.isEmpty()
                || present(configured, held.optInt("net_id", -1), v.getJSONObject("WiFi").getString("SSID"));
    }

    private WifiEnterpriseConfig enterprise(EnterpriseWifi e) throws CertificateException {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate[] cas = new X509Certificate[e.serverCas.size()];
        for (int i = 0; i < cas.length; i++) cas[i] = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(e.serverCas.get(i)));
        WifiEnterpriseConfig c = new WifiEnterpriseConfig();
        c.setCaCertificates(cas);
        c.setDomainSuffixMatch(e.serverName);
        if (!e.anonymousIdentity.isEmpty()) c.setAnonymousIdentity(e.anonymousIdentity);
        if (e.certificate()) {
            c.setEapMethod(WifiEnterpriseConfig.Eap.TLS);
            c.setIdentity(AgentStore.get(ctx).config().optString("device_id"));
            if (Build.VERSION.SDK_INT >= 31) c.setClientKeyPairAlias(certificate.alias());
            else c.setClientKeyEntryWithCertificateChain(certificate.key, certificate.chain);
        } else {
            c.setEapMethod("PEAP".equals(e.outer) ? WifiEnterpriseConfig.Eap.PEAP : WifiEnterpriseConfig.Eap.TTLS);
            c.setPhase2Method("PAP".equals(e.inner) ? WifiEnterpriseConfig.Phase2.PAP : WifiEnterpriseConfig.Phase2.MSCHAPV2);
            c.setIdentity(e.identity);
            c.setPassword(e.password);
        }
        return c;
    }

    /** Apply one Wi-Fi setting. {@code state} maps GUID → {net_id, hash}. */
    PolicyBackend.Result wifi(JSONObject v, JSONObject state) {
        String guid = v.getString("GUID");
        JSONObject w = v.getJSONObject("WiFi");
        String ssid = w.getString("SSID");
        String security = w.optString("Security", "None");
        EnterpriseWifi eap = null;
        if ("WPA-EAP".equals(security)) {
            try {
                eap = EnterpriseWifi.of(w);
            } catch (IllegalArgumentException e) {
                return new PolicyBackend.Result("failed", e.getMessage());
            }
            // The network that is already there stays as it is.
            if (eap.certificate() && waits != null) return waits;
        }
        if ("WEP-PSK".equals(security)) {
            return new PolicyBackend.Result("unsupported", "WEP is not supported");
        }
        ensureLocationPermission();
        boolean withCertificate = eap != null && eap.certificate();
        String hash = hash(v, withCertificate);
        JSONObject held = state.optJSONObject(guid);
        if (upToDate(v, state, hash)) return PolicyBackend.Result.of("compliant");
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
            case "WPA-EAP":
                c.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.WPA_EAP);
                c.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.IEEE8021X);
                try {
                    c.enterpriseConfig = enterprise(eap);
                } catch (CertificateException e) {
                    return new PolicyBackend.Result("failed", "the RADIUS server's CA is not a certificate");
                }
                break;
            default:
                c.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.NONE);
        }
        // Only now, so a setting that can't be applied leaves the network that works.
        if (held != null) wifi.removeNetwork(held.optInt("net_id", -1));
        int id = wifi.addNetwork(c);
        if (id < 0) return new PolicyBackend.Result("failed", "the system refused the network");
        if (w.optBoolean("AutoConnect", true)) wifi.enableNetwork(id, false);
        JSONObject rec = new JSONObject();
        rec.put("net_id", id);
        rec.put("hash", hash);
        rec.put("ssid", ssid);
        if (withCertificate) rec.put("alias", certificate.alias());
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
