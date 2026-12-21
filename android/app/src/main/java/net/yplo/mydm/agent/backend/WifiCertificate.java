// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.annotation.TargetApi;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.os.Build;
import android.security.AttestedKeyPair;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.net.DeviceIdentity;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.Backoff;
import net.yplo.mydm.core.EnterpriseWifi;
import net.yplo.mydm.core.SyncEngine;

import java.io.IOException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * The phone's network certificate for company Wi-Fi with EAP-TLS (docs/contracts/v1.md §54).
 * Android 12 and later: the key is made inside the system's key store and only Wi-Fi may use it.
 * Before that Android can't do so, and the agent makes the key itself, hands it to the Wi-Fi
 * settings and keeps no copy: a network that has to be written again then needs a new certificate.
 *
 * <p>What is held goes in the backend state: {@code alias}, {@code sha256}, {@code issuer_sha256},
 * {@code not_before}, {@code not_after}, when the server was last asked and the waits after failures.
 */
final class WifiCertificate {
    static final String STATE = "wifi_certificate";
    private static final String[] ALIASES = {"mydm-wifi-1", "mydm-wifi-2"};
    /** How often the phone looks whether the server still counts on this certificate. */
    private static final long CHECK_MS = 3600_000L;

    /** The system makes and keeps the key. */
    static final boolean SYSTEM_KEY = Build.VERSION.SDK_INT >= 31;

    private final DevicePolicyManager dpm;
    private final ComponentName admin;
    private final HttpClient http;
    private final JSONObject held;

    /** Below Android 12, only in the round that got the certificate. */
    PrivateKey key;
    X509Certificate[] chain;

    WifiCertificate(DevicePolicyManager dpm, ComponentName admin, HttpClient http, JSONObject held) {
        this.dpm = dpm;
        this.admin = admin;
        this.http = http;
        this.held = held;
    }

    String alias() {
        return held.optString("alias", null);
    }

    String sha256() {
        return held.optString("sha256", "");
    }

    /**
     * Make sure a certificate is there, and a new one when it is time. {@code write}: a network
     * has to be written this round, for which the key is needed. Returns null when the networks can
     * go ahead, otherwise what to report for them.
     */
    PolicyBackend.Result ensure(boolean write) {
        long now = HttpClient.nowMs();
        boolean lost = EnterpriseWifi.usable(held, now) && (SYSTEM_KEY ? !hasKey(alias()) : write);
        boolean wait = now < held.optLong("retry_at") && held.optLong("retry_at") - now <= Backoff.MAX_RETRY_AFTER_SECS * 1000;
        if (http != null && !wait) {
            try {
                JSONObject status = null;
                // A clock that was set back must not stop the checks.
                if (!lost && Math.abs(now - held.optLong("checked_at")) >= CHECK_MS) status = status(now);
                if (lost || EnterpriseWifi.due(held, status, now)) {
                    request();
                    lost = false;
                }
                held.remove("failures");
                held.remove("retry_at");
                held.remove("problem");
            } catch (Exception e) {
                failed(e, now);
            }
        }
        // A renewal that fails leaves the networks on the certificate they have.
        if (!lost && EnterpriseWifi.usable(held, HttpClient.nowMs())) return null;
        String why = held.optString("problem", "");
        return new PolicyBackend.Result(held.optBoolean("refused") ? "failed" : "pending",
                "waits for its certificate" + (why.isEmpty() ? "" : ": " + why));
    }

    private void failed(Exception e, long now) {
        int n = held.optInt("failures") + 1;
        long secs = Backoff.delay(60, 6 * 3600, n, Math.random());
        if (e instanceof SyncEngine.Busy) secs = Backoff.afterBusy(((SyncEngine.Busy) e).retryAfterSecs, secs, Math.random());
        held.put("failures", n);
        held.put("retry_at", now + secs * 1000);
        held.put("refused", e instanceof Refused);
        held.put("problem", e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
    }

    /** The server said no, with its reason. */
    private static final class Refused extends IOException {
        Refused(String message) {
            super(message);
        }
    }

    private static JSONObject read(SyncEngine.Response r) throws IOException {
        if (r.status == 200) return new JSONObject(r.body);
        SyncEngine.Busy busy = SyncEngine.Busy.of(r);
        if (busy != null) throw busy;
        if (r.status == 404) throw new IOException("the server doesn't issue network certificates");
        String message = "HTTP " + r.status;
        try {
            message = new JSONObject(r.body).getJSONObject("error").getString("message");
        } catch (RuntimeException ignored) {
            // no reason given
        }
        if (r.status >= 400 && r.status < 500 && r.status != 429) throw new Refused(message);
        throw new IOException(message);
    }

    private JSONObject status(long now) throws IOException {
        if (!held.has("sha256")) return null;
        JSONObject s = read(http.get("/device/v1/network-certificate", null));
        held.put("checked_at", now);
        return s;
    }

    /** A new key and its certificate; what is held stays until the new one is complete. */
    private void request() throws Exception {
        String next = ALIASES[0].equals(alias()) ? ALIASES[1] : ALIASES[0];
        KeyPair pair = SYSTEM_KEY ? systemKey(next) : ownKey();
        try {
            JSONObject req = new JSONObject().put("csr", DeviceIdentity.csrPem(pair.getPublic(), pair.getPrivate()));
            JSONObject a = read(http.post("/device/v1/network-certificate", req));
            JSONArray pems = a.getJSONArray("certificate_chain");
            List<String> list = new ArrayList<>();
            for (int i = 0; i < pems.length(); i++) list.add(pems.getString(i));
            List<X509Certificate> certs = DeviceIdentity.parsePems(list);
            if (certs.isEmpty() || !java.util.Arrays.equals(certs.get(0).getPublicKey().getEncoded(), pair.getPublic().getEncoded())) {
                throw new IOException("the certificate is for another key");
            }
            if (SYSTEM_KEY) {
                install(next, new ArrayList<>(certs));
            } else {
                key = pair.getPrivate();
                chain = certs.toArray(new X509Certificate[0]);
            }
            held.put("alias", next);
            held.put("sha256", a.getString("sha256"));
            held.put("issuer_sha256", a.getString("issuer_sha256"));
            held.put("not_before", Instant.parse(a.getString("not_before")).getEpochSecond());
            held.put("not_after", Instant.parse(a.getString("not_after")).getEpochSecond());
            held.put("checked_at", HttpClient.nowMs());
        } catch (Exception e) {
            if (SYSTEM_KEY) dpm.removeKeyPair(admin, next);
            throw e;
        }
    }

    private static ECGenParameterSpec curve() {
        return new ECGenParameterSpec("secp256r1");
    }

    private static KeyPair ownKey() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(curve());
        return g.generateKeyPair();
    }

    @TargetApi(31)
    private KeyPair systemKey(String alias) throws IOException {
        AttestedKeyPair pair = dpm.generateKeyPair(admin, KeyProperties.KEY_ALGORITHM_EC,
                new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(curve())
                        .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA384, KeyProperties.DIGEST_SHA512)
                        .build(), 0);
        if (pair == null) throw new IOException("the system could not make a key");
        return pair.getKeyPair();
    }

    @TargetApi(31)
    private void install(String alias, List<Certificate> certs) throws IOException {
        // Not selectable: no app can ask the person for this key.
        if (!dpm.setKeyPairCertificate(admin, alias, certs, false)) throw new IOException("the system refused the certificate");
        if (!dpm.grantKeyPairToWifiAuth(alias)) throw new IOException("the system does not let Wi-Fi use the key");
    }

    private boolean hasKey(String alias) {
        return SYSTEM_KEY && alias != null && dpm.hasKeyPair(alias);
    }

    /** Remove the keys no saved network uses; without any such network, forget the certificate too. */
    void cleanUp(boolean wanted, Set<String> inUse) {
        for (String a : ALIASES) {
            if (inUse.contains(a) || (wanted && a.equals(alias()))) continue;
            if (hasKey(a)) dpm.removeKeyPair(admin, a);
        }
        if (!wanted) for (String k : new ArrayList<>(held.keySet())) held.remove(k);
    }
}
