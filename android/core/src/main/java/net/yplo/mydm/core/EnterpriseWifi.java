// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * Company Wi-Fi (docs/contracts/v1.md §54): the {@code EAP} block of an enterprise network in
 * {@code android.wifi@1}, and when the phone asks for a new network certificate. The server's side
 * of the same rules: {@code mdm_core::network_access}.
 */
public final class EnterpriseWifi {
    /** {@code EAP-TLS}, {@code PEAP} or {@code EAP-TTLS}. */
    public final String outer;
    /** {@code MSCHAPv2} or {@code PAP}; null with a certificate. */
    public final String inner;
    public final String identity;
    public final String password;
    public final String anonymousIdentity;
    /** The RADIUS server's CA certificates (DER), never empty. */
    public final List<byte[]> serverCas;
    /** The RADIUS server's name, never empty. */
    public final String serverName;

    private EnterpriseWifi(JSONObject eap) {
        outer = text(eap, "Outer");
        if (!"EAP-TLS".equals(outer) && !"PEAP".equals(outer) && !"EAP-TTLS".equals(outer)) {
            throw new IllegalArgumentException("unknown EAP method " + outer);
        }
        serverName = text(eap, "DomainSuffixMatch");
        serverCas = new ArrayList<>();
        JSONArray cas = eap.optJSONArray("ServerCAPEMs");
        for (int i = 0; cas != null && i < cas.length(); i++) {
            serverCas.add(Base64.getMimeDecoder().decode(cas.getString(i)));
        }
        // Without both, any access point with the same name could pose as the company's.
        if (serverCas.isEmpty()) throw new IllegalArgumentException("the RADIUS server's CA is missing");
        if (serverName.isEmpty()) throw new IllegalArgumentException("the RADIUS server's name is missing");
        anonymousIdentity = text(eap, "AnonymousIdentity");
        if (certificate()) {
            inner = identity = password = null;
            return;
        }
        inner = eap.optString("Inner", "MSCHAPv2");
        if (!"MSCHAPv2".equals(inner) && !("PAP".equals(inner) && "EAP-TTLS".equals(outer))) {
            throw new IllegalArgumentException(outer + " does not work with " + inner);
        }
        identity = text(eap, "Identity");
        password = eap.optString("Password", "");
        if (identity.isEmpty() || password.isEmpty()) {
            throw new IllegalArgumentException(outer + " needs a user name and a password");
        }
    }

    private static String text(JSONObject o, String key) {
        return o.optString(key, "").trim();
    }

    /** The sign-in of an enterprise network ({@code WiFi} block); what it lacks as the exception's message. */
    public static EnterpriseWifi of(JSONObject wifi) {
        JSONObject eap = wifi.optJSONObject("EAP");
        if (eap == null) throw new IllegalArgumentException("the sign-in (EAP) is missing");
        return new EnterpriseWifi(eap);
    }

    /** Whether the phone signs in with a certificate MyDM issues. */
    public boolean certificate() {
        return "EAP-TLS".equals(outer);
    }

    /** {@link #certificate()} of a whole {@code android.wifi@1} value. */
    public static boolean needsCertificate(JSONObject value) {
        JSONObject w = value.optJSONObject("WiFi");
        JSONObject eap = w == null ? null : w.optJSONObject("EAP");
        return eap != null && "WPA-EAP".equals(w.optString("Security")) && "EAP-TLS".equals(text(eap, "Outer"));
    }

    /** Whether the held certificate ({@code sha256}, {@code not_after} in seconds) still works. */
    public static boolean usable(JSONObject held, long nowMs) {
        return held != null && held.has("sha256") && nowMs / 1000 < held.optLong("not_after");
    }

    /**
     * Whether to ask for a new certificate: none held, 70 % of its life gone, or the server says
     * another CA issues now or no longer counts this one as the phone's ({@code status}: the answer
     * of {@code GET /device/v1/network-certificate}, null when it wasn't asked).
     */
    public static boolean due(JSONObject held, JSONObject status, long nowMs) {
        if (!usable(held, nowMs)) return true;
        long from = held.optLong("not_before"), to = held.optLong("not_after");
        if (nowMs / 1000 >= from + (to - from) * 7 / 10) return true;
        if (status == null) return false;
        String issuer = status.isNull("issuer_sha256") ? null : status.optString("issuer_sha256");
        // No CA at the moment: nothing new to be had, and the held one may still be good.
        if (issuer == null) return false;
        return !issuer.equals(held.optString("issuer_sha256"))
                || status.isNull("certificate_sha256")
                || !status.optString("certificate_sha256").equals(held.optString("sha256"));
    }
}
