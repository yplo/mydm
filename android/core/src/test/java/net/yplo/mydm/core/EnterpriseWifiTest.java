// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.junit.Test;

/** Company Wi-Fi (contract §54): what a network must say, and when a new certificate is due. */
public class EnterpriseWifiTest {
    private static final long DAY = 86_400L;
    private static final long T0 = 1_765_000_000L;

    private static JSONObject eap(String outer) {
        return new JSONObject().put("Outer", outer).put("DomainSuffixMatch", "radius.example.org")
                .put("ServerCAPEMs", new JSONArray().put("AQID\nBA=="));
    }

    private static JSONObject wifi(JSONObject eap) {
        return new JSONObject().put("SSID", "Office").put("Security", "WPA-EAP").put("EAP", eap);
    }

    private static void refused(JSONObject wifi) {
        assertThrows(IllegalArgumentException.class, () -> EnterpriseWifi.of(wifi));
    }

    @Test
    public void readsBothWaysToSignIn() {
        EnterpriseWifi tls = EnterpriseWifi.of(wifi(eap("EAP-TLS")));
        assertTrue(tls.certificate());
        assertArrayEquals(new byte[]{1, 2, 3, 4}, tls.serverCas.get(0));
        EnterpriseWifi peap = EnterpriseWifi.of(wifi(eap("PEAP").put("Identity", " alice ").put("Password", "pw ")));
        assertFalse(peap.certificate());
        assertEquals("alice", peap.identity);
        assertEquals("a password is taken as it is", "pw ", peap.password);
        assertEquals("MSCHAPv2", peap.inner);
    }

    @Test
    public void refusesWhatCouldTrustAnyServer() {
        refused(new JSONObject().put("SSID", "Office").put("Security", "WPA-EAP"));
        refused(wifi(eap("LEAP")));
        JSONObject noCa = eap("EAP-TLS");
        noCa.remove("ServerCAPEMs");
        refused(wifi(noCa));
        JSONObject noName = eap("EAP-TLS");
        noName.remove("DomainSuffixMatch");
        refused(wifi(noName));
        refused(wifi(eap("PEAP")));
        JSONObject pap = eap("PEAP").put("Identity", "a").put("Password", "b").put("Inner", "PAP");
        refused(wifi(pap));
        assertEquals("PAP", EnterpriseWifi.of(wifi(new JSONObject(pap.toString()).put("Outer", "EAP-TTLS"))).inner);
    }

    @Test
    public void knowsWhichNetworksNeedACertificate() {
        assertTrue(EnterpriseWifi.needsCertificate(new JSONObject().put("WiFi", wifi(eap("EAP-TLS")))));
        assertFalse(EnterpriseWifi.needsCertificate(new JSONObject().put("WiFi", wifi(eap("PEAP")))));
        assertFalse(EnterpriseWifi.needsCertificate(new JSONObject().put("WiFi", wifi(eap("EAP-TLS")).put("Security", "WPA-PSK"))));
        assertFalse(EnterpriseWifi.needsCertificate(new JSONObject()));
    }

    private static JSONObject status(String issuer, String cert) {
        return new JSONObject().put("issuer_sha256", issuer == null ? JSONObject.NULL : issuer)
                .put("certificate_sha256", cert == null ? JSONObject.NULL : cert);
    }

    @Test
    public void asksForANewCertificateInTime() {
        JSONObject held = new JSONObject().put("sha256", "c1").put("issuer_sha256", "ca1")
                .put("not_before", T0).put("not_after", T0 + 100 * DAY);
        long early = (T0 + 10 * DAY) * 1000;
        assertTrue(EnterpriseWifi.due(null, null, early));
        assertTrue(EnterpriseWifi.due(new JSONObject(), null, early));
        assertFalse(EnterpriseWifi.due(held, null, early));
        assertFalse(EnterpriseWifi.due(held, null, (T0 + 70 * DAY) * 1000 - 1));
        assertTrue(EnterpriseWifi.due(held, null, (T0 + 70 * DAY) * 1000));
        // What the server says.
        assertFalse(EnterpriseWifi.due(held, status("ca1", "c1"), early));
        assertTrue("another CA issues now", EnterpriseWifi.due(held, status("ca2", "c1"), early));
        assertTrue("revoked", EnterpriseWifi.due(held, status("ca1", null), early));
        assertTrue("not the phone's", EnterpriseWifi.due(held, status("ca1", "c0"), early));
        assertFalse("no CA: nothing to be had", EnterpriseWifi.due(held, status(null, null), early));
        // Usable until it ends, also while a new one can't be had.
        assertTrue(EnterpriseWifi.usable(held, (T0 + 99 * DAY) * 1000));
        assertFalse(EnterpriseWifi.usable(held, (T0 + 100 * DAY) * 1000));
    }
}
