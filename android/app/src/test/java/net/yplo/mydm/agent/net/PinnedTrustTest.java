// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.net;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import net.yplo.mydm.core.B64;

import org.junit.After;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Revoked CA certificates of the signed list of roots (docs/contracts/v1.md §50.6). */
public class PinnedTrustTest {
    /** A self-signed P-256 test certificate, valid until 2126. */
    private static final String PEM = "-----BEGIN CERTIFICATE-----\n"
            + "MIIBiTCCAS+gAwIBAgIUMRG8rs0/QioITgkRqqFSKdwWL6kwCgYIKoZIzj0EAwIw\n"
            + "GTEXMBUGA1UEAwwOTXlETSB0ZXN0IHJvb3QwIBcNMjYxMjE2MTA1MDUzWhgPMjEy\n"
            + "NjExMjIxMDUwNTNaMBkxFzAVBgNVBAMMDk15RE0gdGVzdCByb290MFkwEwYHKoZI\n"
            + "zj0CAQYIKoZIzj0DAQcDQgAEr7v0p2KKeGwOhSZHl6TW4pHBndXLmiVI09N/GY9A\n"
            + "82D2hPl7ra5+HilkAbTTEIpU8TuRw8QR95pnRSBN22nfyKNTMFEwHQYDVR0OBBYE\n"
            + "FK2K1PQ++CeIMnW9i+9WTzVR5uEzMB8GA1UdIwQYMBaAFK2K1PQ++CeIMnW9i+9W\n"
            + "TzVR5uEzMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAJUPS4Cj\n"
            + "fuLvDGqWC3joPwGWqjk5uvRTgW/OFOmk2IpDAiAiZFvPq3kP5IiV0BIGtCu3URyj\n"
            + "voAv0kyuW1RmdFUEVw==\n"
            + "-----END CERTIFICATE-----\n";
    /** SHA-256 of its SubjectPublicKeyInfo, by openssl (the server's mdm_pki::spki_sha256). */
    private static final String SPKI_SHA256 = "2fdcd24cba65b119b8fd3c3240ca0d015c3cc170fdc13f2e5b4f1909efdef80c";
    private static final String NONE = "0000000000000000000000000000000000000000000000000000000000000000";
    private static final List<String> NOTHING = Collections.emptyList();

    @After
    public void clear() {
        HttpClient.setRevoked(NOTHING, NOTHING);
    }

    private static X509Certificate cert(byte[] der) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
    }

    private static X509Certificate original() throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(PEM.getBytes(StandardCharsets.US_ASCII)));
    }

    private static void refused(HttpClient.PinnedTrust trust, X509Certificate c) {
        try {
            trust.checkServerTrusted(new X509Certificate[]{c}, "ECDHE_ECDSA");
            fail("a revoked certificate was accepted");
        } catch (CertificateException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("revoked"));
        }
    }

    @Test
    public void aRevokedCertificateInTheChainIsRefused() throws Exception {
        X509Certificate c = original();
        String sha = B64.sha256Hex(c.getEncoded());
        HttpClient.PinnedTrust trust = new HttpClient.PinnedTrust(sha, false);
        X509Certificate[] chain = {c};

        trust.checkServerTrusted(chain, "ECDHE_ECDSA");
        HttpClient.setRevoked(Collections.singletonList(NONE), Collections.singletonList(NONE));
        trust.checkServerTrusted(chain, "ECDHE_ECDSA");

        HttpClient.setRevoked(Collections.singletonList(sha.toUpperCase(java.util.Locale.ROOT)), NOTHING);
        refused(trust, c);
        HttpClient.setRevoked(NOTHING, Collections.singletonList(SPKI_SHA256.toUpperCase(java.util.Locale.ROOT)));
        refused(trust, c);
    }

    /**
     * Whoever holds the leaked key can re-sign the certificate: (r, n - s) is as valid as (r, s)
     * and gives a certificate with another hash. Its key is the same, and so is refused.
     */
    @Test
    public void aReSignedCopyOfARevokedCertificateIsRefused() throws Exception {
        X509Certificate c = original();
        X509Certificate twin = cert(twin(c.getEncoded()));
        String sha = B64.sha256Hex(c.getEncoded()), twinSha = B64.sha256Hex(twin.getEncoded());
        assertNotEquals(sha, twinSha);
        twin.verify(c.getPublicKey()); // a valid signature by the same key
        assertEquals(SPKI_SHA256, B64.sha256Hex(twin.getPublicKey().getEncoded()));

        HttpClient.PinnedTrust trust = new HttpClient.PinnedTrust(twinSha, false);
        trust.checkServerTrusted(new X509Certificate[]{twin}, "ECDHE_ECDSA");
        // The certificate's hash alone misses the copy; with its key's hash it is refused.
        HttpClient.setRevoked(Collections.singletonList(sha), NOTHING);
        trust.checkServerTrusted(new X509Certificate[]{twin}, "ECDHE_ECDSA");
        HttpClient.setRevoked(Collections.singletonList(sha), Collections.singletonList(SPKI_SHA256));
        refused(trust, twin);
    }

    /** P-256's group order. */
    private static final BigInteger N = new BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16);

    /** The certificate with its ECDSA P-256 signature (r, s) rewritten as (r, n - s). */
    static byte[] twin(byte[] der) {
        int[] cert = tlv(der, 0);
        int[] tbs = tlv(der, cert[1]);
        int[] alg = tlv(der, tbs[2]);
        int[] bits = tlv(der, alg[2]);
        int[] seq = tlv(der, bits[1] + 1); // after the unused-bits byte
        int[] r = tlv(der, seq[1]);
        int[] s = tlv(der, r[2]);
        BigInteger s2 = N.subtract(new BigInteger(1, Arrays.copyOfRange(der, s[1], s[2])));
        byte[] sig = cat(new byte[]{0}, enc(0x30, cat(Arrays.copyOfRange(der, r[0], r[2]), enc(0x02, s2.toByteArray()))));
        return enc(0x30, cat(Arrays.copyOfRange(der, cert[1], alg[2]), enc(0x03, sig)));
    }

    /** {start, content start, end} of the TLV at {@code at}. */
    private static int[] tlv(byte[] d, int at) {
        int len = d[at + 1] & 0xff, head = 2;
        if (len >= 0x80) {
            int k = len & 0x7f;
            len = 0;
            for (int i = 0; i < k; i++) len = (len << 8) | (d[at + 2 + i] & 0xff);
            head = 2 + k;
        }
        return new int[]{at, at + head, at + head + len};
    }

    private static byte[] enc(int tag, byte[] v) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(tag);
        if (v.length < 0x80) {
            o.write(v.length);
        } else if (v.length < 0x100) {
            o.write(0x81);
            o.write(v.length);
        } else {
            o.write(0x82);
            o.write(v.length >> 8);
            o.write(v.length & 0xff);
        }
        o.write(v, 0, v.length);
        return o.toByteArray();
    }

    private static byte[] cat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}