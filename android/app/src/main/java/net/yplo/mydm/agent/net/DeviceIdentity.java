// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.net;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import javax.net.ssl.KeyManager;

/**
 * The device identity key and certificate (ARCHITECTURE.md §7.2, §8.3: "device identity key ... in
 * Android Keystore (hardware-backed where available)"). The P-256 key is created in the Keystore and
 * never leaves it; the agent sends a PKCS#10 request at enrollment and renewal, stores the issued
 * chain on the same Keystore entry, and presents it as its TLS client certificate.
 */
public final class DeviceIdentity {
    public static final String ALIAS = "mdm-device-identity";
    /**
     * Renewal makes the new key under the other alias and switches only once the server has issued
     * its certificate, so a failed renewal never leaves the device without a working identity.
     */
    public static final String ALIAS_2 = ALIAS + "-2";

    private DeviceIdentity() {}

    private static KeyStore keystore() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks;
    }

    /** A fresh key pair (replacing any old one) and its CSR as PEM. */
    public static String newKeyAndCsr(String alias) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        g.initialize(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                // TLS client auth signs pre-hashed data (Conscrypt uses NONEwithECDSA), so NONE is needed too.
                .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA384, KeyProperties.DIGEST_SHA512)
                .build());
        java.security.KeyPair kp = g.generateKeyPair();
        return csrPem(kp.getPublic(), kp.getPrivate());
    }

    /** A certificate request for a key pair; also for the network certificate of company Wi-Fi. */
    public static String csrPem(PublicKey pub, PrivateKey priv) throws Exception {
        // The subject is a placeholder: the server sets the certificate subject to the device ID.
        PKCS10CertificationRequestBuilder b = new PKCS10CertificationRequestBuilder(
                new X500Name("CN=mydm-device"), SubjectPublicKeyInfo.getInstance(pub.getEncoded()));
        PKCS10CertificationRequest csr = b.build(new KeystoreSigner(priv));
        String body = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(csr.getEncoded());
        return "-----BEGIN CERTIFICATE REQUEST-----\n" + body + "\n-----END CERTIFICATE REQUEST-----\n";
    }

    /** ContentSigner over a Keystore key (the private key bytes are never available). */
    static final class KeystoreSigner implements ContentSigner {
        private final ByteArrayOutputStream buf = new ByteArrayOutputStream();
        private final PrivateKey key;

        KeystoreSigner(PrivateKey key) {
            this.key = key;
        }

        @Override
        public AlgorithmIdentifier getAlgorithmIdentifier() {
            return new DefaultSignatureAlgorithmIdentifierFinder().find("SHA256withECDSA");
        }

        @Override
        public OutputStream getOutputStream() {
            return buf;
        }

        @Override
        public byte[] getSignature() {
            try {
                Signature s = Signature.getInstance("SHA256withECDSA");
                s.initSign(key);
                s.update(buf.toByteArray());
                return s.sign();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }

    public static List<X509Certificate> parsePems(List<String> pems) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> out = new ArrayList<>();
        for (String p : pems) out.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(p.getBytes())));
        return out;
    }

    /** Store the issued chain on the key's Keystore entry. */
    public static void storeChain(String alias, List<X509Certificate> chain) throws Exception {
        KeyStore ks = keystore();
        PrivateKey key = (PrivateKey) ks.getKey(alias, null);
        if (key == null) throw new IllegalStateException("no device key");
        ks.setKeyEntry(alias, key, null, chain.toArray(new Certificate[0]));
    }

    /** The issued leaf certificate under an alias (null when none, or only the Keystore's self-signed placeholder). */
    static X509Certificate issuedLeaf(String alias) {
        try {
            Certificate[] c = keystore().getCertificateChain(alias);
            if (c == null || c.length == 0) return null;
            X509Certificate leaf = (X509Certificate) c[0];
            return leaf.getIssuerX500Principal().equals(leaf.getSubjectX500Principal()) ? null : leaf;
        } catch (Exception e) {
            return null;
        }
    }

    /** The alias whose issued certificate expires last. */
    public static String currentAlias() {
        X509Certificate a = issuedLeaf(ALIAS), b = issuedLeaf(ALIAS_2);
        if (b != null && (a == null || b.getNotAfter().after(a.getNotAfter()))) return ALIAS_2;
        return ALIAS;
    }

    /** The alias a renewal writes to. */
    public static String nextAlias() {
        return ALIAS.equals(currentAlias()) ? ALIAS_2 : ALIAS;
    }

    /** Whether the device holds an issued certificate. */
    public static boolean hasCertificate() {
        return issuedLeaf(currentAlias()) != null;
    }

    /** Expiry of the device certificate, or null. */
    public static java.util.Date notAfter() {
        X509Certificate c = issuedLeaf(currentAlias());
        return c == null ? null : c.getNotAfter();
    }

    /** Whether 70 % of the certificate's lifetime has passed (PLAN.md: renew at 70 %). */
    public static boolean renewalDue(java.util.Date now) {
        X509Certificate c = issuedLeaf(currentAlias());
        if (c == null) return false;
        long nb = c.getNotBefore().getTime(), na = c.getNotAfter().getTime();
        return now.getTime() >= nb + (na - nb) * 7 / 10;
    }

    /** Key managers presenting the device certificate, or null before one is issued. */
    public static KeyManager[] keyManagers() {
        if (!hasCertificate()) return null;
        return new KeyManager[]{new KeystoreKeyManager()};
    }

    /** Offers the Keystore identity for TLS client authentication. */
    static final class KeystoreKeyManager extends javax.net.ssl.X509ExtendedKeyManager {
        @Override
        public String[] getClientAliases(String keyType, java.security.Principal[] issuers) {
            return new String[]{currentAlias()};
        }

        @Override
        public String chooseClientAlias(String[] keyType, java.security.Principal[] issuers, java.net.Socket socket) {
            return currentAlias();
        }

        @Override
        public String chooseEngineClientAlias(String[] keyType, java.security.Principal[] issuers, javax.net.ssl.SSLEngine engine) {
            return currentAlias();
        }

        @Override
        public String[] getServerAliases(String keyType, java.security.Principal[] issuers) {
            return null;
        }

        @Override
        public String chooseServerAlias(String keyType, java.security.Principal[] issuers, java.net.Socket socket) {
            return null;
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            try {
                Certificate[] c = keystore().getCertificateChain(alias);
                X509Certificate[] out = new X509Certificate[c.length];
                for (int i = 0; i < c.length; i++) out[i] = (X509Certificate) c[i];
                return out;
            } catch (Exception e) {
                return null;
            }
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            try {
                return (PrivateKey) keystore().getKey(alias, null);
            } catch (Exception e) {
                return null;
            }
        }
    }
}
