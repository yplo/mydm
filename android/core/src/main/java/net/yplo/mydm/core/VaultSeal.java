// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;

/**
 * Credential vault sealing, {@code vault_seal@1} (docs/contracts/v1.md §13; PLAN.md, "Credential
 * vault"). Java twin of {@code mdm_core::vault}: an ephemeral X25519 key, HKDF-SHA256 with salt
 * {@code epk || vault_pk} and info {@code "mydm vault_seal@1"}, then XChaCha20-Poly1305 with a
 * 24-byte nonce and AAD {@code "vault_seal@1\n" + tenant + "\n" + device + "\n" + account}.
 * XChaCha20 is HChaCha20 over the first 16 nonce bytes, then ChaCha20-Poly1305 (RFC 8439) with
 * nonce {@code 0x00000000 || nonce[16..24]}. Checked against schema/test-vectors/vault-seal.json.
 */
public final class VaultSeal {
    public static final String FORMAT = "vault_seal@1";
    public static final String ALG = "x25519";
    private static final byte[] INFO = "mydm vault_seal@1".getBytes(StandardCharsets.UTF_8);
    private static final SecureRandom RNG = new SecureRandom();

    private VaultSeal() {
    }

    public static String aad(String tenantId, String deviceId, String account) {
        return FORMAT + "\n" + tenantId + "\n" + deviceId + "\n" + account;
    }

    /** Seal to the vault public key {@code vaultPk} named {@code kid}. */
    public static JSONObject seal(String kid, byte[] vaultPk, String aad, byte[] plaintext) {
        byte[] e = new byte[32];
        byte[] n = new byte[24];
        RNG.nextBytes(e);
        RNG.nextBytes(n);
        return sealWith(kid, vaultPk, aad, plaintext, e, n);
    }

    /** Seal with a given ephemeral secret and nonce (test vectors). */
    public static JSONObject sealWith(String kid, byte[] vaultPk, String aad, byte[] plaintext, byte[] ephemeral, byte[] nonce) {
        X25519PrivateKeyParameters e = new X25519PrivateKeyParameters(ephemeral, 0);
        byte[] epk = e.generatePublicKey().getEncoded();
        byte[] shared = agree(e, vaultPk);
        byte[] ct = aead(true, derive(shared, epk, vaultPk), nonce, aad, plaintext);
        JSONObject o = new JSONObject();
        o.put("format", FORMAT);
        o.put("kid", kid);
        o.put("epk", B64.encode(epk));
        o.put("nonce", B64.encode(nonce));
        o.put("ct", B64.encode(ct));
        return o;
    }

    /** Open with the vault private key (the server's job; here for tests). */
    public static byte[] open(byte[] secret, JSONObject sealed, String aad) {
        if (!FORMAT.equals(sealed.optString("format"))) throw new IllegalArgumentException("unsupported seal format");
        X25519PrivateKeyParameters s = new X25519PrivateKeyParameters(secret, 0);
        byte[] epk = B64.decode(sealed.getString("epk"));
        byte[] shared = agree(s, epk);
        return aead(false, derive(shared, epk, s.generatePublicKey().getEncoded()), B64.decode(sealed.getString("nonce")), aad,
                B64.decode(sealed.getString("ct")));
    }

    /**
     * The vault key to seal to from a verified key manifest: role {@code vault}, alg {@code x25519},
     * not revoked, valid now; the active one, else the newest {@code next}. Null if there is none.
     */
    public static JSONObject vaultKey(JSONObject manifest, Instant now) {
        if (manifest == null) return null;
        JSONArray keys = manifest.optJSONArray("keys");
        JSONArray revoked = manifest.optJSONArray("revoked");
        JSONObject best = null;
        int bestRank = -1;
        long bestVersion = -1;
        for (int i = 0; keys != null && i < keys.length(); i++) {
            JSONObject k = keys.getJSONObject(i);
            if (!"vault".equals(k.optString("role")) || !ALG.equals(k.optString("alg"))) continue;
            String kid = k.optString("kid");
            boolean isRevoked = false;
            for (int j = 0; revoked != null && j < revoked.length(); j++) isRevoked |= kid.equals(revoked.optString(j));
            if (isRevoked) continue;
            int rank = "active".equals(k.optString("status")) ? 2 : "next".equals(k.optString("status")) ? 1 : 0;
            if (rank == 0) continue;
            try {
                if (now.isAfter(Instant.parse(k.getString("valid_until")))) continue;
                if (B64.decode(k.getString("public_key")).length != 32) continue;
            } catch (Exception ex) {
                continue;
            }
            long version;
            try {
                version = Long.parseLong(kid.split("-")[1]);
            } catch (Exception ex) {
                version = 0;
            }
            if (rank > bestRank || (rank == bestRank && version > bestVersion)) {
                best = k;
                bestRank = rank;
                bestVersion = version;
            }
        }
        return best;
    }

    private static byte[] agree(X25519PrivateKeyParameters priv, byte[] pub) {
        X25519Agreement a = new X25519Agreement();
        a.init(priv);
        byte[] out = new byte[a.getAgreementSize()];
        a.calculateAgreement(new X25519PublicKeyParameters(pub, 0), out, 0);
        return out;
    }

    private static byte[] derive(byte[] shared, byte[] epk, byte[] vaultPk) {
        byte[] salt = new byte[64];
        System.arraycopy(epk, 0, salt, 0, 32);
        System.arraycopy(vaultPk, 0, salt, 32, 32);
        HKDFBytesGenerator hk = new HKDFBytesGenerator(new SHA256Digest());
        hk.init(new HKDFParameters(shared, salt, INFO));
        byte[] key = new byte[32];
        hk.generateBytes(key, 0, 32);
        return key;
    }

    private static byte[] aead(boolean encrypt, byte[] key, byte[] nonce24, String aad, byte[] in) {
        if (nonce24.length != 24) throw new IllegalArgumentException("nonce must be 24 bytes");
        byte[] subkey = hchacha20(key, nonce24);
        byte[] nonce12 = new byte[12];
        System.arraycopy(nonce24, 16, nonce12, 4, 8);
        ChaCha20Poly1305 c = new ChaCha20Poly1305();
        c.init(encrypt, new AEADParameters(new KeyParameter(subkey), 128, nonce12, aad.getBytes(StandardCharsets.UTF_8)));
        byte[] out = new byte[c.getOutputSize(in.length)];
        int n = c.processBytes(in, 0, in.length, out, 0);
        try {
            c.doFinal(out, n);
        } catch (Exception e) {
            throw new IllegalArgumentException("sealed item does not open", e);
        }
        return out;
    }

    /** HChaCha20 (draft-irtf-cfrg-xchacha §2.2): 20 ChaCha rounds, words 0-3 and 12-15 out. */
    static byte[] hchacha20(byte[] key, byte[] nonce) {
        int[] s = new int[16];
        s[0] = 0x61707865;
        s[1] = 0x3320646e;
        s[2] = 0x79622d32;
        s[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) s[4 + i] = le(key, i * 4);
        for (int i = 0; i < 4; i++) s[12 + i] = le(nonce, i * 4);
        for (int r = 0; r < 10; r++) {
            qr(s, 0, 4, 8, 12);
            qr(s, 1, 5, 9, 13);
            qr(s, 2, 6, 10, 14);
            qr(s, 3, 7, 11, 15);
            qr(s, 0, 5, 10, 15);
            qr(s, 1, 6, 11, 12);
            qr(s, 2, 7, 8, 13);
            qr(s, 3, 4, 9, 14);
        }
        byte[] out = new byte[32];
        int[] idx = {0, 1, 2, 3, 12, 13, 14, 15};
        for (int i = 0; i < 8; i++) {
            int w = s[idx[i]];
            out[i * 4] = (byte) w;
            out[i * 4 + 1] = (byte) (w >>> 8);
            out[i * 4 + 2] = (byte) (w >>> 16);
            out[i * 4 + 3] = (byte) (w >>> 24);
        }
        return out;
    }

    private static int le(byte[] b, int o) {
        return (b[o] & 0xff) | (b[o + 1] & 0xff) << 8 | (b[o + 2] & 0xff) << 16 | (b[o + 3] & 0xff) << 24;
    }

    private static void qr(int[] s, int a, int b, int c, int d) {
        s[a] += s[b];
        s[d] = Integer.rotateLeft(s[d] ^ s[a], 16);
        s[c] += s[d];
        s[b] = Integer.rotateLeft(s[b] ^ s[c], 12);
        s[a] += s[b];
        s[d] = Integer.rotateLeft(s[d] ^ s[a], 8);
        s[c] += s[d];
        s[b] = Integer.rotateLeft(s[b] ^ s[c], 7);
    }
}
