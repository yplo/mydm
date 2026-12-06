// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/**
 * User settings sync {@code user_sync@1} on Android (docs/contracts/v1.md §36; twin of
 * {@code mdm_core::user_sync::crypto}): opens a vault header with the sync password or a recovery
 * code, computes item IDs, and opens and seals items. The agent uses it for the credential
 * providers and pictures (docs/design/user-settings-sync.md, "Android"); the server never sees a key.
 */
public final class UserSync {
    public static final String FORMAT = "user_sync@1";
    static final int MIN_MEMORY_KIB = 64 * 1024, MAX_MEMORY_KIB = 1024 * 1024;
    static final int MIN_ITERATIONS = 3, MAX_ITERATIONS = 10, MIN_LANES = 1, MAX_LANES = 16;
    private static final byte[] INFO_WRAP = "mydm user_sync@1 wrap".getBytes(StandardCharsets.UTF_8);
    private static final byte[] INFO_RECOVERY = "mydm user_sync@1 recovery".getBytes(StandardCharsets.UTF_8);
    private static final byte[] CHECK = "mydm user_sync@1 check".getBytes(StandardCharsets.UTF_8);
    private static final String B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final SecureRandom RNG = new SecureRandom();

    private UserSync() {}

    /** Thrown when a header, code or item doesn't open or is malformed. */
    public static final class SyncException extends Exception {
        public SyncException(String m) {
            super(m);
        }
    }

    public static String slotAad(String tenant, String user, String vaultId, String kind, String kid) {
        return FORMAT + "|slot|" + tenant + "|" + user + "|" + vaultId + "|" + kind + "|" + kid;
    }

    public static String idsAad(String tenant, String user, String vaultId, String kid) {
        return FORMAT + "|ids|" + tenant + "|" + user + "|" + vaultId + "|" + kid;
    }

    public static String itemAad(String tenant, String user, String vaultId, String itemId, long version, String kid) {
        return FORMAT + "|item|" + tenant + "|" + user + "|" + vaultId + "|" + itemId + "|" + version + "|" + kid;
    }

    /** The opened vault: its data keys, the current one and the item ID secret. */
    public static final class Unlocked {
        public final String tenant, user, vaultId, current;
        final Map<String, byte[]> keys;
        final byte[] idSecret;

        Unlocked(String tenant, String user, String vaultId, String current, Map<String, byte[]> keys, byte[] idSecret) {
            this.tenant = tenant;
            this.user = user;
            this.vaultId = vaultId;
            this.current = current;
            this.keys = keys;
            this.idSecret = idSecret;
        }

        /** Opaque item ID of a provider's natural key. */
        public String itemId(String provider, String key) {
            return B64.hex(hmac(idSecret, (provider + "\n" + key).getBytes(StandardCharsets.UTF_8)));
        }

        /** Opens a sealed item stored as {@code version}. */
        public JSONObject openItem(String itemId, long version, String sealed) throws SyncException {
            byte[] raw;
            try {
                raw = B64.decode(sealed);
            } catch (IllegalArgumentException e) {
                throw new SyncException("item base64");
            }
            if (raw.length < 2 || raw[0] != 1) throw new SyncException("item layout");
            int klen = raw[1] & 0xff;
            if (raw.length < 2 + klen + 24 + 16) throw new SyncException("item too short");
            String kid = new String(raw, 2, klen, StandardCharsets.US_ASCII);
            byte[] key = keys.get(kid);
            if (key == null) throw new SyncException("unknown key " + kid);
            byte[] nonce = Arrays.copyOfRange(raw, 2 + klen, 2 + klen + 24);
            byte[] ct = Arrays.copyOfRange(raw, 2 + klen + 24, raw.length);
            try {
                byte[] plain = VaultSeal.aead(false, key, nonce, itemAad(tenant, user, vaultId, itemId, version, kid), ct);
                return new JSONObject(new String(plain, StandardCharsets.UTF_8));
            } catch (IllegalArgumentException e) {
                throw new SyncException("item doesn't open");
            }
        }

        /** Seals an item (canonical JSON) for {@code version} under the current key. */
        public String sealItem(String itemId, long version, JSONObject item) {
            byte[] nonce = new byte[24];
            RNG.nextBytes(nonce);
            return sealItemWith(itemId, version, item, nonce);
        }

        String sealItemWith(String itemId, long version, JSONObject item, byte[] nonce) {
            byte[] plain = Jcs.canonicalize(item);
            byte[] ct = VaultSeal.aead(true, keys.get(current), nonce, itemAad(tenant, user, vaultId, itemId, version, current), plain);
            byte[] kid = current.getBytes(StandardCharsets.US_ASCII);
            byte[] out = new byte[2 + kid.length + 24 + ct.length];
            out[0] = 1;
            out[1] = (byte) kid.length;
            System.arraycopy(kid, 0, out, 2, kid.length);
            System.arraycopy(nonce, 0, out, 2 + kid.length, 24);
            System.arraycopy(ct, 0, out, 2 + kid.length + 24, ct.length);
            return B64.encode(out);
        }
    }

    /** Refuses KDF parameters outside the floors and ceilings every device enforces. */
    static void checkKdf(JSONObject kdf) throws SyncException {
        if (!"argon2id".equals(kdf.optString("alg"))) throw new SyncException("unsupported key derivation");
        int m = kdf.optInt("m_kib"), t = kdf.optInt("t"), p = kdf.optInt("p");
        if (m < MIN_MEMORY_KIB || m > MAX_MEMORY_KIB || t < MIN_ITERATIONS || t > MAX_ITERATIONS
                || p < MIN_LANES || p > MAX_LANES || m < 8 * p) {
            throw new SyncException("key derivation parameters out of range");
        }
    }

    /** Opens a header with the sync password (runs Argon2id: seconds, off the main thread). */
    public static Unlocked unlockPassword(String tenant, String user, JSONObject header, String password) throws SyncException {
        JSONObject kdf = checkHeader(header);
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(B64.decode(kdf.getString("salt")))
                .withMemoryAsKB(kdf.getInt("m_kib"))
                .withIterations(kdf.getInt("t"))
                .withParallelism(kdf.getInt("p"))
                .build();
        Argon2BytesGenerator gen = new Argon2BytesGenerator();
        gen.init(params);
        byte[] pw = new byte[32];
        gen.generateBytes(password.getBytes(StandardCharsets.UTF_8), pw);
        byte[] wrap = hkdf(pw, null, INFO_WRAP);
        Arrays.fill(pw, (byte) 0);
        return open(tenant, user, header, "password", wrap);
    }

    /** Opens a header with a recovery code as typed. */
    public static Unlocked unlockRecovery(String tenant, String user, JSONObject header, String code) throws SyncException {
        checkHeader(header);
        byte[] c = parseRecovery(code);
        if (c == null) throw new SyncException("not a recovery code");
        byte[] wrap = hkdf(c, B64.decode(header.getString("vault_id")), INFO_RECOVERY);
        return open(tenant, user, header, "recovery", wrap);
    }

    private static JSONObject checkHeader(JSONObject h) throws SyncException {
        if (!FORMAT.equals(h.optString("format"))) throw new SyncException("unsupported vault format");
        JSONObject kdf = h.getJSONObject("kdf");
        checkKdf(kdf);
        return kdf;
    }

    private static Unlocked open(String tenant, String user, JSONObject h, String kind, byte[] wrap) throws SyncException {
        String vaultId = h.getString("vault_id");
        Map<String, byte[]> keys = new HashMap<>();
        String current = null;
        JSONArray entries = h.getJSONArray("keys");
        for (int i = 0; i < entries.length(); i++) {
            JSONObject e = entries.getJSONObject(i);
            String kid = e.getString("kid");
            if ("current".equals(e.optString("status"))) {
                if (current != null) throw new SyncException("more than one current key");
                current = kid;
            }
            JSONArray slots = e.getJSONArray("slots");
            for (int j = 0; j < slots.length(); j++) {
                JSONObject s = slots.getJSONObject(j);
                if (!kind.equals(s.optString("kind"))) continue;
                byte[] key;
                try {
                    key = VaultSeal.aead(false, wrap, B64.decode(s.getString("nonce")), slotAad(tenant, user, vaultId, kind, kid),
                            B64.decode(s.getString("ct")));
                } catch (IllegalArgumentException ex) {
                    throw new SyncException("wrong password or recovery code");
                }
                if (key.length != 32 || !MessageDigest.isEqual(B64.decode(e.getString("check")), check(key))) {
                    throw new SyncException("the vault's key doesn't match");
                }
                keys.put(kid, key);
            }
        }
        if (current == null || !keys.containsKey(current)) throw new SyncException("wrong password or recovery code");
        JSONObject ids = h.getJSONObject("ids");
        if (!current.equals(ids.getString("kid"))) throw new SyncException("ids under a key that isn't current");
        byte[] idSecret;
        try {
            idSecret = VaultSeal.aead(false, keys.get(current), B64.decode(ids.getString("nonce")), idsAad(tenant, user, vaultId, current),
                    B64.decode(ids.getString("ct")));
        } catch (IllegalArgumentException ex) {
            throw new SyncException("the vault's key doesn't match");
        }
        return new Unlocked(tenant, user, vaultId, current, keys, idSecret);
    }

    /** Reads a recovery code: case, spaces and dashes ignored; 0, 1, 8 read as O, I, B. */
    public static byte[] parseRecovery(String s) {
        int bits = 0, n = 0, count = 0;
        byte[] out = new byte[16];
        int len = 0;
        for (char ch : s.toCharArray()) {
            char c = Character.toUpperCase(ch);
            if (c == '-' || c == ' ') continue;
            if (c == '0') c = 'O';
            else if (c == '1') c = 'I';
            else if (c == '8') c = 'B';
            int v = B32.indexOf(c);
            if (v < 0) return null;
            count++;
            bits = (bits << 5) | v;
            n += 5;
            if (n >= 8) {
                n -= 8;
                if (len == 16) return null;
                out[len++] = (byte) (bits >> n);
            }
            bits &= (1 << n) - 1;
        }
        if (count != 26 || len != 16 || bits != 0) return null;
        return out;
    }

    static byte[] check(byte[] key) {
        return Arrays.copyOf(hmac(key, CHECK), 16);
    }

    static byte[] hmac(byte[] key, byte[] msg) {
        HMac mac = new HMac(new SHA256Digest());
        mac.init(new KeyParameter(key));
        mac.update(msg, 0, msg.length);
        byte[] out = new byte[32];
        mac.doFinal(out, 0);
        return out;
    }

    static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info) {
        HKDFBytesGenerator hk = new HKDFBytesGenerator(new SHA256Digest());
        hk.init(new HKDFParameters(ikm, salt, info));
        byte[] out = new byte[32];
        hk.generateBytes(out, 0, 32);
        return out;
    }
}
