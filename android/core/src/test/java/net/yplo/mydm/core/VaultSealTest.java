// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.fail;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

/** vault_seal@1 must match mdm-core byte for byte (schema/test-vectors/vault-seal.json). */
public class VaultSealTest {
    @Test
    public void matchesTheRustVector() throws Exception {
        JSONObject v = VectorsTest.load("vault-seal.json");
        byte[] secret = B64.decode(v.getString("vault_secret_b64url"));
        byte[] pk = B64.decode(v.getString("vault_public_b64url"));
        String aad = VaultSeal.aad(v.getString("tenant_id"), v.getString("device_id"), v.getString("account"));
        assertEquals(v.getString("aad"), aad);
        JSONObject sealed = v.getJSONObject("sealed");
        // Opens what Rust sealed...
        assertEquals(v.getString("plaintext"), new String(VaultSeal.open(secret, sealed, aad), StandardCharsets.UTF_8));
        // ...and seals identically with the same ephemeral key and nonce.
        JSONObject mine = VaultSeal.sealWith(sealed.getString("kid"), pk, aad, v.getString("plaintext").getBytes(StandardCharsets.UTF_8),
                B64.decode(v.getString("ephemeral_secret_b64url")), B64.decode(sealed.getString("nonce")));
        assertEquals(sealed.getString("epk"), mine.getString("epk"));
        assertEquals(sealed.getString("ct"), mine.getString("ct"));
    }

    @Test
    public void boundToDeviceAndAccount() throws Exception {
        JSONObject v = VectorsTest.load("vault-seal.json");
        byte[] secret = B64.decode(v.getString("vault_secret_b64url"));
        byte[] pk = B64.decode(v.getString("vault_public_b64url"));
        String aad = VaultSeal.aad("t", "d", "android_reset_token");
        JSONObject s = VaultSeal.seal("vault-1-x", pk, aad, new byte[] {1, 2, 3});
        assertArrayEquals(new byte[] {1, 2, 3}, VaultSeal.open(secret, s, aad));
        try {
            VaultSeal.open(secret, s, VaultSeal.aad("t", "other", "android_reset_token"));
            fail("another device's item must not open");
        } catch (IllegalArgumentException expected) {
            // ok
        }
    }

    @Test
    public void picksTheVaultKey() {
        Instant now = Instant.parse("2026-12-01T00:00:00Z");
        JSONObject m = new JSONObject();
        JSONArray keys = new JSONArray();
        keys.put(key("command-1-a", "command", "ed25519", "active"));
        m.put("keys", keys);
        assertNull(VaultSeal.vaultKey(m, now));
        keys.put(key("vault-2-b", "vault", "x25519", "next"));
        assertEquals("vault-2-b", VaultSeal.vaultKey(m, now).getString("kid"));
        keys.put(key("vault-1-c", "vault", "x25519", "active"));
        assertEquals("vault-1-c", VaultSeal.vaultKey(m, now).getString("kid"));
        m.put("revoked", new JSONArray().put("vault-1-c"));
        assertEquals("vault-2-b", VaultSeal.vaultKey(m, now).getString("kid"));
    }

    private static JSONObject key(String kid, String role, String alg, String status) {
        return new JSONObject().put("kid", kid).put("role", role).put("alg", alg).put("status", status)
                .put("public_key", B64.encode(new byte[32])).put("valid_from", "2026-01-01T00:00:00Z")
                .put("valid_until", "2028-01-01T00:00:00Z");
    }
}
