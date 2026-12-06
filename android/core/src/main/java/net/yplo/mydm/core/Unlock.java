// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Offline unlock codes {@code unlock@1} (docs/contracts/v1.md §10). */
public final class Unlock {
    private Unlock() {}

    public static final List<String> ACTIONS = Arrays.asList("exit_kiosk", "unenroll", "reset_passcode", "exit_lost_mode");

    public static String code(byte[] secret, String deviceId, String action, String challenge) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            byte[] h = mac.doFinal(("unlock@1\n" + deviceId + "\n" + action + "\n" + challenge).getBytes(StandardCharsets.UTF_8));
            int off = h[31] & 0x0f;
            int bin = ((h[off] & 0x7f) << 24) | ((h[off + 1] & 0xff) << 16) | ((h[off + 2] & 0xff) << 8) | (h[off + 3] & 0xff);
            return String.format("%08d", bin % 100_000_000);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static boolean verify(byte[] secret, String deviceId, String action, String challenge, String typed) {
        if (!ACTIONS.contains(action) || typed == null) return false;
        byte[] want = code(secret, deviceId, action, challenge).getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(want, typed.trim().getBytes(StandardCharsets.UTF_8));
    }

    /** A fresh 8-digit challenge. */
    public static String newChallenge(SecureRandom rng) {
        return String.format("%08d", rng.nextInt(100_000_000));
    }

    // ---- Break-glass codes (docs/contracts/v1.md §27.3; mirrors mdm_core::unlock) ----

    public static final int BREAKGLASS_LEN = 20;
    private static final String CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    /** A typed code in its normal form (case-insensitive, '-' and spaces ignored, I/L as 1, O as 0), or null. */
    public static String breakglassNormalise(String typed) {
        if (typed == null) return null;
        StringBuilder out = new StringBuilder(BREAKGLASS_LEN);
        for (char c : typed.toCharArray()) {
            char u = Character.toUpperCase(c);
            if (u == '-' || u == ' ') continue;
            if (u == 'I' || u == 'L') u = '1';
            else if (u == 'O') u = '0';
            if (u > 127 || CROCKFORD.indexOf(u) < 0) return null;
            out.append(u);
        }
        return out.length() == BREAKGLASS_LEN ? out.toString() : null;
    }

    /** Hex SHA-256 of "breakglass@1\n" + device + "\n" + action + "\n" + normalised code: all the device keeps. */
    public static String breakglassHash(String deviceId, String action, String code) {
        return B64.sha256Hex(("breakglass@1\n" + deviceId + "\n" + action + "\n" + code).getBytes(StandardCharsets.UTF_8));
    }

    /** Constant-time check of a typed break-glass code against the stored hash. */
    public static boolean breakglassVerify(String storedHash, String deviceId, String action, String typed) {
        String code = breakglassNormalise(typed);
        if (code == null || storedHash == null || !ACTIONS.contains(action)) return false;
        return MessageDigest.isEqual(breakglassHash(deviceId, action, code).getBytes(StandardCharsets.UTF_8),
                storedHash.getBytes(StandardCharsets.UTF_8));
    }

    /** A fresh break-glass code, normalised. */
    public static String breakglassNew(SecureRandom rng) {
        StringBuilder b = new StringBuilder(BREAKGLASS_LEN);
        for (int i = 0; i < BREAKGLASS_LEN; i++) b.append(CROCKFORD.charAt(rng.nextInt(32)));
        return b.toString();
    }

    /** Seconds to wait after {@code failures} wrong codes: free tries, then 1 min doubling to 1 h. */
    public static long lockoutSeconds(int failures, int freeTries) {
        if (failures < freeTries) return 0;
        int steps = Math.min(failures - freeTries, 6);
        return Math.min(60L << steps, 3600L);
    }
}
