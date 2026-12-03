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

    /** Seconds to wait after {@code failures} wrong codes: free tries, then 1 min doubling to 1 h. */
    public static long lockoutSeconds(int failures, int freeTries) {
        if (failures < freeTries) return 0;
        int steps = Math.min(failures - freeTries, 6);
        return Math.min(60L << steps, 3600L);
    }
}
