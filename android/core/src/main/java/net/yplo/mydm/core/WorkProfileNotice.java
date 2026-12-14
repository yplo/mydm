// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import java.security.SecureRandom;

/**
 * Work profile notices (docs/design/android-work-profile-follow-ups.md, parts 1 and 3; server
 * mdm-device work_profile.rs): which notice the agent's copy on the personal side sends, and the
 * profile notice key it makes at BYOD setup. No Android APIs here.
 */
public final class WorkProfileNotice {
    public static final String WORK_OFF = "work_off";
    public static final String WORK_ON = "work_on";
    public static final String REMOVED = "removed";
    /** Prefix of notice keys, as the server checks it. */
    public static final String KEY_PREFIX = "mdmwpn_";

    private WorkProfileNotice() {}

    /**
     * The notice to send now, or null.
     *
     * @param seenProfile the personal side has seen its work profile at least once (setup that
     *     never finished is no removal)
     * @param profilePresent the work profile exists now
     * @param quiet work apps are turned off
     * @param lastSent the last notice the server accepted, or null
     */
    public static String decide(boolean seenProfile, boolean profilePresent, boolean quiet, String lastSent) {
        if (!profilePresent) return seenProfile ? REMOVED : null;
        if (quiet) return WORK_OFF.equals(lastSent) ? null : WORK_OFF;
        // Work apps on: only worth saying after an "off" the server heard.
        return WORK_OFF.equals(lastSent) ? WORK_ON : null;
    }

    /** A new notice key: the prefix and 32 random bytes in hex (the server's own format). */
    public static String newKey(SecureRandom rnd) {
        byte[] b = new byte[32];
        rnd.nextBytes(b);
        StringBuilder sb = new StringBuilder(KEY_PREFIX);
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
