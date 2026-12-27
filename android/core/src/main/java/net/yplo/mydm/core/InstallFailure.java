// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

/**
 * Why an app didn't install, sorted into the common reasons the app store tells in the user's
 * language. Android and the agent give one English line ("INSTALL_FAILED_INSUFFICIENT_STORAGE:
 * ..."), which the console shows as it is. Pure Java so it is tested on the JVM.
 */
public enum InstallFailure {
    /** Not enough free space. */
    SPACE,
    /** An app of the same name, signed by somebody else, is there. */
    OTHER_SIGNER,
    /** A newer version is there. */
    OLDER,
    /** Made for an Android version so old that this one refuses it. */
    TOO_OLD,
    /** Made for another processor, Android version or kind of device. */
    DEVICE,
    /** The device's rules or Google Play Protect refused it. */
    BLOCKED,
    /** The package can't be read, or isn't the one the organization approved. */
    PACKAGE,
    /** The server had no turn for the download. */
    BUSY,
    /** Any other: shown as Android gives it. */
    OTHER;

    /** The reason for a line; {@link #OTHER} for null and for what isn't known. */
    public static InstallFailure of(String why) {
        if (why == null) return OTHER;
        if (has(why, "INSTALL_FAILED_INSUFFICIENT_STORAGE", "No space left on device", "ENOSPC")) return SPACE;
        if (has(why, "INSTALL_FAILED_UPDATE_INCOMPATIBLE", "INSTALL_FAILED_SHARED_USER_INCOMPATIBLE")) return OTHER_SIGNER;
        if (has(why, "INSTALL_FAILED_VERSION_DOWNGRADE")) return OLDER;
        if (has(why, "INSTALL_FAILED_DEPRECATED_SDK_VERSION")) return TOO_OLD;
        if (has(why, "INSTALL_FAILED_NO_MATCHING_ABIS", "INSTALL_FAILED_CPU_ABI_INCOMPATIBLE", "INSTALL_FAILED_OLDER_SDK",
                "INSTALL_FAILED_NEWER_SDK", "INSTALL_FAILED_MISSING_FEATURE", "INSTALL_FAILED_MISSING_SHARED_LIBRARY")) return DEVICE;
        if (has(why, "INSTALL_FAILED_VERIFICATION_FAILURE", "INSTALL_FAILED_USER_RESTRICTED")) return BLOCKED;
        if (has(why, "INSTALL_PARSE_FAILED", "INSTALL_FAILED_INVALID_APK", "not an installable APK", "cached APK was corrupted",
                "APK signer does not match", "policy says")) return PACKAGE;
        if (why.startsWith("the server is busy")) return BUSY;
        return OTHER;
    }

    /** The line without a colon that nothing follows; null when nothing is left. */
    public static String tidy(String why) {
        if (why == null) return null;
        String t = why.replaceAll("[\\s:]+$", "").trim();
        return t.isEmpty() ? null : t;
    }

    private static boolean has(String why, String... any) {
        for (String s : any) if (why.contains(s)) return true;
        return false;
    }
}
