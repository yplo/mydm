// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import net.yplo.mydm.core.ComplianceProfile.Unreadable;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;

/**
 * The facts of {@code android} compliance checks (docs/contracts/v1.md §55.2): what each one is
 * made of, and which a personal phone never tells. A fact not known here is {@code unsupported}.
 */
public final class ComplianceFacts implements ComplianceProfile.Facts {
    /** What the app asks Android. Any method may throw a RuntimeException: the fact couldn't be read. */
    public interface Phone {
        int sdk();

        /** {@code Build.VERSION.SECURITY_PATCH}, for example {@code 2026-11-05}. */
        String securityPatch();

        boolean screenLockSet();

        /** The screen lock meets the passcode rules in force. */
        boolean screenLockSufficient();

        /** The longest time to lock any policy allows, in milliseconds; 0 without a limit. */
        long lockLimitMs();

        /** The person's own screen timeout, in milliseconds. */
        long screenTimeoutMs();

        /** {@code file_based}, {@code active}, {@code default_key}, {@code inactive}, or null. */
        String encryption();

        /** Null when the hardware doesn't tell how the phone started. */
        KeyAttestation attestation();

        boolean developerOptions();

        boolean usbDebugging();

        /** Whether a field of {@code android.restrictions@1} is in force; null for one it can't tell. */
        Boolean restriction(String field);

        /** The version of an installed app; null when it isn't installed (work apps, on work profiles). */
        String app(String packageName);
    }

    private final Phone phone;
    private final String mode;
    private final Instant now;

    public ComplianceFacts(Phone phone, String mode, Instant now) {
        this.phone = phone;
        this.mode = mode;
        this.now = now;
    }

    /**
     * Whether a rule may read {@code fact} in this management mode: on a personal phone nothing
     * about its owner's own choices. The server checks it again ({@code mdm_core::android_privacy}).
     */
    public static boolean allowed(String mode, String fact) {
        return !personal(mode) || !(fact.startsWith("boot.") || fact.startsWith("developer."));
    }

    private static boolean personal(String mode) {
        return ManagementMode.BYOD.equals(ManagementMode.normalize(mode));
    }

    @Override
    public Object read(String fact) throws Unreadable {
        if (!allowed(mode, fact)) throw Unreadable.unsupported("not read on a personal phone");
        try {
            return value(fact);
        } catch (RuntimeException e) {
            throw Unreadable.failed(e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
        }
    }

    private Object value(String fact) throws Unreadable {
        if (fact.startsWith("app:")) return phone.app(fact.substring(4));
        if (fact.startsWith("restriction:")) {
            Boolean on = phone.restriction(fact.substring(12));
            if (on == null) throw Unreadable.unsupported("this phone can't tell whether the restriction is in force");
            return yesNo(on);
        }
        switch (fact) {
            case "os.sdk":
                return (long) phone.sdk();
            case "os.patch_age_days": {
                LocalDate patch = LocalDate.parse(phone.securityPatch());
                return Math.max(0L, ChronoUnit.DAYS.between(patch, now.atZone(ZoneOffset.UTC).toLocalDate()));
            }
            case "screen_lock.set":
                return yesNo(phone.screenLockSet());
            case "screen_lock.sufficient":
                return yesNo(phone.screenLockSufficient());
            case "screen_lock.timeout_seconds": {
                long limit = phone.lockLimitMs();
                // Without a limit the person's own choice counts; a personal phone's is never read.
                if (limit <= 0 && personal(mode)) return null;
                return ((limit > 0 ? limit : phone.screenTimeoutMs()) + 999) / 1000;
            }
            case "encryption": {
                String e = phone.encryption();
                if (e == null) throw Unreadable.unsupported("this phone doesn't tell whether it is encrypted");
                return e;
            }
            case "boot.verified_state":
                return attestation().verifiedState;
            case "boot.bootloader_locked":
                return yesNo(attestation().bootloaderLocked);
            case "developer.options":
                return phone.developerOptions() ? "on" : "off";
            case "developer.usb_debugging":
                return phone.usbDebugging() ? "on" : "off";
            default:
                throw Unreadable.unsupported("fact not known to this agent");
        }
    }

    private KeyAttestation attestation() throws Unreadable {
        KeyAttestation a = phone.attestation();
        if (a == null) throw Unreadable.unsupported("this phone's hardware doesn't tell how it started");
        return a;
    }

    private static String yesNo(boolean b) {
        return b ? "yes" : "no";
    }
}
