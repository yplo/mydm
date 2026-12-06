// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import com.github.openjson.JSONObject;

import net.yplo.mydm.core.PolicyMerge;

import java.util.List;

/**
 * Where settings and commands are carried out (PLAN.md, "One app, two backends"). Settings code
 * talks only to this interface, never to DevicePolicyManager or the AMAPI SDK directly.
 * {@link DpcBackend} is offline mode (the app is device/profile owner); AmapiBackend (gms flavour,
 * phase 13) hands enforcement to Android Device Policy.
 */
public interface PolicyBackend {

    /** Per-setting outcome for the compliance report (contract §7 setting states). */
    final class Result {
        public final String state; // compliant, applied, pending, failed, unsupported, not_allowed
        public final String detail;

        public Result(String state, String detail) {
            this.state = state;
            this.detail = detail;
        }

        public static Result of(String state) {
            return new Result(state, null);
        }
    }

    String name();

    /**
     * Bring the device in line with the whole merged policy: apply each setting (or confirm it
     * already holds), and undo what earlier policies set that the merged policy no longer has.
     * Never throws for one bad setting; reports it instead. Setting majors the backend doesn't know
     * are reported {@code unsupported}, never applied.
     */
    List<Result> apply(List<PolicyMerge.Merged> settings);

    /** Run a verified command. Returns the ack status and detail. */
    Result runCommand(JSONObject command);

    /**
     * Install a new passcode reset token (credential vault, PLAN.md "Remote unlock and password
     * reset"). False when this backend can't (not device or profile owner, AMAPI mode).
     */
    default boolean supportsResetToken() {
        return false;
    }

    default boolean setResetPasswordToken(byte[] token) {
        return false;
    }

    /** Whether the installed reset token is usable (the user has unlocked once since it was set). */
    default boolean resetPasswordTokenActive() {
        return false;
    }

    /** Clear (empty {@code passcode}) or set the device passcode with the reset token. */
    default boolean resetPasswordWithToken(String passcode, byte[] token) {
        return false;
    }
}
