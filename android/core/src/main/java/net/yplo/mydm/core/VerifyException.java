// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

/** Why a signed item was refused (docs/contracts/v1.md §3). Codes match the Rust VerifyError. */
public final class VerifyException extends Exception {
    public enum Code {
        UNSUPPORTED_FORMAT, UNKNOWN_KEY, REVOKED, KEY_NOT_VALID, WRONG_ROLE, ENCODING, BAD_SIGNATURE,
        PAYLOAD, WRONG_TENANT, DOWNGRADE, CONFLICT, EXPIRED, WRONG_TARGET, HASH_MISMATCH,
        UNSUPPORTED_ALGORITHM, MISSING_SIGNATURE
    }

    public final Code code;

    public VerifyException(Code code, String message) {
        super(code + ": " + message);
        this.code = code;
    }
}
