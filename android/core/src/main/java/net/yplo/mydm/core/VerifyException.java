// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-2.1-only
package net.yplo.mydm.core;

/** Why a signed item was refused (docs/contracts/v1.md §3). Codes match the Rust VerifyError. */
public final class VerifyException extends Exception {
    public enum Code {
        UNSUPPORTED_FORMAT, UNKNOWN_KEY, REVOKED, KEY_NOT_VALID, WRONG_ROLE, ENCODING, BAD_SIGNATURE,
        PAYLOAD, WRONG_TENANT, DOWNGRADE, CONFLICT, EXPIRED, WRONG_TARGET, HASH_MISMATCH
    }

    public final Code code;

    public VerifyException(Code code, String message) {
        super(code + ": " + message);
        this.code = code;
    }
}
