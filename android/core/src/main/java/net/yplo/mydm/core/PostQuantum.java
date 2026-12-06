// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;

/**
 * ML-DSA-65 (FIPS 204), the post-quantum half of dual signatures (docs/contracts/v1.md §29): pure
 * ML-DSA with an empty context string, as {@code mdm_core::pq} signs. Devices only verify.
 */
public final class PostQuantum {
    public static final String ALG = "ml-dsa-65";
    public static final int PUBLIC_KEY_LEN = 1952;
    public static final int SIGNATURE_LEN = 3309;

    private PostQuantum() {}

    /** Whether {@code sig} is a valid ML-DSA-65 signature of {@code msg}; false for malformed input. */
    public static boolean verify(byte[] publicKey, byte[] msg, byte[] sig) {
        if (publicKey == null || sig == null || publicKey.length != PUBLIC_KEY_LEN || sig.length != SIGNATURE_LEN) {
            return false;
        }
        try {
            MLDSASigner v = new MLDSASigner();
            v.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey));
            v.update(msg, 0, msg.length);
            return v.verifySignature(sig);
        } catch (RuntimeException e) {
            return false;
        }
    }
}
