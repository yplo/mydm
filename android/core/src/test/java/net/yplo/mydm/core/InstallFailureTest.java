// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;

public class InstallFailureTest {
    @Test
    public void commonReasonsAreToldApart() {
        assertEquals(InstallFailure.SPACE, InstallFailure.of("INSTALL_FAILED_INSUFFICIENT_STORAGE: Failed to override installation location"));
        assertEquals(InstallFailure.OTHER_SIGNER, InstallFailure.of("INSTALL_FAILED_UPDATE_INCOMPATIBLE: Existing package signatures do not match"));
        assertEquals(InstallFailure.OLDER, InstallFailure.of("INSTALL_FAILED_VERSION_DOWNGRADE: Downgrade detected"));
        assertEquals(InstallFailure.TOO_OLD, InstallFailure.of("INSTALL_FAILED_DEPRECATED_SDK_VERSION: App package must target at least SDK version 23, but found 22"));
        assertEquals(InstallFailure.DEVICE, InstallFailure.of("INSTALL_FAILED_NO_MATCHING_ABIS: Failed to extract native libraries, res=-113"));
        assertEquals(InstallFailure.BLOCKED, InstallFailure.of("INSTALL_FAILED_VERIFICATION_FAILURE"));
        assertEquals(InstallFailure.PACKAGE, InstallFailure.of("INSTALL_PARSE_FAILED_NOT_APK: Failed to parse"));
        assertEquals(InstallFailure.PACKAGE, InstallFailure.of("APK is org.example.a, policy says org.example.b"));
        assertEquals(InstallFailure.BUSY, InstallFailure.of("the server is busy"));
        assertEquals(InstallFailure.OTHER, InstallFailure.of("INSTALL_FAILED_INTERNAL_ERROR"));
        assertEquals(InstallFailure.OTHER, InstallFailure.of(null));
    }

    @Test
    public void noColonAtTheEnd() {
        assertEquals("INSTALL_FAILED_INTERNAL_ERROR", InstallFailure.tidy("INSTALL_FAILED_INTERNAL_ERROR: "));
        assertEquals("a: b", InstallFailure.tidy("a: b"));
        assertNull(InstallFailure.tidy(" : "));
        assertNull(InstallFailure.tidy(null));
    }
}
