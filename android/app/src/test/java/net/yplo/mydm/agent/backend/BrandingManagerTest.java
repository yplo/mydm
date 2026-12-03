// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class BrandingManagerTest {
    @Test
    public void largeImagesAreDecodedSmaller() {
        assertEquals(1, BrandingManager.sampleSize(1440, 3120, 4096));
        assertEquals(2, BrandingManager.sampleSize(7680, 4320, 4096));
        assertEquals(4, BrandingManager.sampleSize(16384, 9000, 4096));
    }
}
