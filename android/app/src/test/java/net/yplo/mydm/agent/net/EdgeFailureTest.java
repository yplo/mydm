// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.net;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

import java.io.IOException;

/** How a failed download from a branch edge is reported to the server (edge reports). */
public class EdgeFailureTest {
    @Test
    public void failuresAreClassified() {
        assertEquals("hash_mismatch", HttpClient.edgeFailure(new IOException("hash mismatch: expected a, got b")));
        assertEquals("unreachable", HttpClient.edgeFailure(new java.net.ConnectException("refused")));
        assertEquals("unreachable", HttpClient.edgeFailure(new java.net.SocketTimeoutException("slow")));
        assertEquals("http_error", HttpClient.edgeFailure(new IOException("download x: HTTP 503")));
    }
}
