// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.security.cert.CertificateException;

import org.junit.Test;

/** The check for changes a person asked for ({@link SyncRound}). */
public class SyncRoundTest {
    private static final long T = 1_800_000_000_000L;
    private final SyncRound r = new SyncRound();

    private SyncRound.State state(long secs) {
        return r.look(T + secs * 1000).state;
    }

    @Test
    public void isDoneOnceThePolicyIsRead() {
        assertEquals(SyncRound.State.NONE, state(0));
        assertEquals(SyncRound.Need.ROUND, r.ask(T));
        assertEquals("before the round starts", SyncRound.State.BUSY, state(1));
        assertEquals("pressed again", SyncRound.Need.NOTHING, r.ask(T + 1000));
        r.begin();
        assertTrue(r.reading());
        assertEquals(SyncRound.State.BUSY, state(2));
        r.checked(3, T + 3000);
        SyncRound.Look l = r.look(T + 3000);
        assertEquals(SyncRound.State.DONE, l.state);
        assertEquals(3, l.changes);
        // The round goes on; the report that doesn't arrive takes nothing back.
        r.failed(SyncRound.Error.UNREACHABLE);
        r.end();
        assertEquals(SyncRound.State.DONE, state(5));
        assertEquals("goes after a while", SyncRound.State.NONE, state(14));
        // The agent's own rounds show nothing.
        r.begin();
        assertEquals(SyncRound.State.NONE, state(60));
    }

    @Test
    public void aFailureStaysUntilItWorksAgain() {
        r.ask(T);
        r.begin();
        r.failed(SyncRound.Error.CERTIFICATE);
        r.end();
        assertEquals(SyncRound.Error.CERTIFICATE, r.look(T + 2000).error);
        assertEquals(SyncRound.State.FAILED, state(300));
        // Trying again isn't held back by the ten seconds.
        assertEquals(SyncRound.Need.ROUND, r.ask(T + 3000));
        r.begin();
        r.failed(SyncRound.Error.UNREACHABLE);
        r.end();
        assertEquals(SyncRound.State.FAILED, state(4));
        r.begin();
        r.checked(0, T + 900_000);
        r.end();
        assertEquals(SyncRound.State.NONE, state(901));
    }

    @Test
    public void withoutNetworkOrStart() {
        r.ask(T);
        r.offline(T);
        assertEquals(SyncRound.Error.UNREACHABLE, r.look(T).error);
        r.ask(T + 1000);
        assertEquals(SyncRound.Error.WAITING, r.look(T + 60_000).error);
    }

    @Test
    public void followsTheOneThatRuns() {
        r.begin();
        assertEquals(SyncRound.Need.NOTHING, r.ask(T));
        assertEquals(SyncRound.State.BUSY, state(1));
        r.checked(0, T + 2000);
        assertEquals(SyncRound.State.DONE, state(2));
        // It still installs: its result again, and another round after it.
        assertEquals(SyncRound.Need.ROUND_AFTER_THIS, r.ask(T + 300_000));
        SyncRound.Look l = r.look(T + 300_000);
        assertEquals(SyncRound.State.DONE, l.state);
        assertTrue(l.again);
        r.end();
    }

    @Test
    public void tooSoonShowsTheLastResult() {
        r.ask(T);
        r.begin();
        r.checked(0, T + 1000);
        r.end();
        assertEquals(SyncRound.State.DONE, state(1));
        assertEquals(SyncRound.Need.NOTHING, r.ask(T + 5000));
        assertEquals(SyncRound.State.DONE, state(12));
        assertEquals(SyncRound.Need.ROUND, r.ask(T + 20_000));
    }

    @Test
    public void namesTheFailure() {
        assertEquals(SyncRound.Error.BUSY, SyncRound.kind(new RuntimeException(new SyncEngine.Busy(503, 5))));
        assertEquals(SyncRound.Error.REFUSED, SyncRound.kind(new SyncEngine.Unauthorized(401)));
        assertEquals(SyncRound.Error.CERTIFICATE, SyncRound.kind(new IOException(new CertificateException("old"))));
        assertEquals(SyncRound.Error.UNREACHABLE, SyncRound.kind(new IOException("timeout")));
        assertEquals(SyncRound.Error.OTHER, SyncRound.kind(new IllegalStateException()));
    }
}
