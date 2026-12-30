// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import java.io.IOException;
import java.security.cert.CertificateException;
import java.util.HashMap;
import java.util.Map;

/**
 * What the sync round does now and how the last one went, and the check for changes a person asked
 * for with <b>Refresh</b> or <b>Sync now</b> (docs/design/progress-and-notifications-on-devices.md,
 * "A check somebody asked for"). The check is done once the policy is read and saved; what the round
 * still installs shows on the apps themselves. In memory only. Times are milliseconds.
 */
public final class SyncRound {
    /** A person's check starts a round at most this often; pressed again, the last one counts. */
    static final long EVERY_MS = 10_000;
    /** How long a good result is shown. A failure stays until the next try. */
    static final long SHOWN_MS = 10_000;
    /** The round has this long to start. */
    static final long START_MS = 45_000;

    public enum State { NONE, BUSY, DONE, FAILED }

    public enum Error { UNREACHABLE, BUSY, CERTIFICATE, REENROLL, REFUSED, WAITING, OTHER }

    /** How a check stands. */
    public static final class Look {
        public final State state;
        public final Error error;
        /** When the policy was read. */
        public final long checkedAt;
        /** Settings that are new, different or gone. */
        public final int changes;
        /** The round still installs since a while: another check follows it. */
        public final boolean again;

        Look(State state, Error error, long checkedAt, int changes, boolean again) {
            this.state = state;
            this.error = error;
            this.checkedAt = checkedAt;
            this.changes = changes;
            this.again = again;
        }
    }

    /** What the press of the button needs. */
    public enum Need { NOTHING, ROUND, ROUND_AFTER_THIS }

    private static final Look NONE = new Look(State.NONE, null, 0, 0, false);
    private static final Look BUSY = new Look(State.BUSY, null, 0, 0, false);

    private long number;
    private boolean active;
    private long checkedAt;
    private int changes;
    private Error error;

    /** The round the person's check follows; 0: none. */
    private long asked;
    private long askedAt;
    private boolean again;
    /** How it ended, since when. */
    private Look result;
    private long resultAt;

    /** A round starts. */
    public synchronized void begin() {
        number++;
        active = true;
        checkedAt = 0;
        changes = 0;
        error = null;
    }

    /** Policy and app list are read and saved. */
    public synchronized void checked(int changes, long now) {
        if (!active) return;
        checkedAt = now;
        this.changes = changes;
    }

    /** The round came to nothing. */
    public synchronized void failed(Error e) {
        if (active) error = e;
    }

    public synchronized void end() {
        if (active && checkedAt == 0 && error == null) error = Error.OTHER;
        active = false;
    }

    /** A round runs that hasn't read the policy yet. */
    public synchronized boolean reading() {
        return active && checkedAt == 0;
    }

    /** The person pressed the button. */
    public synchronized Need ask(long now) {
        if (look(now).state == State.BUSY) return Need.NOTHING;
        result = null;
        again = false;
        if (active) {
            asked = number;
            askedAt = now;
            // It has read the policy already and still installs: what changed since comes right after.
            again = checkedAt != 0;
            return again ? Need.ROUND_AFTER_THIS : Need.NOTHING;
        }
        if (asked != 0 && now - askedAt >= 0 && now - askedAt < EVERY_MS && number >= asked && error == null) {
            asked = number;
            return Need.NOTHING;
        }
        asked = number + 1;
        askedAt = now;
        return Need.ROUND;
    }

    /** The round can't start: the device has no network. */
    public synchronized void offline(long now) {
        if (result == null && asked > number) end(new Look(State.FAILED, Error.UNREACHABLE, 0, 0, false), now);
    }

    /** How the person's check stands now. */
    public synchronized Look look(long now) {
        if (asked == 0) return NONE;
        if (result == null) {
            if (number < asked) {
                if (now - askedAt < START_MS) return BUSY;
                end(new Look(State.FAILED, Error.WAITING, 0, 0, false), now);
            } else if (checkedAt != 0) {
                end(new Look(State.DONE, null, checkedAt, changes, again), now);
            } else if (error != null) {
                end(new Look(State.FAILED, error, 0, 0, false), now);
            } else {
                return BUSY;
            }
        }
        // A good result goes after a while; a failure once a later round has read the policy.
        boolean over = result.state == State.DONE ? now - resultAt >= SHOWN_MS : checkedAt > resultAt;
        return over ? NONE : result;
    }

    private void end(Look l, long now) {
        result = l;
        resultAt = now;
    }

    /** How many settings differ between two merged policies. */
    public static int changes(PolicyMerge.Result before, PolicyMerge.Result after) {
        Map<String, String> old = byKey(before);
        int n = 0;
        for (Map.Entry<String, String> e : byKey(after).entrySet()) {
            if (!e.getValue().equals(old.remove(e.getKey()))) n++;
        }
        return n + old.size();
    }

    private static Map<String, String> byKey(PolicyMerge.Result r) {
        Map<String, String> out = new HashMap<>();
        for (PolicyMerge.Merged m : r.settings) {
            out.put(m.setting.type + "#" + m.setting.id, B64.sha256Hex(Jcs.canonicalize(m.setting.toJson())));
        }
        return out;
    }

    /** The kind of failure, for a sentence people understand. */
    public static Error kind(Throwable e) {
        boolean io = false;
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof SyncEngine.Busy) return Error.BUSY;
            if (t instanceof SyncEngine.Unauthorized) return Error.REFUSED;
            if (t instanceof CertificateException) return Error.CERTIFICATE;
            io |= t instanceof IOException;
        }
        return io ? Error.UNREACHABLE : Error.OTHER;
    }
}
