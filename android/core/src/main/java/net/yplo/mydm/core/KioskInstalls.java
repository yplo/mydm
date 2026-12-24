// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * What the kiosk home screen's bar says about app installs (docs/design/android-kiosk-launcher3.md,
 * "Build spec: kiosk home screen options"): running installs first, then how the last ones ended
 * for {@link #HOLD_MS}, then what waits for a network. Kept in memory only. No Android APIs, so the
 * JVM tests check it.
 */
public final class KioskInstalls {
    /** How long the end of an install stays in the bar. */
    public static final long HOLD_MS = 10_000;

    /** In the order the bar prefers them. */
    public enum Phase { INSTALLING, DOWNLOADING, FAILED, DONE, WAITING }

    /** One app in the bar. */
    public static final class Item {
        public final String pkg;
        public final String name;
        public final Phase phase;
        /** Downloaded part in percent, -1 when not known. */
        public final int percent;
        final long at;
        final int round;

        Item(String pkg, String name, Phase phase, int percent, long at, int round) {
            this.pkg = pkg;
            this.name = name;
            this.phase = phase;
            this.percent = percent;
            this.at = at;
            this.round = round;
        }

        boolean ended() {
            return phase == Phase.DONE || phase == Phase.FAILED;
        }
    }

    private final Map<String, Item> items = new LinkedHashMap<>();
    private int round;

    /** An app reached this phase at {@code now} (time since boot). */
    public synchronized void put(String pkg, String name, Phase phase, int percent, long now) {
        items.put(pkg, new Item(pkg, name, phase, percent, now, round));
    }

    /** Nothing to say about the app any more. */
    public synchronized void remove(String pkg) {
        items.remove(pkg);
    }

    /** A round of the agent starts: what still waits is reported again during it. */
    public synchronized void roundStarts() {
        round++;
    }

    /** The round is over: what no longer waits goes. */
    public synchronized void roundEnds() {
        items.values().removeIf(i -> i.phase == Phase.WAITING && i.round != round);
    }

    /** What the bar shows now, or null for no bar. */
    public synchronized Item shown(long now) {
        Item best = null;
        for (Iterator<Item> it = items.values().iterator(); it.hasNext(); ) {
            Item i = it.next();
            if (i.ended() && now - i.at >= HOLD_MS) it.remove();
            else if (best == null || i.phase.compareTo(best.phase) < 0
                    || (i.phase == best.phase && i.ended() && i.at > best.at)) best = i;
        }
        return best;
    }

    /** Milliseconds until an ended install leaves the bar, or -1 when none does by itself. */
    public synchronized long next(long now) {
        long n = -1;
        for (Item i : items.values()) {
            if (!i.ended()) continue;
            long left = Math.max(0, i.at + HOLD_MS - now);
            n = n < 0 ? left : Math.min(n, left);
        }
        return n;
    }

    /** The apps whose installer runs: greyed while they are updated. */
    public synchronized Set<String> installing() {
        Set<String> out = new HashSet<>();
        for (Item i : items.values()) if (i.phase == Phase.INSTALLING) out.add(i.pkg);
        return out;
    }
}
