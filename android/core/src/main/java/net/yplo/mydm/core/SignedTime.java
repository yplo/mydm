// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONObject;

import java.io.IOException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;

/**
 * Signed server time and wrong device clocks (docs/contracts/v1.md §33), the Java twin of
 * {@code mdm_core::signed_time}: the {@code timestamp} envelope is checked at the payload's own
 * time, for this device and nonce, never before the last-known-good time minus five minutes; the
 * clock is impossible before the build floor or the last-known-good time; {@link #decide} says
 * whether to set the clock under {@code mdm.signed_time@1}. Platform code asks the server
 * ({@link #ask}), sets the clock and reports {@code os.clock}.
 */
public final class SignedTime {
    private SignedTime() {
    }

    public static final String PATH = "/device/v1/time";
    public static final String RECOVER_PATH = "/device/v1/recover/time";
    public static final String SETTING = "mdm.signed_time@1";
    public static final long SLACK_SECONDS = 300;
    public static final long MAX_ROUND_TRIP_MS = 30_000;
    public static final long DEFAULT_MAX_SKEW = 300;
    /** No agent was built before this day. */
    public static final Instant EPOCH_FLOOR = Instant.parse("2026-11-01T00:00:00Z");

    /** A verified timestamp. */
    public static final class Stamp {
        public final Instant time;
        public final long manifestVersion;

        Stamp(Instant time, long manifestVersion) {
            this.time = time;
            this.manifestVersion = manifestVersion;
        }
    }

    /** Check a timestamp envelope (signature at its own time, device, nonce, not backwards). */
    public static Stamp verify(TrustStore trust, Envelope env, String deviceId, String nonce, Instant lastGood)
            throws VerifyException {
        if (!"timestamp".equals(env.type)) throw new VerifyException(VerifyException.Code.PAYLOAD, "not a timestamp envelope");
        JSONObject claimed = Envelope.parse(env.payloadBytes());
        Instant at;
        try {
            at = Instant.parse(claimed.getString("time"));
        } catch (RuntimeException e) {
            throw new VerifyException(VerifyException.Code.PAYLOAD, "timestamp without a time");
        }
        JSONObject p = Envelope.parse(trust.verify(env, at));
        if (p.optInt("v", 0) != 1) throw new VerifyException(VerifyException.Code.PAYLOAD, "unsupported timestamp version");
        if (!deviceId.equalsIgnoreCase(p.optString("device_id"))) throw new VerifyException(VerifyException.Code.WRONG_TARGET, "the timestamp names another device");
        if (!nonce.equals(p.optString("nonce"))) throw new VerifyException(VerifyException.Code.WRONG_TARGET, "the timestamp echoes another nonce");
        Instant time = Instant.parse(p.getString("time"));
        if (lastGood != null && time.isBefore(lastGood.minusSeconds(SLACK_SECONDS))) {
            throw new VerifyException(VerifyException.Code.DOWNGRADE, "the timestamp is before the last known good time");
        }
        return new Stamp(time, p.optLong("kid_manifest_version", 0));
    }

    /** The signed time plus half the round trip; refused after {@link #MAX_ROUND_TRIP_MS}. */
    public static Instant estimate(Stamp s, long roundTripMs) throws VerifyException {
        if (roundTripMs > MAX_ROUND_TRIP_MS) throw new VerifyException(VerifyException.Code.EXPIRED, "the answer took too long");
        return s.time.plusMillis(roundTripMs / 2);
    }

    /** The earliest build date of a version {@code yy.m.d} (the day before, UTC), not before the floor. */
    public static Instant buildFloor(String version) {
        try {
            String[] p = version.split("[-+]")[0].split("\\.");
            int yy = Integer.parseInt(p[0]);
            if (yy < 26 || yy > 99 || p.length < 3) return EPOCH_FLOOR;
            Instant t = LocalDate.of(2000 + yy, Integer.parseInt(p[1]), Integer.parseInt(p[2]))
                    .atStartOfDay(ZoneOffset.UTC).toInstant().minus(Duration.ofDays(1));
            return t.isAfter(EPOCH_FLOOR) ? t : EPOCH_FLOOR;
        } catch (RuntimeException e) {
            return EPOCH_FLOOR;
        }
    }

    /** The earliest it can be now: the build floor, or the last-known-good time plus time since. */
    public static Instant knownFloor(Instant build, Instant lastGood, long elapsedMs) {
        if (lastGood == null) return build;
        Instant t = lastGood.plusMillis(Math.max(0, elapsedMs));
        return t.isAfter(build) ? t : build;
    }

    public static boolean impossible(Instant system, Instant floor) {
        return system.isBefore(floor.minusSeconds(SLACK_SECONDS));
    }

    /**
     * Whether to set the clock: {@code "impossible"}, {@code "skew"} or null. Never with a working
     * time source or within the allowed difference.
     */
    public static String decide(JSONObject setting, boolean impossible, boolean hasTimeSource, long skewSeconds) {
        String mode = setting == null ? "impossible_only" : setting.optString("set_clock", "impossible_only");
        if (!mode.equals("when_no_time_source") && !mode.equals("never")) mode = "impossible_only";
        long max = setting == null ? DEFAULT_MAX_SKEW : setting.optLong("max_skew_seconds", DEFAULT_MAX_SKEW);
        max = Math.max(60, Math.min(86_400, max));
        if (mode.equals("never") || hasTimeSource) return null;
        if (Math.abs(skewSeconds) <= max) return null;
        if (impossible) return "impossible";
        return mode.equals("when_no_time_source") ? "skew" : null;
    }

    /** A fresh nonce: base64url of 32 random bytes. */
    public static String nonce() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return B64.encode(b);
    }

    /**
     * Ask the server (the recovery twin after 401/403) and verify. Returns the estimate, or null when
     * the server is older than §33. {@code uptimeMs} reads a clock no date change moves.
     */
    public static Instant ask(SyncEngine.Http http, TrustStore trust, String deviceId, Instant lastGood,
                              java.util.function.LongSupplier uptimeMs) throws IOException, VerifyException {
        String nonce = nonce();
        JSONObject body = new JSONObject().put("nonce", nonce);
        long start = uptimeMs.getAsLong();
        SyncEngine.Response r = http.post(PATH, body);
        if (r.status == 401 || r.status == 403) r = http.post(RECOVER_PATH, body);
        long rtt = uptimeMs.getAsLong() - start;
        if (r.status == 404 || r.status == 405) return null;
        if (r.status < 200 || r.status >= 300) throw new IOException("signed time: server answered " + r.status);
        Envelope env = Envelope.fromJson(new JSONObject(r.body).getJSONObject("timestamp"));
        return estimate(verify(trust, env, deviceId, nonce, lastGood), rtt);
    }
}
