// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { deadline, signOutReasonText, type SessionTimes } from "./sessionTimeout";

const MIN = 60_000;
const now = Date.parse("2026-12-14T12:00:00Z");
const s = (over: Partial<SessionTimes> = {}): SessionTimes => ({
  expires_at: "2026-12-14T20:00:00Z",
  last_active_at: "2026-12-14T12:00:00Z",
  idle_minutes: 30,
  warn_minutes: 2,
  ...over,
});

describe("automatic sign-out", () => {
  it("ends after the idle timeout, a minute early for the server's lag, and warns before", () => {
    const d = deadline(s(), now)!;
    expect(d.reason).toBe("idle");
    expect(d.at).toBe(now + 29 * MIN);
    expect(d.warnAt).toBe(now + 27 * MIN);
  });

  it("ends with the session when that comes first, and that can't be extended", () => {
    const d = deadline(s({ expires_at: "2026-12-14T12:10:00Z" }), now)!;
    expect(d.reason).toBe("expired");
    expect(d.at).toBe(now + 10 * MIN);
    // Activity moves the idle end only.
    expect(deadline(s({ expires_at: "2026-12-14T12:10:00Z" }), now + 5 * MIN)!.at).toBe(now + 10 * MIN);
  });

  it("without an idle timeout only the session's end counts; signed in as another account, neither", () => {
    expect(deadline(s({ idle_minutes: 0 }), now)!.reason).toBe("expired");
    expect(deadline(s({ idle_minutes: 0 }), now, false)).toBeNull();
    expect(deadline(s(), now, false)!.reason).toBe("idle");
  });

  it("a warning longer than the idle timeout is cut to half of it", () => {
    const d = deadline(s({ idle_minutes: 4, warn_minutes: 10 }), now)!;
    expect(d.at - d.warnAt).toBe(2 * MIN);
  });

  it("the sign-in page says why", () => {
    expect(signOutReasonText("idle")).toContain("wasn't used");
    expect(signOutReasonText("expired")).toContain("ended");
    expect(signOutReasonText(null)).toBeNull();
  });
});
