// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Automatic sign-out: after auth.idle_minutes without using the console (in any of its tabs), and at
// the end of the session (auth.session_hours). auth.idle_warn_minutes before either, a notice says so;
// for the idle timeout it offers to stay signed in. The server enforces both by itself; this only
// warns in time and leaves before a refused call would.
import { useEffect, useState } from "react";
import { Clock, LogOut } from "lucide-react";
import { api, lastActive, noteActivity, onActivity, signOut } from "./api";
import { fmtDateTime, t, tn } from "./i18n";
import { Note } from "./ui";

/** `session` of `GET /api/v1/me` (added 14 Dec 2026). */
export interface SessionTimes {
  expires_at: string;
  last_active_at: string;
  /** 0 = no idle timeout. */
  idle_minutes: number;
  warn_minutes: number;
}

export type SignOutReason = "idle" | "expired";

/** The server writes activity at most every 30 seconds and hears of it at most every 30 seconds,
 * so its view can be up to a minute behind: the console leaves that much earlier. */
const SERVER_LAG_MS = 60_000;

export interface Deadline {
  /** When the console signs out by itself. */
  at: number;
  reason: SignOutReason;
  /** When the notice appears. */
  warnAt: number;
}

/** When and why this session ends, given the last activity (ms). `hard` = also the session's own end. */
export function deadline(s: SessionTimes, active: number, hard = true): Deadline | null {
  const idle = s.idle_minutes > 0 ? active + s.idle_minutes * 60_000 - SERVER_LAG_MS : Infinity;
  const end = hard ? Date.parse(s.expires_at) : Infinity;
  if (!Number.isFinite(idle) && !Number.isFinite(end)) return null;
  const reason: SignOutReason = idle <= end ? "idle" : "expired";
  const at = Math.min(idle, end);
  // A warning longer than the idle timeout itself would show all the time.
  const warnMs = Math.min(s.warn_minutes * 60_000, reason === "idle" ? (s.idle_minutes * 60_000) / 2 : Infinity);
  return { at, reason, warnAt: at - warnMs };
}

/** The sign-in page's line for a tab the console signed out by itself. */
export function signOutReasonText(r: string | null): string | null {
  if (r === "idle") return t("You were signed out because the console wasn't used for a while. Sign in again to continue.");
  if (r === "expired") return t("Your session has ended. Sign in again to continue.");
  return null;
}

let leaving = false;
async function leave(reason: SignOutReason) {
  if (leaving) return;
  leaving = true;
  // The request takes the token before signOut() forgets it; give it a moment before reloading.
  const ended = api.post("/auth/logout").catch(() => undefined);
  signOut(reason);
  await Promise.race([ended, new Promise((r) => setTimeout(r, 2000))]);
  window.location.hash = "/";
  window.location.reload();
}

/** On every page while signed in with a session. `hard`: false while signed in as another account,
 * whose own end the impersonation banner handles. */
export function SessionTimeout({ session, hard = true }: { session: SessionTimes; hard?: boolean }) {
  const [active, setActive] = useState(lastActive());
  const [now, setNow] = useState(Date.now());
  useEffect(() => onActivity(() => setActive(lastActive())), []);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  const d = deadline(session, active, hard);
  useEffect(() => {
    if (d && now >= d.at) void leave(d.reason);
  }, [d, now]);
  if (!d || now < d.warnAt || now >= d.at) return null;
  const minutes = Math.max(1, Math.ceil((d.at - now) / 60_000));
  const seconds = Math.ceil((d.at - now) / 1000);
  const left = seconds < 120 ? tn(seconds, "{n} second", "{n} seconds") : tn(minutes, "{n} minute", "{n} minutes");
  return (
    <div className="session-timeout" role="alert">
      <Note tone="bad">
        {d.reason === "idle" ? (
          <>
            <strong>{t("You will be signed out in {left} because the console isn't being used.", { left })}</strong>{" "}
            <button className="primary" onClick={() => noteActivity()}>
              <Clock aria-hidden="true" />
              {t("Stay signed in")}
            </button>
          </>
        ) : (
          <>
            <strong>{t("Your session ends at {time}. Save your work, then sign in again.", { time: fmtDateTime(d.at) })}</strong>{" "}
            <button onClick={() => void leave("expired")}>
              <LogOut aria-hidden="true" />
              {t("Sign in again now")}
            </button>
          </>
        )}
      </Note>
    </div>
  );
}
