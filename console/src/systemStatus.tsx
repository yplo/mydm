// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Server status in the console (docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md). A slow load
// shows a bar at the top, and words when it takes long. Only when the server is down (serverWatch.ts
// decides) does an overlay cover the page, with live progress from the supervisor's /system/v1/status.
// Both go away by themselves, and the page is never reloaded: what somebody typed stays.

import { useSyncExternalStore } from "react";
import { fmtTime, t } from "./i18n";
import { onWatch, slowness, watchState, type Phase, type Slowness, type SystemStatus, type WatchState } from "./serverWatch";

/** Whether an answer means that the admin API didn't get to the request. The supervisor answers for it
 * with one of three codes and `Retry-After`; the API itself also says `unavailable` (no key-encryption
 * key, an identity provider that doesn't answer), without that header: that is the request's own error. */
export function isServerDown(status: number, code: string, retryAfter: boolean): boolean {
  return status === 503 && retryAfter && ["starting", "unavailable", "stopping"].includes(code);
}

function title(state: string): string {
  switch (state) {
    case "degraded":
      return t("The server isn't working properly");
    case "stopping":
      return t("The server is restarting");
    default:
      return t("The server is starting");
  }
}

/** Overlay shown while the server is down; renders nothing otherwise. */
export function ServerStatusOverlay() {
  const w = useSyncExternalStore(onWatch, watchState, watchState);
  return w.phase === "down" ? <DownCard status={w.status} unreachable={w.unreachable} /> : null;
}

export function DownCard({ status, unreachable }: { status: SystemStatus | null; unreachable: boolean }) {
  const step = status?.step;
  return (
    <div className="server-down" role="alertdialog" aria-live="polite" aria-label={t("Server status")}>
      <div className="server-down-card">
        <h2>{unreachable ? t("Can't reach the server") : title(status?.state ?? "starting")}</h2>
        <p className="hint">
          {unreachable
            ? t("The server or the network is down. This page keeps trying and continues by itself.")
            : t("The web admin continues by itself when the server is ready. Unsaved changes on this page are kept.")}
        </p>
        {step && (
          <div className="server-down-step">
            <div>{step.name}</div>
            <progress max={step.of || undefined} value={step.of ? step.done : undefined} />
            {step.of > 0 && (
              <small className="hint">
                {t("{done} of {total}", { done: step.done, total: step.of })}
              </small>
            )}
          </div>
        )}
        {status && (
          <ul className="server-down-log">
            {status.log
              .slice(-6)
              .reverse()
              .map((l, i) => (
                <li key={i}>
                  {fmtTime(l.at * 1000)} {l.text}
                </li>
              ))}
          </ul>
        )}
      </div>
    </div>
  );
}

/** What the loading indicator says; null for the bar alone. */
export function loadingText(phase: Phase, slow: Slowness): string | null {
  if (phase === "busy") return t("The server is busy. Still loading…");
  if (slow.level < 2) return null;
  return slow.reading ? t("Still loading…") : t("Still working…");
}

/** The bar at the top while something loads slowly, and the note that a newer console is ready. */
export function LoadingIndicator() {
  const w = useSyncExternalStore(onWatch, watchState, watchState);
  const slow = useSyncExternalStore(onWatch, slowness, slowness);
  return <LoadingView watch={w} slow={slow} />;
}

export function LoadingView({ watch, slow }: { watch: WatchState; slow: Slowness }) {
  const loading = watch.phase !== "down" && (watch.phase === "busy" || slow.level > 0);
  const text = loading ? loadingText(watch.phase, slow) : null;
  return (
    <>
      {loading && <div className="loading-bar" aria-hidden="true" />}
      <div className="loading-note" role="status">
        {text && (
          <span className="loading-pill">
            <span className="loading-spin" aria-hidden="true" />
            {text}
          </span>
        )}
        {!loading && watch.updated && (
          <span className="loading-pill">
            {t("The server was updated.")}
            <button type="button" onClick={() => window.location.reload()}>
              {t("Reload")}
            </button>
          </span>
        )}
      </div>
    </>
  );
}
