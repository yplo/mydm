// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Server status in the console (PLAN.md, "First-run setup, recovery and system status in the web
// admin"). When an API call finds the server starting, restarting or unreachable, the console
// shows this overlay with live progress from the supervisor's /system/v1/status (served even while
// the admin API is down) and carries on by itself once the server runs again.

import { useEffect, useState } from "react";
import { t } from "./i18n";

export interface SystemStatus {
  v: number;
  state: string;
  version: string;
  since: number;
  step?: { name: string; service?: string; done: number; of: number; percent?: number };
  services: { name: string; running: boolean; restarts: number; failing: boolean }[];
  log: { at: number; text: string }[];
}

export const UNAVAILABLE_EVENT = "mydm:server-unavailable";

/** API error codes meaning the server, not the request, is the problem. */
export function isServerDown(status: number, code: string): boolean {
  return status === 503 && ["starting", "unavailable", "stopping"].includes(code);
}

export function notifyServerDown() {
  window.dispatchEvent(new Event(UNAVAILABLE_EVENT));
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
  const [down, setDown] = useState(false);
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [unreachable, setUnreachable] = useState(false);

  useEffect(() => {
    const on = () => setDown(true);
    window.addEventListener(UNAVAILABLE_EVENT, on);
    return () => window.removeEventListener(UNAVAILABLE_EVENT, on);
  }, []);

  useEffect(() => {
    if (!down) return;
    let stop = false;
    const tick = async () => {
      try {
        const r = await fetch("/system/v1/status", { cache: "no-store" });
        const s = (await r.json()) as SystemStatus;
        if (stop) return;
        setUnreachable(false);
        setStatus(s);
        if (s.state === "running") {
          // Back: reload so every page fetches fresh data and the session is checked again.
          window.location.reload();
        }
      } catch {
        if (!stop) setUnreachable(true);
      }
    };
    tick();
    const timer = setInterval(tick, 2000);
    return () => {
      stop = true;
      clearInterval(timer);
    };
  }, [down]);

  if (!down) return null;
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
                  {new Date(l.at * 1000).toLocaleTimeString()} {l.text}
                </li>
              ))}
          </ul>
        )}
        {status && <small className="hint">{t("Version {version}", { version: status.version })}</small>}
      </div>
    </div>
  );
}
