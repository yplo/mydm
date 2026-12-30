// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Slow or down? (docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md, "Slow is not down"). When a
// request gets no answer from the admin API, this module asks the supervisor (/system/v1/status, served
// even while the API is down) what is going on. While the API's process runs, the server is only busy:
// reads wait and are asked again (api.ts) and the page shows that it is loading. Only a server that is
// starting, stopping, failing, silent for long or out of reach counts as down (systemStatus.tsx).
// Also counts the requests under way, for the loading indicator.

export interface SystemStatus {
  v: number;
  state: string;
  since: number;
  step?: { name: string; service?: string; done: number; of: number; percent?: number };
  services: { name: string; running: boolean; restarts: number; failing: boolean }[];
  log: { at: number; text: string }[];
}

/** `checking`: a request failed and nobody knows why yet. */
export type Phase = "ok" | "checking" | "busy" | "down";

export interface WatchState {
  phase: Phase;
  status: SystemStatus | null;
  /** Nothing answers at all, not even the supervisor. */
  unreachable: boolean;
  /** The server came back with another version of the console than this page runs. */
  updated: boolean;
}

/** Out of reach for this long (and asked at least twice) is down. */
export const UNREACHABLE_MS = 3_000;
/** A running API that answers nothing for this long is not just busy. */
export const BUSY_MS = 45_000;
/** How long one status check may take on a busy server. */
const CHECK_MS = 8_000;
const API = "mdm-api";

let state: WatchState = { phase: "ok", status: null, unreachable: false, updated: false };
const listeners = new Set<() => void>();
let waiting: (() => void)[] = [];

export function watchState(): WatchState {
  return state;
}

export function onWatch(f: () => void): () => void {
  listeners.add(f);
  return () => void listeners.delete(f);
}

function set(next: Partial<WatchState>) {
  state = { ...state, ...next };
  listeners.forEach((f) => f());
}

/** What the supervisor's status says about a request the API didn't answer. */
export function judge(s: SystemStatus): "back" | "busy" | "down" {
  if (s.state === "running") return "back";
  if (s.state !== "degraded") return "down";
  const api = s.services.find((x) => x.name === API);
  return api && api.running && !api.failing ? "busy" : "down";
}

/** The admin API didn't answer: find out why. Resolves once it answers again. */
export function serverBack(): Promise<void> {
  const back = new Promise<void>((resolve) => waiting.push(resolve));
  if (state.phase === "ok") {
    set({ phase: "checking" });
    void watch();
  }
  return back;
}

async function ask(path: string): Promise<Response> {
  const drop = new AbortController();
  const timer = setTimeout(() => drop.abort(), CHECK_MS);
  try {
    const r = await fetch(path, { cache: "no-store", signal: drop.signal });
    if (!r.ok) throw new Error(String(r.status));
    return r;
  } finally {
    clearTimeout(timer);
  }
}

async function watch() {
  const since = Date.now();
  let misses = 0;
  let wasDown = false;
  for (;;) {
    try {
      const status = (await (await ask("/system/v1/status")).json()) as SystemStatus;
      misses = 0;
      let is = judge(status);
      // Another service's trouble also makes the server "degraded": ask the API itself.
      if (is === "busy" && (await ask("/api/versions").then(() => true, () => false))) is = "back";
      if (is === "back") break;
      const down: boolean = is === "down" || wasDown || Date.now() - since >= BUSY_MS;
      wasDown = down;
      set({ phase: down ? "down" : "busy", status, unreachable: false });
    } catch {
      misses++;
      if (wasDown || (misses > 1 && Date.now() - since >= UNREACHABLE_MS)) {
        wasDown = true;
        set({ phase: "down", unreachable: true });
      }
    }
    await new Promise((r) => setTimeout(r, wasDown ? 2000 : 1000));
  }
  set({ phase: "ok", status: null, unreachable: false });
  const go = waiting;
  waiting = [];
  go.forEach((f) => f());
  if (wasDown) void lookForUpdate();
}

/** The console's main script named in a page of it. */
export function mainScript(html: string): string | null {
  return /<script[^>]*\ssrc="([^"]*\/assets\/[^"]+\.js)"/.exec(html)?.[1] ?? null;
}

/** After a restart the server may serve a newer console. The page isn't reloaded by itself, because
 * that would throw away what somebody typed: it says so and offers the reload. */
async function lookForUpdate() {
  try {
    const now = mainScript(await (await ask("/")).text());
    const mine = document.querySelector('script[type="module"][src]')?.getAttribute("src");
    if (now && mine && now !== mine) set({ updated: true });
  } catch {
    // Not important enough for an error: the next reload brings the new console.
  }
}

// ---- requests under way ----

/** `slow` after this long: the bar at the top. */
export const SLOW_MS = 1_000;
/** ... and after this long, words too. */
export const VERY_SLOW_MS = 6_000;

export type Slowness = { level: 0 | 1 | 2; reading: boolean };

const open = new Set<{ at: number; reading: boolean }>();
let slow: Slowness = { level: 0, reading: true };
let slowTimer: ReturnType<typeof setTimeout> | null = null;

export function slowness(): Slowness {
  return slow;
}

/** How slow the oldest of these requests is, and when that changes next (null: not by itself). */
export function measure(requests: Iterable<{ at: number; reading: boolean }>, now: number): { slow: Slowness; next: number | null } {
  let oldest: { at: number; reading: boolean } | null = null;
  for (const r of requests) if (!oldest || r.at < oldest.at) oldest = r;
  if (!oldest) return { slow: { level: 0, reading: true }, next: null };
  const age = now - oldest.at;
  const level = age >= VERY_SLOW_MS ? 2 : age >= SLOW_MS ? 1 : 0;
  return { slow: { level, reading: oldest.reading }, next: level === 2 ? null : (level ? VERY_SLOW_MS : SLOW_MS) - age };
}

function remeasure() {
  if (slowTimer) clearTimeout(slowTimer);
  slowTimer = null;
  const m = measure(open, Date.now());
  if (m.next !== null) slowTimer = setTimeout(remeasure, m.next);
  if (m.slow.level === slow.level && m.slow.reading === slow.reading) return;
  slow = m.slow;
  listeners.forEach((f) => f());
}

/** A request starts; call the answer when it has ended. */
export function requestStarts(reading: boolean): () => void {
  const r = { at: Date.now(), reading };
  open.add(r);
  if (open.size === 1) remeasure();
  return () => {
    open.delete(r);
    remeasure();
  };
}
