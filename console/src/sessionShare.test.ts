// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// One tab of the console under test; "the other tab" is a second BroadcastChannel on the same name.
const store = new Map<string, string>();
const storage = { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) };
const reload = vi.fn();
Object.assign(globalThis, { sessionStorage: storage, localStorage: storage });
(globalThis as { window?: unknown }).window = { ...(globalThis as { window?: object }).window, location: { reload, hash: "" }, dispatchEvent: () => true, addEventListener: () => {} };

const { actWith, authHeaders, getToken, idleSeconds, lastActive, noteActivity, setToken, shareSession, signOut, takeSignOutReason } = await import("./api");

type Msg = { type: string; id?: string; token?: string };
let other: BroadcastChannel;
let seen: Msg[];

const next = () => new Promise<Msg>((r) => other.addEventListener("message", (e) => r(e.data as Msg), { once: true }));

describe("sharing the session with new tabs", () => {
  beforeEach(() => {
    store.clear();
    reload.mockClear();
    seen = [];
    other = new BroadcastChannel("mydm.session");
    other.addEventListener("message", (e) => seen.push(e.data as Msg));
  });
  afterEach(() => other.close());

  it("a new tab takes the session of a signed-in tab", async () => {
    other.addEventListener("message", (e) => {
      const m = e.data as Msg;
      if (m.type === "ask") other.postMessage({ type: "give", id: m.id, token: "mdmses_own" });
    });
    expect(await shareSession(1000)).toBe(true);
    expect(getToken()).toBe("mdmses_own");
  });

  it("a new tab with no other tab signed in shows the sign-in page", async () => {
    expect(await shareSession(50)).toBe(false);
    expect(getToken()).toBeNull();
  });

  it("ignores an answer to another tab's question", async () => {
    other.addEventListener("message", (e) => {
      if ((e.data as Msg).type === "ask") other.postMessage({ type: "give", id: "someone-else", token: "x" });
    });
    expect(await shareSession(100)).toBe(false);
    expect(getToken()).toBeNull();
  });

  it("a signed-in tab answers with the own session, never the one as another account", async () => {
    setToken("mdmses_own");
    actWith("mdmses_theirs");
    await shareSession();
    const answer = next();
    other.postMessage({ type: "ask", id: "q1" });
    expect(await answer).toEqual({ type: "give", id: "q1", token: "mdmses_own" });
  });

  it("signing out tells the other tabs, and a tab with that session signs out too", async () => {
    setToken("mdmses_own");
    const told = next();
    signOut();
    expect(getToken()).toBeNull();
    expect(await told).toEqual({ type: "signout", token: "mdmses_own" });

    setToken("mdmses_own");
    other.postMessage({ type: "signout", token: "mdmses_own" });
    await vi.waitFor(() => expect(getToken()).toBeNull());
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it("a sign-out of another session leaves this tab alone", async () => {
    setToken("mdmses_mine");
    other.postMessage({ type: "signout", token: "mdmses_someone" });
    await new Promise((r) => setTimeout(r, 50));
    expect(getToken()).toBe("mdmses_mine");
  });

  it("an automatic sign-out tells the other tabs why", async () => {
    setToken("mdmses_own");
    const told = next();
    signOut("idle");
    expect(await told).toEqual({ type: "signout", token: "mdmses_own", reason: "idle" });
    expect(takeSignOutReason()).toBe("idle");
    expect(takeSignOutReason()).toBeNull();

    setToken("mdmses_own");
    other.postMessage({ type: "signout", token: "mdmses_own", reason: "expired" });
    await vi.waitFor(() => expect(getToken()).toBeNull());
    expect(takeSignOutReason()).toBe("expired");
  });

  it("requests say how long the person has been away, and activity in another tab counts", async () => {
    setToken("mdmses_own");
    expect(authHeaders()["X-MyDM-Idle"]).toMatch(/^\d+$/);
    const later = lastActive() + 5000;
    other.postMessage({ type: "active", at: later });
    await vi.waitFor(() => expect(lastActive()).toBe(later));
    expect(idleSeconds()).toBe(0);
  });

  it("activity here is passed to the other tabs", async () => {
    vi.stubGlobal("fetch", async () => ({ ok: true, status: 200, statusText: "", text: async () => "{}" }));
    setToken("mdmses_own");
    const told = next();
    const at = Date.now() + 60_000;
    noteActivity(at);
    expect(await told).toEqual({ type: "active", at });
  });
});
