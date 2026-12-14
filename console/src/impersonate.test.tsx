// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { renderToString } from "react-dom/server";

const store = new Map<string, string>();
const storage = { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) };
const reload = vi.fn();
Object.assign(globalThis, { sessionStorage: storage, localStorage: storage });
(globalThis as { window?: unknown }).window = { ...(globalThis as { window?: object }).window, location: { reload, hash: "" }, dispatchEvent: () => true, addEventListener: () => {} };

const { actWith, api, backToOwn, getToken, setToken } = await import("./api");

const answer = (status: number) =>
  vi.stubGlobal("fetch", async () => ({ ok: false, status, statusText: "", text: async () => "{}" }));

describe("signing in as another account", () => {
  beforeEach(() => {
    store.clear();
    reload.mockClear();
  });

  it("keeps the own session to return to", () => {
    setToken("own");
    actWith("theirs");
    expect(getToken()).toBe("theirs");
    expect(backToOwn()).toBe(true);
    expect(getToken()).toBe("own");
    expect(backToOwn()).toBe(false);
  });

  it("signing out forgets both", () => {
    setToken("own");
    actWith("theirs");
    setToken(null);
    expect(backToOwn()).toBe(false);
    expect(getToken()).toBeNull();
  });

  it("falls back to the own session when the other one ends, also with several calls under way", async () => {
    setToken("own");
    actWith("theirs");
    answer(401);
    await Promise.allSettled([api.get("/devices"), api.get("/me"), api.get("/audit")]);
    expect(getToken()).toBe("own");
    expect(reload).toHaveBeenCalledTimes(1);
    // The own session refused too: signed out.
    await Promise.allSettled([api.get("/me")]);
    expect(getToken()).toBeNull();
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it("the banner names the account, its role and the way back", async () => {
    const { ImpersonationBanner } = await import("./impersonate");
    const html = renderToString(<ImpersonationBanner as={{ user_id: "1", username: "ben", until: "2026-12-12T12:00:00Z" }} role="helpdesk" />);
    expect(html).toContain("You are signed in as ben (helpdesk).");
    expect(html).toContain("Return to my account");
  });
});
