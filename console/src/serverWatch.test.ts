// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Slow or down: what happens to requests while the admin API doesn't answer (serverWatch.ts, api.ts).
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const store = new Map<string, string>();
const storage = { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) };
const reload = vi.fn();
Object.assign(globalThis, { sessionStorage: storage, localStorage: storage });
(globalThis as { window?: unknown }).window = { location: { reload, hash: "" }, addEventListener: () => {} };
(globalThis as { document?: unknown }).document = { documentElement: {}, querySelector: () => ({ getAttribute: () => "/assets/index-old.js" }) };

type Watch = typeof import("./serverWatch");
type Api = typeof import("./api");
let watch: Watch;
let api: Api["api"];

const json = (status: number, body: unknown, headers: Record<string, string> = {}) => new Response(JSON.stringify(body), { status, headers });
const refused = () => json(503, { error: { code: "unavailable", message: "The admin API isn't answering." } }, { "Retry-After": "5" });
const status = (state: string, api = { running: true, failing: false }) =>
  json(200, { v: 1, state, since: 0, services: [{ name: "mdm-api", restarts: 0, ...api }], log: [] });
const gone = () => Promise.reject(new TypeError("Load failed"));

/** The server's answers by kind of address; each may change while a test runs. */
let server: { api: () => Response | Promise<Response>; status: () => Response | Promise<Response>; versions: () => Response; page: string };
let calls: string[];
const count = (path: string) => calls.filter((c) => c.endsWith(path)).length;

beforeEach(async () => {
  vi.useFakeTimers();
  vi.resetModules();
  store.clear();
  reload.mockClear();
  calls = [];
  server = { api: () => json(200, { ok: 1 }), status: () => status("running"), versions: () => json(200, {}), page: "" };
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    calls.push(`${init?.method ?? "GET"} ${url}`);
    if (url === "/system/v1/status") return server.status();
    if (url === "/api/versions") return server.versions();
    if (url === "/") return new Response(server.page);
    return server.api();
  });
  watch = await import("./serverWatch");
  api = (await import("./api")).api;
});
afterEach(() => vi.useRealTimers());

/** Follows a promise without letting its failure go unhandled. */
function follow<T>(p: Promise<T>) {
  const r: { value?: T; error?: Error } = {};
  p.then((v) => (r.value = v), (e: Error) => (r.error = e));
  return r;
}
const phases = () => {
  const seen: string[] = [];
  watch.onWatch(() => seen.push(watch.watchState().phase));
  return seen;
};

describe("a slow server", () => {
  it("is never called down: the read waits and finishes by itself", async () => {
    const seen = phases();
    server.api = refused;
    server.versions = refused;
    server.status = () => status("degraded");
    const r = follow(api.get("/devices"));
    await vi.advanceTimersByTimeAsync(5_000);
    expect(watch.watchState().phase).toBe("busy");
    expect(r).toEqual({});
    server.api = () => json(200, { items: [] });
    server.status = () => status("running");
    await vi.advanceTimersByTimeAsync(3_000);
    expect(r.value).toEqual({ items: [] });
    expect(seen).not.toContain("down");
    expect(reload).not.toHaveBeenCalled();
  });

  it("isn't noticed at all when it answers again before the check", async () => {
    const seen = phases();
    let first = true;
    server.api = () => (first ? ((first = false), refused()) : json(200, 1));
    const r = follow(api.get("/me"));
    await vi.advanceTimersByTimeAsync(1_000);
    expect(r.value).toBe(1);
    expect(seen).not.toContain("busy");
    expect(seen).not.toContain("down");
  });

  it("asks again after a broken connection, but not for ever", async () => {
    server.api = gone;
    const r = follow(api.get("/me"));
    await vi.advanceTimersByTimeAsync(20_000);
    expect(r.error?.message).toContain("took too long");
    expect(count("/api/v1/me")).toBe(3);
    expect(watch.watchState().phase).toBe("ok");
  });

  it("asks again when a proxy gave up waiting", async () => {
    let first = true;
    server.api = () => (first ? ((first = false), new Response("<html>504</html>", { status: 504 })) : json(200, 1));
    const r = follow(api.get("/me"));
    await vi.advanceTimersByTimeAsync(2_000);
    expect(r.value).toBe(1);
  });

  it("never sends a change twice: the form says what happened", async () => {
    server.api = gone;
    const r = follow(api.post("/policies", { name: "x" }));
    await vi.advanceTimersByTimeAsync(20_000);
    expect(r.error?.message).toContain("Check before you try again");
    expect(count("/api/v1/policies")).toBe(1);
  });

  it("keeps one read per address however often a page asks", async () => {
    server.api = refused;
    server.versions = refused;
    server.status = () => status("degraded");
    void follow(api.get("/jobs"));
    await vi.advanceTimersByTimeAsync(100);
    for (let i = 0; i < 10; i++) void follow(api.get("/jobs"));
    await vi.advanceTimersByTimeAsync(5_000);
    expect(count("/api/v1/jobs")).toBe(1);
  });

  it("counts as working when only another service has trouble", async () => {
    server.status = () => status("degraded");
    let first = true;
    server.api = () => (first ? ((first = false), gone()) : json(200, 1));
    const r = follow(api.get("/me"));
    await vi.advanceTimersByTimeAsync(2_000);
    expect(r.value).toBe(1);
  });
});

describe("a server that is down", () => {
  it("is reported at once when its process has ended or is starting", async () => {
    for (const s of [() => status("degraded", { running: false, failing: false }), () => status("degraded", { running: true, failing: true }), () => status("starting"), () => status("stopping")]) {
      server.api = refused;
      server.status = s;
      const r = follow(api.get("/me"));
      await vi.advanceTimersByTimeAsync(100);
      expect(watch.watchState().phase).toBe("down");
      server.api = () => json(200, 1);
      server.status = () => status("running");
      await vi.advanceTimersByTimeAsync(5_000);
      expect(watch.watchState().phase).toBe("ok");
      expect(r.value).toBe(1);
    }
  });

  it("is reported within 4 seconds when nothing answers", async () => {
    server.api = gone;
    server.status = gone;
    void follow(api.get("/me"));
    await vi.advanceTimersByTimeAsync(2_000);
    expect(watch.watchState().phase).toBe("checking");
    await vi.advanceTimersByTimeAsync(2_000);
    expect(watch.watchState()).toMatchObject({ phase: "down", unreachable: true });
  });

  it("is reported when the API runs but stays silent", async () => {
    server.api = refused;
    server.versions = refused;
    server.status = () => status("degraded");
    void follow(api.get("/me"));
    await vi.advanceTimersByTimeAsync(40_000);
    expect(watch.watchState().phase).toBe("busy");
    await vi.advanceTimersByTimeAsync(8_000);
    expect(watch.watchState()).toMatchObject({ phase: "down", unreachable: false });
  });

  it("keeps the page when it comes back, and offers a reload only for another version", async () => {
    for (const [page, updated] of [["index-old", false], ["index-new", true]] as const) {
      server.api = refused;
      server.status = () => status("starting");
      server.page = `<script type="module" crossorigin src="/assets/${page}.js"></script>`;
      void follow(api.get("/me"));
      await vi.advanceTimersByTimeAsync(3_000);
      server.api = () => json(200, 1);
      server.status = () => status("running");
      await vi.advanceTimersByTimeAsync(5_000);
      expect(watch.watchState().updated).toBe(updated);
      expect(reload).not.toHaveBeenCalled();
    }
  });
});

describe("errors of the request itself", () => {
  it("stay with the request", async () => {
    server.api = () => json(503, { error: { code: "unavailable", message: "MDM_KEK is not set" } });
    const r = follow(api.get("/keys"));
    await vi.advanceTimersByTimeAsync(100);
    expect(r.error?.message).toBe("MDM_KEK is not set");
    expect(count("/system/v1/status")).toBe(0);
  });

  it("dropping a search is no trouble", async () => {
    const drop = new AbortController();
    server.api = () => (drop.abort(), gone());
    const r = follow(api.get("/search", drop.signal));
    await vi.advanceTimersByTimeAsync(100);
    expect(r.error).toBeInstanceOf(TypeError);
    expect(watch.watchState().phase).toBe("ok");
  });
});

describe("the loading indicator", () => {
  it("goes by the oldest request", () => {
    const at = (age: number, reading = true) => ({ at: 100_000 - age, reading });
    expect(watch.measure([], 100_000)).toEqual({ slow: { level: 0, reading: true }, next: null });
    expect(watch.measure([at(200)], 100_000)).toEqual({ slow: { level: 0, reading: true }, next: 800 });
    expect(watch.measure([at(200), at(2_000, false)], 100_000)).toEqual({ slow: { level: 1, reading: false }, next: 4_000 });
    expect(watch.measure([at(7_000)], 100_000).slow.level).toBe(2);
  });

  it("appears while a request is slow and goes when it ends", async () => {
    server.api = () => new Promise((r) => setTimeout(() => r(json(200, 1)), 10_000));
    void follow(api.get("/apps"));
    await vi.advanceTimersByTimeAsync(900);
    expect(watch.slowness().level).toBe(0);
    await vi.advanceTimersByTimeAsync(200);
    expect(watch.slowness().level).toBe(1);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(watch.slowness().level).toBe(2);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(watch.slowness().level).toBe(0);
    expect(watch.watchState().phase).toBe("ok");
  });
});
