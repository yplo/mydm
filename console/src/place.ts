// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Where a person is on a page: the page of a list, a tab, a filter, a search. It survives a refresh and
// Back. What is chosen (page, tab, filter) goes in the address, so a copied link opens the same view:
// `#/policies?policies.page=3`. Its names have a dot, which tells them from a page's own query
// (`#/devices?seen=never`), and the router never sees them (`routeOf`). What is typed can be a person's
// name or a serial number, so it stays out of the address and goes in the browser's history entry.
// Never keep a secret, or text that is typed to be saved, with these.
import { useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore } from "react";
import { pageKey } from "./navTree";

const hash = () => (typeof window === "undefined" ? "" : (window.location?.hash ?? ""));
const isKept = (name: string) => name.includes(".");

function split(address: string): [string, URLSearchParams] {
  const s = address.replace(/^#\/?/, "");
  const at = s.indexOf("?");
  return at < 0 ? [s, new URLSearchParams()] : [s.slice(0, at), new URLSearchParams(s.slice(at + 1))];
}

/** The route in an address, without what this module keeps there. */
export function routeOf(address: string): string {
  const [path, q] = split(address);
  if (![...q.keys()].some(isKept)) return address.replace(/^#\/?/, "");
  for (const k of [...q.keys()]) if (isKept(k)) q.delete(k);
  return q.size ? `${path}?${q}` : path;
}

/** The value kept in an address under a name. */
export function keptIn(address: string, name: string): string | undefined {
  return split(address)[1].get(name) ?? undefined;
}

/** The address with a value kept under a name; undefined takes it out. */
export function withKept(address: string, name: string, value: string | undefined): string {
  const [path, q] = split(address);
  if (value === undefined) q.delete(name);
  else q.set(name, value);
  return q.size ? `#/${path}?${q}` : `#/${path}`;
}

// ---- the two stores ----

const listeners = new Set<() => void>();
const changed = () => listeners.forEach((f) => f());
const subscribe = (f: () => void) => {
  listeners.add(f);
  return () => void listeners.delete(f);
};

/** Searches of trees whose entries are addresses themselves: they stay while one is opened. */
const TREE = "tree.";

type Texts = Record<string, string>;
// Tests render pages without a browser, some with half a window.
const inBrowser = typeof window !== "undefined" && !!window.history && !!window.addEventListener;
const storedTexts = (): Texts | undefined => (inBrowser ? (window.history.state as { kept?: Texts } | null)?.kept : undefined);
let texts: Texts = storedTexts() ?? {};

function replace(address: string) {
  try {
    // No hashchange follows: the page stays as it is, with what is typed in its forms.
    window.history.replaceState({ ...(window.history.state as object | null), kept: texts }, "", address);
  } catch {
    // Safari refuses more than 100 changes in 30 seconds; the next one keeps it.
  }
}

if (inBrowser) {
  let before = pageKey(routeOf(hash()));
  window.addEventListener("hashchange", () => {
    const now = pageKey(routeOf(hash()));
    const own = storedTexts();
    if (own) texts = own;
    else {
      texts = now === before ? Object.fromEntries(Object.entries(texts).filter(([k]) => k.startsWith(TREE))) : {};
      if (Object.keys(texts).length) replace(hash());
    }
    before = now;
    changed();
  });
}

interface Store {
  read: (name: string) => string | undefined;
  write: (name: string, value: string | undefined) => void;
}

const ADDRESS: Store = {
  read: (name) => keptIn(hash(), name),
  write: (name, value) => {
    if (keptIn(hash(), name) === value) return;
    replace(withKept(hash(), name, value));
    changed();
  },
};

const TEXT: Store = {
  read: (name) => texts[name],
  write: (name, value) => {
    if (texts[name] === value) return;
    const { [name]: _, ...rest } = texts;
    texts = value === undefined ? rest : { ...rest, [name]: value };
    replace(hash() || "#/");
    changed();
  },
};

// Two lists of one name on a page: the first has the name, the others keep their place to themselves.
const owners = new Map<string, object>();

function useStore(store: Store, name: string): [string | undefined, (v: string | undefined) => void] {
  const [me] = useState(() => ({ page: pageKey(routeOf(hash())), last: store.read(name) }));
  const [mine, setMine] = useState(true);
  const [local, setLocal] = useState<string>();
  useLayoutEffect(() => {
    const id = `${store === TEXT ? "text" : "address"} ${name}`; // i18n-ignore
    const path = split(hash())[0];
    if (!owners.has(id)) owners.set(id, me);
    setMine(owners.get(id) === me);
    return () => {
      if (owners.get(id) !== me) return;
      owners.delete(id);
      // Closed while its page stays (a dialog, another tab): it opens at its start again.
      setTimeout(() => {
        if (!owners.has(id) && split(hash())[0] === path) store.write(name, undefined);
      });
    };
  }, [store, name, me]);
  const kept = useSyncExternalStore(
    subscribe,
    () => {
      // On the way to another page the old one keeps what it shows until it is gone.
      if (pageKey(routeOf(hash())) === me.page) me.last = store.read(name);
      return me.last;
    },
    () => undefined,
  );
  return mine ? [kept, (v) => store.write(name, v)] : [local, setLocal];
}

// ---- hooks for pages ----

/**
 * A choice kept in the address (a tab, a filter), like `useState`. `name` is `<page or list>.<what>`.
 * A value that isn't in `allowed` (a deleted group, an old link) counts as the fallback; leave
 * `allowed` undefined while the choices are still loading.
 */
export function useKept(name: string, fallback: string, allowed?: readonly string[] | null): [string, (v: string) => void];
export function useKept<T extends string>(name: string, fallback: T, allowed: readonly T[]): [T, (v: T) => void];
export function useKept(name: string, fallback: string, allowed?: readonly string[] | null): [string, (v: string) => void] {
  const [v, set] = useStore(ADDRESS, name);
  const known = v !== undefined && (!allowed || allowed.includes(v));
  return [known ? v : fallback, (x) => set(x === fallback ? undefined : x)];
}

/** A number of a fixed set, such as a period in days, kept in the address. */
export function useKeptNumber(name: string, fallback: number, allowed: readonly number[]): [number, (v: number) => void] {
  const [v, set] = useKept(name, String(fallback), allowed.map(String));
  return [Number(v), (n) => set(String(n))];
}

/** A tick kept in the address. */
export function useKeptFlag(name: string, fallback = false): [boolean, (v: boolean) => void] {
  const [v, set] = useKept(name, fallback ? "1" : "0", ["0", "1"]);
  return [v === "1", (b) => set(b ? "1" : "0")];
}

/** What is typed in a search box: kept over a refresh and Back, never in the address. */
export function useKeptText(name: string): [string, (v: string) => void] {
  const [v, set] = useStore(TEXT, name);
  return [v ?? "", (x) => set(x || undefined)];
}

/** Several filters of one list; its `q` is typed text, the rest are choices. The keys never change. */
export function useKeptFilters<T extends Record<string, string>>(name: string, fallback: T): [T, (v: T) => void] {
  const parts = Object.keys(fallback).map((k) => {
    // eslint-disable-next-line react-hooks/rules-of-hooks
    const [v, set] = k === "q" ? useKeptText(`${name}.q`) : useKept(`${name}.${k}`, fallback[k]);
    return { k, v, set };
  });
  return [Object.fromEntries(parts.map((p) => [p.k, p.v])) as T, (next) => parts.forEach((p) => next[p.k] !== p.v && p.set(next[p.k]))];
}

/** The rows before the open page of a list; the address has the page's number, from 1. */
export function useKeptOffset(list: string, limit: number): [number, (offset: number) => void] {
  const [v, set] = useStore(ADDRESS, `${list}.page`);
  const page = v && /^[1-9]\d{0,6}$/.test(v) ? Number(v) : 1;
  return [(page - 1) * limit, (o) => set(o < limit ? undefined : String(Math.floor(o / limit) + 1))];
}

/** The list got shorter, or an old link names a page it never had: open its last page. */
export function useLastPage(total: number | undefined, offset: number, limit: number, setOffset: (o: number) => void) {
  const last = total === undefined ? offset : Math.max(0, Math.ceil(total / limit) - 1) * limit;
  useEffect(() => {
    if (offset > last) setOffset(last);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [offset, last]);
}

/** The id of the last of these tops at or above the line: the part a person is looking at. */
export function partAt(parts: { id: string; top: number }[], line: number): string {
  const above = parts.filter((p) => p.top <= line);
  return above.length < 2 ? "" : above[above.length - 1].id;
}

/**
 * A long page whose parts (elements with an id and the class `anchor`) are scrolled to, not opened:
 * keeps the part at the top of the window, and goes back to it once the page is `ready`.
 */
export function useKeptPart(name: string, ready: boolean) {
  const [at, setAt] = useKept(name, "");
  const save = useRef(setAt);
  save.current = setAt;
  const first = useRef(at);
  useEffect(() => {
    if (!ready) return;
    const margin = (el: Element) => parseFloat(getComputedStyle(el).scrollMarginTop) || 0;
    // Parts above it still load and grow: hold it in place until then, or until the person moves.
    let holding = !!first.current;
    let tries = 0;
    const hold = () => {
      const el = holding && document.getElementById(first.current);
      if (el && Math.abs(el.getBoundingClientRect().top - margin(el)) > 4) el.scrollIntoView({ block: "start", behavior: "instant" });
      if (++tries > 20) release();
    };
    const timer = holding ? setInterval(hold, 200) : undefined;
    const release = () => {
      holding = false;
      clearInterval(timer);
    };
    if (holding) hold();
    let wait: ReturnType<typeof setTimeout> | undefined;
    const look = () => {
      clearTimeout(wait);
      if (holding) return;
      wait = setTimeout(() => {
        const parts = [...document.querySelectorAll("main .anchor[id]")];
        save.current(partAt(parts.map((el) => ({ id: el.id, top: el.getBoundingClientRect().top - margin(el) })), 8));
      }, 250);
    };
    const moves = ["wheel", "touchstart", "keydown", "pointerdown"];
    moves.forEach((m) => window.addEventListener(m, release, { passive: true }));
    window.addEventListener("scroll", look, { passive: true, capture: true });
    return () => {
      release();
      clearTimeout(wait);
      moves.forEach((m) => window.removeEventListener(m, release));
      window.removeEventListener("scroll", look, { capture: true });
    };
  }, [ready]);
}
