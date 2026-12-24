// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Searching the feeds (docs/design/app-lifecycle-and-internal-app-store.md, "Search speed and
// progress"): the stored lists answer from the server, the other feeds through staging, whose
// search is followed while it runs and stopped when another one takes its place.
import { useEffect, useRef, useState } from "react";
import { CircleAlert, CircleCheck, Clock, LoaderCircle } from "lucide-react";
import { api } from "./api";
import { t, tn } from "./i18n";

export interface FeedState {
  feed_id: string;
  feed_name: string;
  state: "waiting" | "searching" | "done" | "failed" | "timed_out";
  /** The server searched its own copy of the feed's list. */
  stored?: boolean;
  found?: number;
  ms?: number;
  error?: string;
}

export interface Search<P> {
  id: string;
  query: string;
  status: "pending" | "done" | "failed";
  /** Filled as feeds answer, so also while the search runs. An older server has no `feeds`. */
  results?: { packages: P[]; feed_errors: string[]; feeds?: FeedState[] } | null;
  error?: string | null;
}

/** What to search for: the body of `POST /installed-apps/lookups`. */
export type SearchFor = Record<string, string | number | boolean | undefined>;

/** How long to wait after the last key before searching: a letter or two may be a slip or the start
 * of a word, and matches most of what there is. In scripts such as Chinese, two are often a name. */
export const typingPause = (q: string, usual: number) => (/^[\x20-\x7e]{1,2}$/.test(q.trim()) ? 1000 : usual);

/** How long to wait before looking again: soon at first, less often later. */
export const nextLook = (looks: number) => Math.min(1500, Math.round(250 * 1.4 ** looks));

/** Follow one search on staging. A new `want` (or leaving the page) stops the one before it;
 * `null` searches nothing. `again` asks the same once more. */
export function useSearch<P>(want: SearchFor | null): { search: Search<P> | null; err: string | null; busy: boolean; again: () => void } {
  const [search, setSearch] = useState<Search<P> | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [round, setRound] = useState(0);
  const key = want && JSON.stringify(want);
  useEffect(() => {
    setSearch(null);
    setErr(null);
    setBusy(!!key);
    if (!key) return;
    let live = true;
    let pending: string | null = null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const stop = (id: string) => void api.del(`/installed-apps/lookups/${id}`).catch(() => undefined);
    const failed = (e: Error) => live && (setErr(e.message), setBusy(false));
    const look = (id: string, looks: number) => {
      timer = setTimeout(() => {
        api
          .get<Search<P>>(`/installed-apps/lookups/${id}`)
          .then((s) => {
            if (!live) return;
            setSearch(s);
            if (s.status === "pending") return look(id, looks + 1);
            pending = null;
            setBusy(false);
          })
          .catch(failed);
      }, nextLook(looks));
    };
    api
      .post<Search<P>>("/installed-apps/lookups", JSON.parse(key))
      .then((s) => {
        if (!live) return stop(s.id);
        pending = s.id;
        setSearch(s);
        look(s.id, 0);
      })
      .catch(failed);
    return () => {
      live = false;
      clearTimeout(timer);
      if (pending) stop(pending);
    };
  }, [key, round]);
  return { search, err, busy, again: () => setRound((r) => r + 1) };
}

/** Like `useLoad`, for a search: `busy` while the answer to the current path is on its way (the
 * one before stays until then), and a request that is no longer wanted is dropped. */
export function useStored<T>(path: string | null): { data: T | null; err: string | null; busy: boolean; reload: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [answered, setAnswered] = useState<string | null>(null);
  const [round, setRound] = useState(0);
  const now = useRef(path);
  now.current = path;
  useEffect(() => {
    if (!path) return;
    const drop = new AbortController();
    api
      .get<T>(path, drop.signal)
      .then((d) => (setData(d), setErr(null)))
      .catch((e: Error) => !drop.signal.aborted && setErr(e.message))
      .finally(() => !drop.signal.aborted && setAnswered(path));
    return () => drop.abort();
  }, [path, round]);
  return { data, err, busy: !!path && answered !== path, reload: () => setRound((r) => r + 1) };
}

const over = (f: FeedState) => f.state !== "waiting" && f.state !== "searching";

/** How far a search is, in one line. */
export function searchLine(feeds: FeedState[], running: boolean): string {
  const done = feeds.filter(over).length;
  const found = feeds.reduce((n, f) => n + (f.found ?? 0), 0);
  const hits = tn(found, "{n} package found", "{n} packages found");
  if (running) return t("Searched {done} of {all} feeds, {found} so far", { done, all: feeds.length, found: hits });
  return `${tn(feeds.length, "Searched {n} feed", "Searched {n} feeds")}, ${hits}`;
}

function detail(f: FeedState): string {
  if (f.state === "waiting") return t("Waiting");
  if (f.state === "searching") return t("Searching…");
  if (f.state === "timed_out") return t("Timed out");
  if (f.state === "failed") return t("Failed");
  return tn(f.found ?? 0, "{n} found", "{n} found");
}

/** Each feed's part of a search. Feeds answered from the server's own lists are only counted: they
 * are done at once and there may be dozens. */
export function SearchProgress({ search, busy }: { search: Search<unknown> | null; busy: boolean }) {
  const feeds = search?.results?.feeds ?? [];
  if (!feeds.length) return null;
  const shown = feeds.filter((f) => !f.stored || f.state === "failed");
  return (
    <div className="feed-search">
      <p className="muted small-text" role="status">
        {busy && <LoaderCircle className="spin" size={14} aria-hidden="true" />} {searchLine(feeds, busy)}
      </p>
      {busy && <progress max={feeds.length} value={feeds.filter(over).length} aria-label={t("Feeds searched")} />}
      {shown.length > 0 && (
        <ul className="feed-states">
          {shown.map((f) => (
            <li key={f.feed_id} className={`feed-state-${f.state}`} title={f.error ?? (f.ms !== undefined ? t("Answered in {n} ms", { n: f.ms }) : undefined)}>
              {f.state === "searching" ? (
                <LoaderCircle className="spin" size={14} aria-hidden="true" />
              ) : f.state === "waiting" ? (
                <Clock size={14} aria-hidden="true" />
              ) : f.state === "done" ? (
                <CircleCheck size={14} aria-hidden="true" />
              ) : (
                <CircleAlert size={14} aria-hidden="true" />
              )}
              <span>{f.feed_name}</span> <span className="muted">{detail(f)}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
