// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Package browser: what the feeds offer (Chocolatey, NuGet, winget, apt and F-Droid repositories),
// Google Play apps added by package name and the Windows Update products of the imported catalog;
// pick packages, from several feeds, and track them as apps (PLAN.md, "Upstream updates", package
// browser; "App catalog import from Google Play and F-Droid").
import { useEffect, useRef, useState } from "react";
import { Ban, Boxes, ClipboardList, FileSliders, ExternalLink, ListChecks, MonitorDown, Package, Plus, RefreshCw, Rss, Search, Smartphone, X } from "lucide-react";
import { api, ApiError } from "./api";
import { fail, Msg, useLoad, useServerPage, type Flash } from "./pages";
import { InnerLink, Empty, Note, Section, Status } from "./ui";
import { fmtDate, fmtDateTime, t, tn } from "./i18n";
import { ImportList, ImportResults, TrackById, type Feed, type ImportResult } from "./appUpdates";
import { Pager } from "./pager";
import { JsonToggle, usePageSize } from "./readable";
import { categoryLabel } from "./packageCategories";
import { pickKey, togglePick, type Pick } from "./packagePicks";
import { PortableTag } from "./feedPackage";
import { insteadInPolicy, open, type PackageMatch } from "./appFamilies";
import { PolicyFeedDialog, TrackDialog } from "./trackedApps";
import { AddToPolicyDialog, type CatalogApp } from "./apps";
import { WindowsCatalog } from "./osCatalog";
import { SearchProgress, typingPause, useSearch, useStored, type SearchFor } from "./feedSearch";
import { useKept, useKeptFlag, useKeptText, useLastPage } from "./place";

/** How many packages can be tracked in one go. */
const MAX_PICKS = 200;

/** A package as the browser lists it (from staging's search or an apt index). */
interface Pkg {
  feed_id: string;
  feed_name: string;
  feed_kind: string;
  id: string;
  name: string;
  latest_version?: string | null;
  publisher?: string | null;
  description?: string | null;
  homepage?: string | null;
  tracked?: string;
  /** The catalog app, when tracked. */
  app_id?: string;
  blocked?: string;
  /** The package says it is a portable version, without an installer. */
  portable?: boolean;
  /** The installer version of the same app, which goes before this portable one. */
  installer?: { feed_id: string; feed_name: string; package_id: string; name: string };
}

interface IndexState {
  release_date?: string | null;
  signed: boolean;
  packages: number;
  refreshed_at?: string | null;
  error?: string | null;
  requested_at?: string | null;
}

interface Suggestion {
  kind: "tracked" | "index" | "found" | "installed";
  picked?: boolean;
  feed_id?: string | null;
  feed_name?: string | null;
  package_id?: string | null;
  name: string;
  version?: string | null;
  publisher?: string | null;
  blocked?: string;
  portable?: boolean;
}

/** Whether a search asks for portable versions by name: they are shown then, as the server does. */
const asksPortable = (q: string) => /portable/i.test(q);

// Staging answers feed searches 40 at a time (the most the Chocolatey community feed gives).
const PAGE = 40;

const SUGGEST_KIND: Record<string, string> = {
  tracked: t("Tracked"),
  index: t("In the repository index"),
  found: t("Found by a search"),
  installed: t("Installed on devices"),
};

function when(s?: string | null) {
  return fmtDateTime(s);
}

/** A text field with a multiselect popup below it: suggestions from what the server holds
 * (`/app-updates/suggest`, optionally one feed's), each row ticks or unticks a package, and the
 * popup stays open so several can be picked. Opens on focus: with nothing typed it lists the
 * current picks, so they can be unticked. `onSubmit` (a feed's filter) adds a first row that
 * searches for the typed text, which Enter also does. */
function SuggestBox({
  picks,
  setPicks,
  onSearch,
  onSubmit,
  feedId,
  portable,
  value,
  setValue,
  label,
  placeholder,
  id,
}: {
  picks: Pick[];
  setPicks: (p: Pick[]) => void;
  /** An installed app without a known package: search for its name. */
  onSearch: (q: string) => void;
  onSubmit?: (q: string) => void;
  feedId?: string;
  /** Suggest portable versions of apps with an installer version too. */
  portable: boolean;
  value: string;
  setValue: (v: string) => void;
  label: string;
  placeholder: string;
  id: string;
}) {
  const [open, setOpen] = useState(false);
  const [list, setList] = useState<Suggestion[]>([]);
  // -1: the "search for" row (filters), or nothing chosen yet.
  const [active, setActive] = useState(-1);
  useEffect(() => {
    const q = value.trim();
    if (q.length < 2) {
      setList([]);
      return;
    }
    const drop = new AbortController();
    const timer = setTimeout(() => {
      api
        .get<Suggestion[]>(`/app-updates/suggest?q=${encodeURIComponent(q)}${feedId ? `&feed_id=${feedId}` : ""}${portable ? "" : "&hide_portable=true"}`, drop.signal)
        .then((s) => (setList(s), setActive(-1)))
        .catch(() => !drop.signal.aborted && setList([]));
    }, typingPause(q, 200));
    return () => {
      drop.abort();
      clearTimeout(timer);
    };
  }, [value, feedId, portable]);
  const isPicked = (s: Suggestion) => !!s.feed_id && !!s.package_id && picks.some((p) => pickKey(p) === pickKey({ feed_id: s.feed_id!, package_id: s.package_id! }));
  // Nothing typed: the current picks (of this feed, in a filter), to untick.
  const rows: Suggestion[] =
    value.trim().length < 2
      ? picks
          .filter((p) => !feedId || p.feed_id === feedId)
          .map((p) => ({ kind: "tracked", feed_id: p.feed_id, feed_name: p.feed_name, package_id: p.package_id, name: p.name ?? p.package_id, picked: true }) as Suggestion)
      : list;
  const toggle = (s: Suggestion) => {
    if (s.feed_id && s.package_id && !s.blocked) {
      setPicks(togglePick(picks, { feed_id: s.feed_id, feed_name: s.feed_name ?? "", package_id: s.package_id, name: s.name }, !isPicked(s)));
    } else if (!s.feed_id) {
      onSearch(s.name);
      setOpen(false);
    }
  };
  const submit = () => {
    onSubmit?.(value.trim());
    setOpen(false);
  };
  const searchRow = !!onSubmit && value.trim().length > 0;
  const shown = open && (rows.length > 0 || searchRow);
  return (
    <div className="suggest">
      <div className="searchbox">
        <Search size={16} aria-hidden="true" />
        <input
          className="search"
          role="combobox"
          aria-expanded={shown}
          aria-controls={id}
          aria-label={label}
          value={value}
          placeholder={placeholder}
          onChange={(e) => {
            setValue(e.target.value);
            setOpen(true);
          }}
          onFocus={() => setOpen(true)}
          onClick={() => setOpen(true)}
          onBlur={() => setTimeout(() => setOpen(false), 150)}
          onKeyDown={(e) => {
            const key = e.key;
            if (key === "ArrowDown") { // i18n-ignore
              setOpen(true);
              setActive((a) => Math.min(a + 1, rows.length - 1));
            } else if (key === "ArrowUp") setActive((a) => Math.max(a - 1, -1)); // i18n-ignore
            else if (key === "Escape") setOpen(false); // i18n-ignore
            else if (key === "Enter") { // i18n-ignore
              e.preventDefault();
              if (active >= 0 && rows[active]) toggle(rows[active]);
              else if (onSubmit) submit();
              else if (rows[0]) toggle(rows[0]);
            }
          }}
        />
      </div>
      {shown && (
        <ul className="suggest-list" id={id} role="listbox" aria-multiselectable="true">
          {searchRow && (
            <li
              role="option"
              aria-selected={active === -1}
              className={active === -1 ? "active" : ""}
              onMouseDown={(e) => {
                e.preventDefault();
                submit();
              }}
            >
              <span className="suggest-check">
                <Search size={14} aria-hidden="true" />
              </span>
              <span>{t("Search for “{q}”", { q: value.trim() })}</span>
            </li>
          )}
          {rows.map((s, i) => {
            const picked = isPicked(s);
            return (
              <li
                key={`${s.kind}:${s.feed_id ?? ""}:${s.package_id ?? s.name}`}
                role="option"
                aria-selected={picked}
                aria-disabled={!!s.blocked}
                className={(i === active ? "active " : "") + (s.blocked ? "disabled" : "")}
                onMouseDown={(e) => {
                  e.preventDefault();
                  setActive(i);
                  toggle(s);
                }}
              >
                <span className="suggest-check">
                  {s.feed_id && s.package_id ? <input type="checkbox" tabIndex={-1} readOnly checked={picked} disabled={!!s.blocked} aria-hidden="true" /> : <Search size={14} aria-hidden="true" />}
                </span>
                <span>
                  <strong>{s.name}</strong>
                  {s.package_id && s.package_id !== s.name && <span className="mono small-text"> {s.package_id}</span>}
                  {s.version && <span className="muted small-text"> {s.version}</span>}
                  {s.portable && <PortableTag />}
                  <div className="muted small-text">
                    {value.trim().length < 2 ? t("Picked") : (SUGGEST_KIND[s.kind] ?? s.kind)}
                    {s.feed_name ? ` · ${s.feed_name}` : ""}
                    {s.blocked ? ` · ${t("blocked by {pattern}", { pattern: s.blocked })}` : ""}
                    {!s.feed_id ? ` · ${t("search the feed for it")}` : ""}
                  </div>
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

/** The allow-list box: type a name, tick packages in the popup (several at once). */
function AllowListBox({ portable, picks, setPicks, onSearch }: { portable: boolean; picks: Pick[]; setPicks: (p: Pick[]) => void; onSearch: (q: string) => void }) {
  const [text, setText] = useState("");
  return (
    <SuggestBox
      id="allow-list-suggestions"
      portable={portable}
      picks={picks}
      setPicks={setPicks}
      onSearch={onSearch}
      value={text}
      setValue={setText}
      label={t("App name or package ID")}
      placeholder={t("Type an app name or package ID")}
    />
  );
}

/** One feed's packages: an index or catalog staging copied (apt, F-Droid, Chocolatey, winget
 * community), listed and searched on the server; other feeds searched by staging. */
function FeedPackages({ feed, direct, portable, setPortable, picks, setPicks, query, onAdd, onAddToPolicy, adding, onTrackPicks }: { feed: Feed; direct: boolean; portable: boolean; setPortable: (on: boolean) => void; picks: Pick[]; setPicks: (p: Pick[]) => void; query: string; onAdd: (p: Pick) => void; onAddToPolicy: (p: Pick, appId?: string) => void; adding: string | null; onTrackPicks: () => void; go?: (r: string) => void }) {
  // `all`: the packages of every feed's stored list at once; `direct`: some feeds have none and
  // are asked beside them.
  const all = feed.id === ALL;
  // Feeds whose whole index staging reads (apt, F-Droid): listed from the server.
  const hasIndex = all || feed.kind === "apt" || feed.kind === "rpm" || feed.kind === "alpine" || feed.kind === "freebsd" || feed.kind === "fdroid";
  // Feeds whose catalog staging copies for offline search (Chocolatey, winget community): listed
  // from the server once copied, searched live until then.
  const hasCatalog = feed.kind === "nuget_v2" || feed.kind === "winget_github";
  // Rows per page of the stored lists (search-only feeds page as staging's lookups do).
  const [size, setSize] = usePageSize("feedPackages", 50);
  // Kept per feed: another feed starts at its first page. Stored lists and lookups differ in page size.
  const place = `feed-${feed.id.slice(0, 8)}`;
  const [skipKept, setSkipKept] = useKept(`${place}.skip`, "0");
  const skip = /^\d{1,7}$/.test(skipKept) ? Number(skipKept) : 0;
  const setSkip = (n: number) => setSkipKept(String(n));
  const [category, setCategory] = useKept(`${place}.category`, "");
  const [submitted, setSubmitted] = useKeptText(place);
  const [input, setInput] = useState(submitted || query);
  const [msg, setMsg] = useState<Flash>(null);
  // Every package of this search, without the page.
  const listUrl = `${all ? "/feed-packages" : `/app-feeds/${feed.id}/packages`}?q=${encodeURIComponent(submitted)}${category ? `&category=${category}` : ""}${portable ? "" : "&hide_portable=true"}`;
  const {
    data: aptPage,
    err: aptErr,
    busy: reading,
    reload: reloadApt,
  } = useStored<{
    total: number;
    hidden_portable?: number;
    packages: Pkg[];
    index?: IndexState | null;
    categories?: { category: string; count: number }[];
  }>(
    hasIndex || hasCatalog
      ? `${listUrl}&skip=${skip}&limit=${size}`
      : null,
  );
  const catalogReady = hasCatalog && (aptPage?.index?.packages ?? 0) > 0;
  const isApt = hasIndex || catalogReady;
  // Whether to search live is known once the server said if it holds the catalog.
  const decided = hasIndex || !hasCatalog || aptPage !== null || aptErr !== null;
  const [sources] = useLoad<{ id: string; feed_id: string; package_id: string; app_id: string }[]>("/app-updates/sources", [adding]);
  const [blocks] = useLoad<{ pattern: string; feed_id?: string | null }[]>("/app-updates/blocklist");
  // A search asked for from outside (an installed app picked in the allow-list box).
  const asked = useRef("");
  useEffect(() => {
    if (asked.current === query) return;
    asked.current = query;
    setInput(query);
    setSubmitted(query);
    setSkip(0);
  }, [query]);
  // Other feeds: ask staging (it is the only part that reaches the internet) for the page of one
  // feed, or for what the feeds without a stored list find beside the lists.
  const text = submitted.trim();
  let want: SearchFor | null = null;
  if (all) {
    if (direct && text.length >= 2 && !category) want = { query: text, live_only: true };
  } else if (!isApt && decided && (text || !feed.kind.startsWith("winget"))) {
    want = { feed_id: feed.id, query: text || undefined, skip };
  }
  const { search: lookup, err: searchErr, busy: searching } = useSearch<Pkg>(want);
  const refresh = async () => {
    try {
      await api.post(`/app-feeds/${feed.id}/refresh`);
      setMsg(t("Staging reads the repository index again now. Reload in a minute."));
      setTimeout(reloadApt, 5000);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const fid = (p: Pkg) => (all ? p.feed_id : feed.id);
  const fname = (p: Pkg) => (all ? p.feed_name : feed.name);
  const source = (p: Pkg) => sources?.find((s) => s.feed_id === fid(p) && s.package_id.toLowerCase() === p.id.toLowerCase());
  const tracked = (p: Pkg) => p.tracked || source(p)?.id;
  const appOf = (p: Pkg) => p.app_id || source(p)?.app_id;
  const pick = (p: Pkg): Pick => ({ feed_id: fid(p), feed_name: fname(p), package_id: p.id, name: p.name });
  const blockedBy = (p: Pkg) => {
    if (p.blocked) return p.blocked;
    const re = (pat: string) => new RegExp("^" + pat.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$", "i");
    return blocks?.find((b) => (!b.feed_id || b.feed_id === fid(p)) && re(b.pattern).test(p.id))?.pattern;
  };
  const answers = lookup?.results?.packages ?? [];
  const found = portable || asksPortable(submitted) ? answers : answers.filter((p) => !p.installer || tracked(p));
  // Beside the lists: after the first page's rows, so nothing moves under the pointer.
  const pkgs: Pkg[] = isApt ? [...(aptPage?.packages ?? []), ...(skip === 0 ? found : [])] : found;
  const total = isApt ? aptPage?.total : undefined;
  const hidden = (isApt ? (aptPage?.hidden_portable ?? 0) : 0) + (!isApt || skip === 0 ? answers.length - found.length : 0);
  useLastPage(total, skip, size, setSkip);
  const pending = isApt ? reading : searching;
  const canPage = isApt || feed.kind.startsWith("nuget");
  const step = isApt ? size : PAGE;
  const more = isApt ? (total ?? 0) > skip + step : answers.length >= step;
  const selectable = pkgs.filter((p) => !tracked(p) && !blockedBy(p));
  const allPicked = selectable.length > 0 && selectable.every((p) => picks.some((x) => pickKey(x) === pickKey(pick(p))));
  const pickAll = () => {
    let next = picks;
    for (const p of selectable) next = togglePick(next, pick(p), !allPicked);
    setPicks(next);
  };
  // Every package of this search at once, as many as can be tracked in one go.
  const [allOf, setAllOf] = useState("");
  const shownUrl = useRef(listUrl);
  shownUrl.current = listUrl;
  const pickMatching = async () => {
    try {
      const r = await api.get<{ packages: Pkg[] }>(`${listUrl}&skip=0&limit=${MAX_PICKS}`);
      if (shownUrl.current !== listUrl) return;
      setPicks(r.packages.filter((p) => !tracked(p) && !blockedBy(p)).reduce((n, p) => togglePick(n, pick(p), true), picks));
      setAllOf(listUrl);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const offerAll = allPicked && total !== undefined && total > (aptPage?.packages.length ?? 0) && total <= MAX_PICKS && allOf !== listUrl;
  const idx = aptPage?.index;
  return (
    <>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          setSubmitted(input.trim());
          setSkip(0);
        }}
      >
        <SuggestBox
          id={`feed-filter-${feed.id}`}
          feedId={feed.id}
          portable={portable}
          picks={picks}
          setPicks={setPicks}
          onSearch={(q) => {
            setInput(q);
            setSubmitted(q);
            setSkip(0);
          }}
          onSubmit={(q) => {
            setSubmitted(q);
            setSkip(0);
          }}
          value={input}
          setValue={setInput}
          label={t("Search {feed}", { feed: feed.name })}
          placeholder={feed.kind.startsWith("winget") && !isApt ? t("Package ID or publisher (Mozilla.Firefox)") : t("Search, or leave empty to list everything")}
        />
        <button type="submit">{t("Search")}</button>
        {isApt && (aptPage?.categories?.length ?? 0) > 0 && (
          <select
            aria-label={t("Category")}
            value={category}
            onChange={(e) => {
              setCategory(e.target.value);
              setSkip(0);
            }}
          >
            <option value="">{t("All categories")}</option>
            {aptPage!.categories!.map((c) => (
              <option key={c.category} value={c.category}>
                {categoryLabel(c.category)} ({c.count})
              </option>
            ))}
          </select>
        )}
        {!all && (hasIndex || (hasCatalog && aptPage?.index !== undefined)) && (
          <button type="button" onClick={refresh}>
            <RefreshCw size={16} aria-hidden="true" /> {t("Read the index now")}
          </button>
        )}
      </form>
      {(all || feed.kind.startsWith("nuget") || feed.kind.startsWith("winget")) && (
        <div className="row">
          <label className="check">
            <input
              type="checkbox"
              checked={portable}
              onChange={(e) => {
                setPortable(e.target.checked);
                setSkip(0);
              }}
            />{" "}
            {t("Show portable versions")}
          </label>
          {hidden > 0 && <span className="muted small-text">{tn(hidden, "{n} portable version is hidden, because the app has an installer version.", "{n} portable versions are hidden, because the apps have an installer version.")}</span>}
        </div>
      )}
      {all && aptPage && (
        <p className="muted small-text">
          {t("Every feed's package list at once. Feeds that can only be searched (NuGet v3, winget REST) are asked when you search; lists are refreshed under Settings, App feeds.")}
        </p>
      )}
      {!all && isApt && idx && (
        <p className="muted small-text">
          {idx.refreshed_at
            ? t("{n} packages, index read {when}, {signature}.", {
                n: idx.packages,
                when: when(idx.refreshed_at),
                signature: hasCatalog
                  ? t("catalog copied for offline search")
                  : idx.signed
                    ? t("signature checked")
                    : feed.options?.package_signatures
                      ? t("each package's signature checked on download")
                      : t("unsigned repository (marked trusted)"),
              })
            : t("Staging hasn't read this repository's index yet.")}
        </p>
      )}
      {(isApt || hasCatalog) && idx?.error && <Note tone="bad">{idx.error}</Note>}
      {!all && isApt && !idx && aptPage && <Note>{t("Staging hasn't read this repository's index yet. It does so at its next round, or now with Read the index now.")}</Note>}
      {feed.kind === "fdroid" && (
        <p className="hint">{t("Tracked F-Droid apps are downloaded by staging, checked against the signed index (SHA-256 and signing certificate) and offered as android.applications@1 settings. Devices install them from the MDM, without Google Play.")}</p>
      )}
      {feed.kind.startsWith("winget") && !isApt && <p className="hint">{t("winget sources can't list everything: search by package ID (Publisher.App) or a name.")}</p>}
      {(aptErr || searchErr || lookup?.error) && <Note tone="bad">{aptErr || searchErr || lookup?.error}</Note>}
      {all ? (
        <SearchProgress search={lookup} busy={searching} />
      ) : (
        lookup?.results?.feed_errors.map((e) => (
          <Note key={e} tone="bad">
            {e}
          </Note>
        ))
      )}
      <div role="status">{pending && <Note>{isApt ? (text ? t("Searching the package lists…") : t("Loading…")) : t("Staging is asking the feed…")}</Note>}</div>
      {!pending && !searching && pkgs.length === 0 && (lookup || aptPage) && <Empty icon={Package}>{t("No packages match.")}</Empty>}
      {picks.length > 0 && (
        <div className="selection-bar" role="region" aria-label={t("Selected packages")}>
          <span>{tn(picks.length, "{n} package selected", "{n} packages selected")}</span>
          {offerAll && (
            <button type="button" onClick={pickMatching}>
              {t("Select all {n} matching", { n: total ?? 0 })}
            </button>
          )}
          <button className="primary" disabled={picks.length > MAX_PICKS || adding !== null} onClick={onTrackPicks}>
            <Plus size={16} aria-hidden="true" /> {tn(picks.length, "Track {n} app", "Track {n} apps")}
          </button>
          <button
            onClick={() => {
              setPicks([]);
              setAllOf("");
            }}
          >
            {t("Clear")}
          </button>
        </div>
      )}
      {pkgs.length > 0 && (
        <div className={`table-scroll${isApt && reading ? " stale" : ""}`} aria-busy={pending}>
          <table>
            <thead>
              <tr>
                <th>
                  <input type="checkbox" aria-label={t("Select every package on this page")} checked={allPicked} disabled={!selectable.length} onChange={pickAll} />
                </th>
                <th>{t("Package")}</th>
                <th>{t("Latest")}</th>
                {all && <th>{t("Feed")}</th>}
                <th>{feed.kind === "fdroid" ? t("Author") : t("Publisher")}</th>
                <th>{t("State")}</th>
              </tr>
            </thead>
            <tbody>
              {pkgs.map((p) => {
                const tr = tracked(p);
                const bl = blockedBy(p);
                const pk = pick(p);
                const key = pickKey(pk);
                const on = picks.some((x) => pickKey(x) === key);
                return (
                  <tr key={key} className={tr || bl ? "" : "click"} onClick={() => !tr && !bl && setPicks(togglePick(picks, pk, !on))}>
                    <td onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" aria-label={t("Select {name}", { name: p.name })} checked={on} disabled={!!tr || !!bl} onChange={() => setPicks(togglePick(picks, pk, !on))} />
                    </td>
                    <td>
                      <strong>{p.name}</strong> {p.portable && <PortableTag />}
                      {p.name !== p.id && <div className="mono small-text">{p.id}</div>}
                      {p.installer && <div className="muted small-text">{t("Installer version: {package} ({feed})", { package: p.installer.package_id, feed: p.installer.feed_name })}</div>}
                      {p.description && <div className="muted small-text clamp-2">{p.description}</div>}
                    </td>
                    <td className="mono small-text">{p.latest_version ?? "—"}</td>
                    {all && <td className="small-text">{p.feed_name}</td>}
                    <td className="small-text">{p.publisher?.replace(/\s*<[^>]*>/g, "") || "—"}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      {tr ? (
                        <div className="row">
                          {appOf(p) ? (
                            <InnerLink href={`#/app/${appOf(p)}`}>
                              <Status value="active" label={t("In the catalog")} />
                            </InnerLink>
                          ) : (
                            <Status value="active" label={t("In the catalog")} />
                          )}
                          <button disabled={adding !== null} onClick={() => onAddToPolicy(pk, appOf(p))} title={t("Put this app in a policy")}>
                            <FileSliders size={16} aria-hidden="true" /> {t("Add to policy")}
                          </button>
                        </div>
                      ) : bl ? (
                        <Status value="failed" label={t("Blocked: {pattern}", { pattern: bl })} />
                      ) : (
                        <div className="row">
                          <button disabled={adding !== null} onClick={() => onAdd(pk)} title={t("Track this app: it joins the catalog and its new versions are checked and approved")}>
                            <Plus size={16} aria-hidden="true" /> {adding === key ? t("Adding…") : t("Track app")}
                          </button>
                          <button disabled={adding !== null} onClick={() => onAddToPolicy(pk)} title={t("Track this app and put it in a policy")}>
                            <FileSliders size={16} aria-hidden="true" /> {t("Add to policy")}
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {canPage &&
        (isApt ? (
          <Pager offset={skip} limit={size} total={total ?? 0} onOffset={setSkip} onLimit={setSize} />
        ) : (
          // Staging asks the feed for one page at a time and the feed doesn't say how many there are.
          <Pager offset={skip} limit={step} shown={answers.length} hasNext={more} onOffset={setSkip} />
        ))}
      <Msg msg={msg} />
    </>
  );
}

interface Product {
  product: string;
  name: string;
  updates: number;
  newest?: string | null;
  classifications: { name: string; updates: number }[];
}

interface OsUpdate {
  update_id: string;
  kb?: string | null;
  title: string;
  classification_name?: string | null;
  published_at?: string | null;
}

const kbLabel = (kb?: string | null) => (kb ? `KB${kb}` : "—"); // i18n-ignore

/** Windows Update products, from the imported update catalog (wsusscn2.cab). */
function WsusProducts({ products }: { products: Product[] }) {
  const [filter, setFilter] = useKeptText("wsusProducts");
  const [chosenKept, setChosenKept] = useKept("wsusProducts.chosen", "");
  const chosen = chosenKept.split(",").filter((c) => products.some((p) => p.product === c));
  const setChosen = (list: string[]) => setChosenKept(list.join(","));
  const shown = products.filter((p) => !filter.trim() || p.name.toLowerCase().includes(filter.trim().toLowerCase()));
  const qs = `products=${encodeURIComponent(chosen.join(","))}`;
  const updates = useServerPage<OsUpdate>(chosen.length ? `/os-updates?${qs}` : null, "osUpdates");
  const toggle = (id: string) => setChosen(chosen.includes(id) ? chosen.filter((c) => c !== id) : [...chosen, id]);
  return (
    <>
      <p className="hint">{t("Products and classifications in the Windows update catalog you imported. Pick products to list their updates; approve updates under App updates.")}</p>
      <div className="searchbox">
        <Search size={16} aria-hidden="true" />
        <input className="search" value={filter} aria-label={t("Filter products")} placeholder={t("Filter products (Windows 11, Office…)")} onChange={(e) => setFilter(e.target.value)} />
      </div>
      {chosen.length > 0 && (
        <div className="chips">
          {chosen.map((c) => (
            <span key={c} className="chip">
              {products.find((p) => p.product === c)?.name ?? c}
              <button
                aria-label={t("Remove {name}", {
                  name: products.find((p) => p.product === c)?.name ?? c,
                })}
                onClick={() => toggle(c)}
              >
                <X size={12} aria-hidden="true" />
              </button>
            </span>
          ))}
        </div>
      )}
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th />
              <th>{t("Product")}</th>
              <th>{t("Updates")}</th>
              <th>{t("Classifications")}</th>
              <th>{t("Newest")}</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((p) => (
              <tr key={p.product} className="click" onClick={() => toggle(p.product)}>
                <td onClick={(e) => e.stopPropagation()}>
                  <input type="checkbox" aria-label={t("Select {name}", { name: p.name })} checked={chosen.includes(p.product)} onChange={() => toggle(p.product)} />
                </td>
                <td>
                  <strong>{p.name}</strong>
                </td>
                <td>{p.updates}</td>
                <td className="small-text">{p.classifications.map((c) => `${c.name} (${c.updates})`).join(", ")}</td>
                <td className="small-text">{fmtDate(p.newest)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {updates.err && <Note tone="bad">{updates.err}</Note>}
      {chosen.length > 0 && updates.data && (
        <>
          <h3>{tn(updates.data.total ?? updates.data.items.length, "{n} update", "{n} updates")}</h3>
          <table>
            <thead>
              <tr>
                <th>{t("KB")}</th>
                <th>{t("Title")}</th>
                <th>{t("Classification")}</th>
                <th>{t("Released")}</th>
              </tr>
            </thead>
            <tbody>
              {updates.data.items.map((u) => (
                <tr key={u.update_id}>
                  <td className="mono">{kbLabel(u.kb)}</td>
                  <td>{u.title}</td>
                  <td>{u.classification_name ?? "—"}</td>
                  <td className="small-text">{fmtDate(u.published_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {updates.pager}
        </>
      )}
    </>
  );
}

interface PlayEntry {
  app: { id: string; name: string; created_at: string };
  package: string;
  setting_type: string;
  setting: Record<string, unknown>;
}

interface PlayResult {
  input: string;
  package?: string;
  result: "added" | "exists" | "invalid";
  reason?: string;
}

const playUrl = (pkg: string) => `https://play.google.com/store/apps/details?id=${encodeURIComponent(pkg)}`; // i18n-ignore

/** Google Play apps: added by package name or Play link, never fetched from Google. */
function PlayApps() {
  const [list, err, reload] = useLoad<PlayEntry[]>("/apps/play");
  const [text, setText] = useState("");
  const [results, setResults] = useState<PlayResult[] | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [filter, setFilter] = useKeptText("playApps");
  const add = async () => {
    try {
      const r = await api.post<{ added: number; results: PlayResult[] }>("/apps/play", { text });
      setResults(r.results);
      setMsg(t("{added} of {total} added to the app catalog.", { added: r.added, total: r.results.length }));
      if (r.added) setText("");
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const shown = (list ?? []).filter((p) => !filter.trim() || `${p.app.name} ${p.package}`.toLowerCase().includes(filter.trim().toLowerCase()));
  return (
    <>
      <p className="hint">
        {t(
          "Google Play has no public catalog to search or download from, so apps are added by package name: paste package names or Google Play links (play.google.com/store/apps/details?id=…), one per line. The server never contacts Google Play and never stores Play APKs. Devices get the app from the Play Store themselves: put it in a policy as an android.play_app@1 setting (offered in the device's app store, required or blocked). Required apps can't be installed silently without managed Google Play: the device asks the user to install them.",
        )}
      </p>
      <label className="field">
        <span className="label">{t("Package names or Google Play links")}</span>
        <textarea rows={4} className="mono" value={text} placeholder={"org.mozilla.firefox\nhttps://play.google.com/store/apps/details?id=com.microsoft.teams"} onChange={(e) => setText(e.target.value)} /> {/* i18n-ignore */}
      </label>
      <div className="row">
        <button className="primary" disabled={!text.trim()} onClick={add}>
          <Plus size={16} aria-hidden="true" /> {t("Add to the app catalog")}
        </button>
      </div>
      <Msg msg={msg} />
      {results?.some((r) => r.result === "invalid") && (
        <Note tone="bad">
          {t("Not added: {lines}", {
            lines: results
              .filter((r) => r.result === "invalid")
              .map((r) => r.input)
              .join(", "),
          })}
        </Note>
      )}
      {err && <Note tone="bad">{err}</Note>}
      {list && list.length === 0 && <Empty icon={Smartphone}>{t("No Google Play apps in the catalog yet.")}</Empty>}
      {list && list.length > 0 && (
        <>
          <div className="searchbox">
            <Search size={16} aria-hidden="true" />
            <input className="search" value={filter} aria-label={t("Filter apps")} placeholder={t("Filter apps")} onChange={(e) => setFilter(e.target.value)} />
          </div>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>{t("App")}</th>
                  <th>{t("Added")}</th>
                  <th>{t("Policy value")}</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((p) => (
                  <tr key={p.app.id}>
                    <td>
                      <strong>{p.app.name}</strong>
                      {p.app.name !== p.package && <div className="mono small-text">{p.package}</div>}
                      <a className="small-text" href={playUrl(p.package)} target="_blank" rel="noreferrer noopener">
                        <ExternalLink size={12} aria-hidden="true" /> {t("Open on Google Play")}
                      </a>
                    </td>
                    <td className="small-text">{fmtDate(p.app.created_at)}</td>
                    <td>
                      <span className="mono small-text">{p.setting_type}</span>
                      <JsonToggle value={p.setting} name="setting" pageKey="playSetting" />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </>
  );
}

/** Feeds grouped by type for the feed picker, groups in a fixed order, feeds by name. */
export function feedGroups<F extends { kind: string; name: string }>(feeds: F[]): [string, F[]][] {
  const order: [string, string[]][] = [
    [t("Windows (winget, Chocolatey, NuGet)"), ["winget_github", "winget_rest", "nuget_v2", "nuget_v3"]],
    [t("Debian and Ubuntu (apt)"), ["apt"]],
    [t("RHEL, Rocky, Alma and Fedora (yum/dnf)"), ["rpm"]],
    [t("Alpine (apk)"), ["alpine"]],
    [t("FreeBSD (pkg)"), ["freebsd"]],
    [t("Android (F-Droid)"), ["fdroid"]],
    [t("Kubernetes (Helm charts)"), ["helm"]],
  ];
  const out: [string, F[]][] = [];
  const known = new Set(order.flatMap(([, k]) => k));
  for (const [label, kinds] of order) {
    const list = feeds.filter((f) => kinds.includes(f.kind)).sort((a, b) => a.name.localeCompare(b.name));
    if (list.length) out.push([label, list]);
  }
  const rest = feeds.filter((f) => !known.has(f.kind));
  if (rest.length) out.push([t("Other feeds"), rest]);
  return out;
}

/** The id of the "All feeds" choice. */
const ALL = "all";

/** Apps > Add apps: what the feeds offer (every feed's list at once, then each feed, Google Play
 * and the Windows Update products). Add one app with its row's Add button (its page opens), or
 * tick several and add them together from the bar above the list. */
export function PackageBrowser({ go }: { go: (r: string) => void }) {
  const [feeds, ferr, reloadFeeds] = useLoad<Feed[]>("/app-feeds");
  const [tab, setTab] = useKept("addApps.feed", "");
  const [query, setQuery] = useState("");
  // Portable versions of apps that have an installer version are left out until asked for.
  const [portable, setPortable] = useKeptFlag("addApps.portable");
  const [picks, setPicks] = useState<Pick[]>([]);
  const [approval, setApproval] = useState("");
  const [results, setResults] = useState<ImportResult[] | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [adding, setAdding] = useState<string | null>(null);
  const [dialog, setDialog] = useState<CatalogApp | null>(null);
  const [feedChoice, setFeedChoice] = useState<{ pick: Pick; name: string; asked: PackageMatch; better: PackageMatch } | null>(null);
  const [choose, setChoose] = useState<{ name: string; packages: PackageMatch[] } | null>(null);
  const [products, setProducts] = useState<Product[] | null | "none">(null);
  const top = useRef<HTMLDivElement>(null);
  useEffect(() => {
    // The product list needs the Windows update catalog (and a server that has it).
    api
      .get<Product[]>("/os-updates/products")
      .then(setProducts)
      .catch((e) => setProducts(e instanceof ApiError && (e.status === 404 || e.status === 403) ? "none" : null));
  }, []);
  const enabled = feeds?.filter((f) => f.enabled) ?? [];
  const listed = enabled.some((f) => f.refreshable);
  // A feed that was removed or turned off since: the first one again.
  const there = !feeds || tab === "play" || (tab === "wsus" && products !== "none") || (tab === ALL && listed) || enabled.some((f) => f.id === tab);
  const current = (there && tab) || (listed ? ALL : enabled[0]?.id) || (products && products !== "none" ? "wsus" : "");
  const allFeed: Feed = { id: ALL, name: t("All feeds"), kind: "all", url: "", has_credential: false, poll_minutes: 0, trust_dates: true, enabled: true };
  const feed = current === ALL ? allFeed : enabled.find((f) => f.id === current);
  const importPicks = async (list: Pick[]) => {
    const r = await api.post<{ added: number; results: (ImportResult & { source_id?: string })[] }>("/app-updates/sources/import", {
      packages: list.map((p) => ({
        feed_id: p.feed_id,
        package_id: p.package_id,
        name: p.name !== p.package_id ? p.name : undefined,
      })),
      track: approval ? { approval } : undefined,
    });
    return r;
  };
  /** Track one package; returns its catalog app, or null when it wasn't added. */
  const trackOne = async (p: Pick): Promise<string | null> => {
    const r = await importPicks([p]);
    const res = r.results[0];
    if (!res?.source_id) {
      setResults(r.results);
      return null;
    }
    const s = await api.get<{ source: { app_id: string } }>(`/app-updates/sources/${res.source_id}`);
    return s.source.app_id;
  };
  const sameApp = (p: Pick) => api.get<{ name: string; packages: PackageMatch[] }>(`/app-updates/matches?${new URLSearchParams({ feed_id: p.feed_id, package_id: p.package_id })}`).catch(() => null);
  const addOne = async (p: Pick) => {
    setAdding(pickKey(p));
    setMsg(null);
    try {
      // The same app in other feeds: ask on which platforms. An older server has no such list.
      const same = await sameApp(p);
      if (same && same.packages.some((m) => m.match !== "asked" && open(m))) {
        setChoose(same);
        return;
      }
      if (await trackOne(p)) setMsg(t("{name} is in the catalog now. Its versions wait out the quarantine and follow their approval setting.", { name: p.name }));
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setAdding(null);
    }
  };
  /** `sure`: the admin chose this package in the dialog, so it isn't asked again. */
  const addToPolicy = async (p: Pick, appId?: string, sure = false) => {
    setAdding(pickKey(p));
    setMsg(null);
    try {
      if (!appId && !sure) {
        const same = await sameApp(p);
        const asked = same?.packages.find((m) => m.match === "asked");
        const better = same && insteadInPolicy(same.packages);
        if (same && asked && better) {
          setFeedChoice({ pick: p, name: same.name, asked, better });
          return;
        }
      }
      const id = appId ?? (await trackOne(p));
      if (!id) return;
      const a = await api.get<{ app: CatalogApp; sources: CatalogApp["sources"]; policies: CatalogApp["policies"] }>(`/apps/${id}`);
      setDialog({ ...a.app, sources: a.sources, policies: a.policies });
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setAdding(null);
    }
  };
  const track = async (list: Pick[] = picks) => {
    setAdding("picks");
    try {
      const r = await importPicks(list);
      setResults(r.results);
      setMsg(t("{added} of {total} added to the catalog. Staging checks the new ones now; their versions wait out the quarantine and follow their approval setting.", { added: r.added, total: r.results.length }));
      setPicks(picks.filter((p) => !r.results.some((x) => x.result === "added" && x.feed_id === p.feed_id && x.package_id === p.package_id)));
      top.current?.scrollIntoView({ behavior: "smooth" });
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setAdding(null);
    }
  };
  return (
    <div ref={top}>
      <Section
        title={t("Feeds")}
        icon={Boxes}
        actions={
          <a className="button" href="#/settings/app-feeds" onClick={(e) => (e.preventDefault(), go("settings/app-feeds"))}>
            <Rss size={16} aria-hidden="true" /> {t("Manage feeds")}
          </a>
        }
      >
        {ferr && <Note tone="bad">{ferr}</Note>}
        {feeds && enabled.length === 0 && (!products || products === "none") && current !== "play" && (
          <Empty icon={Ban}>{t("No feeds yet. Add Chocolatey, winget, an apt, yum/dnf, Alpine or FreeBSD repository or an F-Droid repository under Settings, App feeds, or add Google Play apps on the Google Play tab.")}</Empty>
        )}
        <label className="field">
          <span className="label">{t("Feed")}</span>
          <select value={current} onChange={(e) => setTab(e.target.value)} aria-label={t("Feed")}>
            {listed && <option value={ALL}>{t("All feeds")}</option>}
            {feedGroups(enabled).map(([label, list]) => (
              <optgroup key={label} label={label}>
                {list.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}
                    {f.index?.refreshed_at ? ` (${tn(f.index.packages, "{n} app", "{n} apps")})` : ""}
                  </option>
                ))}
              </optgroup>
            ))}
            <optgroup label={t("Other sources")}>
              <option value="play">{t("Google Play")}</option>
              {products && products !== "none" && <option value="wsus">{t("Windows Update products")}</option>}
            </optgroup>
          </select>
        </label>
        {feed && <FeedPackages key={feed.id} feed={feed} direct={enabled.some((f) => !f.index?.packages)} portable={portable} setPortable={setPortable} picks={picks} setPicks={setPicks} query={query} onAdd={addOne} onAddToPolicy={addToPolicy} adding={adding} onTrackPicks={() => void track()} go={go} />}
        <Msg msg={msg} />
        {current === "play" && <PlayApps />}
        {current === "wsus" &&
          products &&
          products !== "none" &&
          (products.length ? (
            <>
              <WsusProducts products={products} />
              <WindowsCatalog onDone={() => api.get<Product[]>("/os-updates/products").then(setProducts).catch(() => undefined)} />
            </>
          ) : (
            <>
              <Empty icon={MonitorDown}>{t("No Windows update catalog imported yet.")}</Empty>
              <WindowsCatalog onDone={() => api.get<Product[]>("/os-updates/products").then(setProducts).catch(() => undefined)} />
            </>
          ))}
      </Section>
      <Section title={t("Find apps")} icon={ListChecks}>
        <p className="hint">
          {t(
            "Type a name to get suggestions from repository lists, tracked apps, recent searches and what devices report, or browse the lists below. Tracking puts an app in the catalog with the quarantine, approval and blocklist rules of Updates; then add it to a policy.",
          )}
        </p>
        <AllowListBox
          portable={portable}
          picks={picks}
          setPicks={setPicks}
          onSearch={(q) => {
            setQuery(q);
            if (!feed && enabled[0]) setTab(enabled[0].id);
          }}
        />
        <div className="row">
          <label className="field">
            <span className="label">{t("Approval of new versions")}</span>
            <select value={approval} onChange={(e) => setApproval(e.target.value)}>
              <option value="">{t("Default (Settings)")}</option>
              <option value="manual">{t("Manual")}</option>
              <option value="automatic">{t("Automatic after the quarantine")}</option>
              <option value="after_history">{t("Automatic once enough earlier versions were approved by a person")}</option>
            </select>
          </label>
        </div>
        {picks.length > 200 && <Note tone="bad">{t("At most 200 at a time.")}</Note>}
        {results && <ImportResults results={results} feeds={feeds} />}
        {results?.some((r) => r.result === "added") && (
          <button onClick={() => go("apps")}>
            <ClipboardList size={16} aria-hidden="true" /> {t("Open the catalog")}
          </button>
        )}
      </Section>
      <TrackById feeds={feeds} go={go} />
      <ImportList feeds={feeds} onDone={reloadFeeds} />
      {dialog && <AddToPolicyDialog app={dialog} go={go} onClose={() => setDialog(null)} onDone={() => undefined} />}
      {feedChoice && (
        <PolicyFeedDialog
          name={feedChoice.name}
          better={feedChoice.better}
          asked={feedChoice.asked}
          onClose={() => setFeedChoice(null)}
          onChoose={(m) => {
            const { pick, asked } = feedChoice;
            setFeedChoice(null);
            void addToPolicy(m === asked ? pick : { ...pick, feed_id: m.feed_id, feed_name: m.feed_name, package_id: m.package_id, name: m.name }, m.app_id ?? undefined, true);
          }}
        />
      )}
      {choose && (
        <TrackDialog
          name={choose.name}
          matches={choose.packages}
          onClose={() => setChoose(null)}
          onTrack={async (list) => {
            await track(list);
            setChoose(null);
          }}
        />
      )}
    </div>
  );
}
