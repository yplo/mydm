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
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Empty, Note, Section, Status } from "./ui";
import { t, tn } from "./i18n";
import { ImportList, ImportResults, TrackById, type Feed, type ImportResult } from "./appUpdates";
import { JsonToggle, PAGE_SIZES, usePageSize } from "./readable";
import { pickKey, togglePick, type Pick } from "./packagePicks";
import { open, type PackageMatch } from "./appFamilies";
import { TrackDialog } from "./trackedApps";
import { AddToPolicyDialog, type CatalogApp } from "./apps";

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
}

interface Lookup {
  id: string;
  status: "pending" | "done" | "failed";
  results?: { packages: Pkg[]; feed_errors: string[] };
  error?: string;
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
}

// Staging answers feed searches 40 at a time (the most the Chocolatey community feed gives).
const PAGE = 40;

const SUGGEST_KIND: Record<string, string> = {
  tracked: t("Tracked"),
  index: t("In the repository index"),
  found: t("Found by a search"),
  installed: t("Installed on devices"),
};

function when(s?: string | null) {
  return s ? new Date(s).toLocaleString() : "—";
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
    let live = true;
    const timer = setTimeout(() => {
      api
        .get<Suggestion[]>(`/app-updates/suggest?q=${encodeURIComponent(q)}${feedId ? `&feed_id=${feedId}` : ""}`)
        .then((s) => live && (setList(s), setActive(-1)))
        .catch(() => live && setList([]));
    }, 200);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [value, feedId]);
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

/** Names of the package categories the server derives from a package's section and tags
 * (`mdm_core::store_icons::kind_for_package`); "none" is a package that fits none. */
function categoryLabel(kind: string): string {
  switch (kind) {
    case "office": return t("Office");
    case "development": return t("Development");
    case "graphics": return t("Graphics");
    case "media": return t("Audio and video");
    case "internet": return t("Internet");
    case "communication": return t("Communication");
    case "security": return t("Security");
    case "utilities": return t("Utilities");
    case "education": return t("Education");
    case "games": return t("Games");
    case "science": return t("Science");
    case "ai": return t("AI and machine learning");
    case "business": return t("Business");
    case "health": return t("Health");
    case "travel": return t("Travel");
    case "shopping": return t("Shopping");
    case "weather": return t("Weather");
    case "sports": return t("Sports");
    case "books": return t("Books and documentation");
    case "none": return t("Other");
    default: return kind;
  }
}

/** The allow-list box: type a name, tick packages in the popup (several at once). */
function AllowListBox({ picks, setPicks, onSearch }: { picks: Pick[]; setPicks: (p: Pick[]) => void; onSearch: (q: string) => void }) {
  const [text, setText] = useState("");
  return (
    <SuggestBox
      id="allow-list-suggestions"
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
function FeedPackages({ feed, picks, setPicks, query, onAdd, onAddToPolicy, adding, onTrackPicks, go }: { feed: Feed; picks: Pick[]; setPicks: (p: Pick[]) => void; query: string; onAdd: (p: Pick) => void; onAddToPolicy: (p: Pick, appId?: string) => void; adding: string | null; onTrackPicks: () => void; go: (r: string) => void }) {
  // `all`: the packages of every feed's stored list at once.
  const all = feed.id === ALL;
  // Feeds whose whole index staging reads (apt, F-Droid): listed from the server.
  const hasIndex = all || feed.kind === "apt" || feed.kind === "rpm" || feed.kind === "alpine" || feed.kind === "fdroid";
  // Feeds whose catalog staging copies for offline search (Chocolatey, winget community): listed
  // from the server once copied, searched live until then.
  const hasCatalog = feed.kind === "nuget_v2" || feed.kind === "winget_github";
  const [skip, setSkip] = useState(0);
  // Rows per page of the stored lists (search-only feeds page as staging's lookups do).
  const [size, setSize] = usePageSize("feedPackages", 50);
  const [category, setCategory] = useState("");
  const [input, setInput] = useState(query);
  const [submitted, setSubmitted] = useState(query);
  const [lookup, setLookup] = useState<Lookup | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [aptPage, aptErr, reloadApt] = useLoad<{
    total: number;
    packages: Pkg[];
    index?: IndexState | null;
    categories?: { category: string; count: number }[];
  }>(
    hasIndex || hasCatalog
      ? `${all ? "/feed-packages" : `/app-feeds/${feed.id}/packages`}?q=${encodeURIComponent(submitted)}${category ? `&category=${category}` : ""}&skip=${skip}&limit=${size}`
      : null,
  );
  const catalogReady = hasCatalog && (aptPage?.index?.packages ?? 0) > 0;
  const isApt = hasIndex || catalogReady;
  // Whether to search live is known once the server said if it holds the catalog.
  const decided = hasIndex || !hasCatalog || aptPage !== null || aptErr !== null;
  const [sources] = useLoad<{ id: string; feed_id: string; package_id: string; app_id: string }[]>("/app-updates/sources", [adding]);
  const [blocks] = useLoad<{ pattern: string; feed_id?: string | null }[]>("/app-updates/blocklist");
  // A search asked for from outside (an installed app picked in the allow-list box).
  useEffect(() => {
    setInput(query);
    setSubmitted(query);
    setSkip(0);
  }, [query]);
  // Other feeds: ask staging for the page (it is the only part that reaches the internet).
  useEffect(() => {
    if (isApt || !decided) return;
    if (feed.kind.startsWith("winget") && !submitted.trim()) {
      setLookup(null);
      return;
    }
    let live = true;
    setMsg(null);
    api
      .post<Lookup>("/installed-apps/lookups", {
        feed_id: feed.id,
        query: submitted || undefined,
        skip,
      })
      .then((l) => live && setLookup(l))
      .catch((e) => live && setMsg(fail(e)));
    return () => {
      live = false;
    };
  }, [feed.id, feed.kind, isApt, decided, submitted, skip]);
  useEffect(() => {
    if (!lookup || lookup.status !== "pending") return;
    const timer = setTimeout(async () => {
      try {
        setLookup(await api.get<Lookup>(`/installed-apps/lookups/${lookup.id}`));
      } catch (e) {
        setMsg(fail(e));
      }
    }, 1200);
    return () => clearTimeout(timer);
  }, [lookup]);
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
  const pkgs: Pkg[] = isApt ? (aptPage?.packages ?? []) : (lookup?.results?.packages ?? []);
  const total = isApt ? aptPage?.total : undefined;
  const pending = isApt ? !aptPage && !aptErr : lookup?.status === "pending";
  const canPage = isApt || feed.kind.startsWith("nuget");
  const step = isApt ? size : PAGE;
  const more = isApt ? (total ?? 0) > skip + step : pkgs.length >= step;
  const selectable = pkgs.filter((p) => !tracked(p) && !blockedBy(p));
  const allPicked = selectable.length > 0 && selectable.every((p) => picks.some((x) => pickKey(x) === pickKey(pick(p))));
  const pickAll = () => {
    let next = picks;
    for (const p of selectable) next = togglePick(next, pick(p), !allPicked);
    setPicks(next);
  };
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
      {all && aptPage && (
        <p className="muted small-text">
          {t("Every feed's package list at once. Feeds that can only be searched (NuGet v3, winget REST) have their own tab; lists are refreshed under Settings, App feeds.")}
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
      {(aptErr || lookup?.error) && <Note tone="bad">{aptErr || lookup?.error}</Note>}
      {lookup?.results?.feed_errors.map((e) => (
        <Note key={e} tone="bad">
          {e}
        </Note>
      ))}
      {pending && <Note>{isApt ? t("Loading…") : t("Staging is asking the feed…")}</Note>}
      {!pending && pkgs.length === 0 && (lookup || aptPage) && <Empty icon={Package}>{t("No packages match.")}</Empty>}
      {picks.length > 0 && (
        <div className="selection-bar" role="region" aria-label={t("Selected packages")}>
          <span>{tn(picks.length, "{n} package selected", "{n} packages selected")}</span>
          <button className="primary" disabled={picks.length > 200 || adding !== null} onClick={onTrackPicks}>
            <Plus size={16} aria-hidden="true" /> {tn(picks.length, "Track {n} app", "Track {n} apps")}
          </button>
          <button onClick={() => setPicks([])}>{t("Clear")}</button>
        </div>
      )}
      {pkgs.length > 0 && (
        <div className="table-scroll">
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
                      <strong>{p.name}</strong>
                      {p.name !== p.id && <div className="mono small-text">{p.id}</div>}
                      {p.description && <div className="muted small-text clamp-2">{p.description}</div>}
                    </td>
                    <td className="mono small-text">{p.latest_version ?? "—"}</td>
                    {all && <td className="small-text">{p.feed_name}</td>}
                    <td className="small-text">{p.publisher?.replace(/\s*<[^>]*>/g, "") || "—"}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      {tr ? (
                        <div className="row">
                          {appOf(p) ? (
                            <a href={`#/app/${appOf(p)}`} onClick={(e) => (e.preventDefault(), go(`app/${appOf(p)}`))}>
                              <Status value="active" label={t("In the catalog")} />
                            </a>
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
      {canPage && (skip > 0 || more || (isApt && (total ?? 0) > PAGE_SIZES[0])) && (
        <div className="row pager">
          <button disabled={skip === 0} onClick={() => setSkip(Math.max(0, skip - step))}>
            {t("Previous")}
          </button>
          <span className="muted small-text">
            {total !== undefined
              ? t("{from}–{to} of {total}", {
                  from: skip + 1,
                  to: Math.min(skip + step, total),
                  total,
                })
              : t("From {from}", { from: skip + 1 })}
          </span>
          <button disabled={!more} onClick={() => setSkip(skip + step)}>
            {t("Next")}
          </button>
          {isApt && (
            <label className="field">
              <span className="label">{t("Rows")}</span>
              <select
                value={size}
                onChange={(e) => {
                  setSize(Number(e.target.value));
                  setSkip(0);
                }}
              >
                {PAGE_SIZES.map((n) => (
                  <option key={n}>{n}</option>
                ))}
              </select>
            </label>
          )}
        </div>
      )}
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
  const [filter, setFilter] = useState("");
  const [chosen, setChosen] = useState<string[]>([]);
  const shown = products.filter((p) => !filter.trim() || p.name.toLowerCase().includes(filter.trim().toLowerCase()));
  const qs = `products=${encodeURIComponent(chosen.join(","))}`;
  const [updates, uerr] = useLoad<{ items: OsUpdate[]; next?: string | null }>(chosen.length ? `/os-updates?${qs}&limit=100` : null);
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
                <td className="small-text">{p.newest ? new Date(p.newest).toLocaleDateString() : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {uerr && <Note tone="bad">{uerr}</Note>}
      {updates && (
        <>
          <h3>{tn(updates.items.length, "{n} update", "{n} updates")}</h3>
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
              {updates.items.map((u) => (
                <tr key={u.update_id}>
                  <td className="mono">{kbLabel(u.kb)}</td>
                  <td>{u.title}</td>
                  <td>{u.classification_name ?? "—"}</td>
                  <td className="small-text">{u.published_at ? new Date(u.published_at).toLocaleDateString() : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {updates.next && <p className="muted small-text">{t("Showing the first 100.")}</p>}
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
  const [filter, setFilter] = useState("");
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
                    <td className="small-text">{new Date(p.app.created_at).toLocaleDateString()}</td>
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

/** Import Microsoft's offline update catalog (wsusscn2.cab): upload it into the content store, then
 * the server reads it in the background (about a minute and a half for a full catalog). */
function WsusImport({ onDone }: { onDone: () => void }) {
  const [phase, setPhase] = useState<"idle" | "upload" | "import">("idle");
  const [msg, setMsg] = useState<Flash>(null);
  const [catalogs, , reloadCatalogs] = useLoad<{ items: { sha256: string; imported_at: string; updates: number }[]; importing: boolean }>("/os-updates/catalogs");
  useEffect(() => {
    if (catalogs?.importing && phase === "idle") setPhase("import");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [catalogs?.importing]);
  useEffect(() => {
    if (phase !== "import") return;
    const timer = setInterval(async () => {
      try {
        const r = await api.get<{ importing: boolean }>("/os-updates/catalogs");
        if (!r.importing) {
          setPhase("idle");
          setMsg(t("Catalog imported."));
          reloadCatalogs();
          onDone();
        }
      } catch (e) {
        setPhase("idle");
        setMsg(fail(e));
      }
    }, 3000);
    return () => clearInterval(timer);
  }, [phase, onDone, reloadCatalogs]);
  const upload = async (file?: File) => {
    if (!file) return;
    setMsg(null);
    setPhase("upload");
    try {
      const b = await api.upload<{ sha256: string }>("/content", file);
      await api.post("/os-updates/import", { catalog_sha256: b.sha256 });
      setPhase("import");
    } catch (e) {
      setPhase("idle");
      setMsg(fail(e));
    }
  };
  const last = catalogs?.items[0];
  return (
    <div className="wsus-import">
      <h3>{t("Windows update catalog")}</h3>
      <p className="hint">
        {t("Microsoft's offline catalog of Windows updates (wsusscn2.cab, about 700 MB). MyDM doesn't download it itself: get it on a PC with internet access from Microsoft (go.microsoft.com/fwlink/?LinkId=76054), then upload it here. Import it again every month for the new updates.")}
      </p>
      {last && <p className="muted small-text">{t("Last import: {when}, {n} updates.", { when: when(last.imported_at), n: last.updates })}</p>}
      <label className="field">
        <span className="label">{last ? t("Import a newer catalog") : t("Import the catalog")}</span>
        <input type="file" accept=".cab" disabled={phase !== "idle"} onChange={(e) => upload(e.target.files?.[0])} />
      </label>
      {phase !== "idle" && (
        <div className="refresh-progress">
          <progress aria-label={t("Import progress")} />
          <span className="muted">{phase === "upload" ? t("Uploading the catalog…") : t("Reading the catalog in the background…")}</span>
        </div>
      )}
      <Msg msg={msg} />
    </div>
  );
}

/** Feeds grouped by type for the feed picker, groups in a fixed order, feeds by name. */
export function feedGroups<F extends { kind: string; name: string }>(feeds: F[]): [string, F[]][] {
  const order: [string, string[]][] = [
    [t("Windows (winget, Chocolatey, NuGet)"), ["winget_github", "winget_rest", "nuget_v2", "nuget_v3"]],
    [t("Debian and Ubuntu (apt)"), ["apt"]],
    [t("RHEL, Rocky, Alma and Fedora (yum/dnf)"), ["rpm"]],
    [t("Alpine (apk)"), ["alpine"]],
    [t("Android (F-Droid)"), ["fdroid"]],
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
  const [tab, setTab] = useState("");
  const [query, setQuery] = useState("");
  const [picks, setPicks] = useState<Pick[]>([]);
  const [approval, setApproval] = useState("");
  const [results, setResults] = useState<ImportResult[] | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [adding, setAdding] = useState<string | null>(null);
  const [dialog, setDialog] = useState<CatalogApp | null>(null);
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
  const current = tab || (listed ? ALL : enabled[0]?.id) || (products && products !== "none" ? "wsus" : "");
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
  const addOne = async (p: Pick) => {
    setAdding(pickKey(p));
    setMsg(null);
    try {
      // The same app in other feeds: ask on which platforms. An older server has no such list.
      const same = await api.get<{ name: string; packages: PackageMatch[] }>(`/app-updates/matches?${new URLSearchParams({ feed_id: p.feed_id, package_id: p.package_id })}`).catch(() => null);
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
  const addToPolicy = async (p: Pick, appId?: string) => {
    setAdding(pickKey(p));
    setMsg(null);
    try {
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
          <Empty icon={Ban}>{t("No feeds yet. Add Chocolatey, winget, an apt, yum/dnf or Alpine repository or an F-Droid repository under Settings, App feeds, or add Google Play apps on the Google Play tab.")}</Empty>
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
        {feed && <FeedPackages key={feed.id} feed={feed} picks={picks} setPicks={setPicks} query={query} onAdd={addOne} onAddToPolicy={addToPolicy} adding={adding} onTrackPicks={() => void track()} go={go} />}
        <Msg msg={msg} />
        {current === "play" && <PlayApps />}
        {current === "wsus" &&
          products &&
          products !== "none" &&
          (products.length ? (
            <>
              <WsusProducts products={products} />
              <WsusImport onDone={() => api.get<Product[]>("/os-updates/products").then(setProducts).catch(() => undefined)} />
            </>
          ) : (
            <>
              <Empty icon={MonitorDown}>{t("No Windows update catalog imported yet.")}</Empty>
              <WsusImport onDone={() => api.get<Product[]>("/os-updates/products").then(setProducts).catch(() => undefined)} />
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
