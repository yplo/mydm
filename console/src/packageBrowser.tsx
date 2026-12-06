// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Package browser: what the feeds offer (Chocolatey, NuGet, winget, apt and F-Droid repositories),
// Google Play apps added by package name and the Windows Update products of the imported catalog;
// pick packages, from several feeds, and track them as apps (PLAN.md, "Upstream updates", package
// browser; "App catalog import from Google Play and F-Droid").
import { useEffect, useRef, useState } from "react";
import { Ban, Boxes, ClipboardList, ExternalLink, ListChecks, MonitorDown, Package, Plus, RefreshCw, Search, Smartphone, X } from "lucide-react";
import { api, ApiError } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Empty, Note, Section, Status } from "./ui";
import { t, tn } from "./i18n";
import { ImportList, ImportResults, kindLabel, type Feed, type ImportResult } from "./appUpdates";
import { JsonToggle } from "./readable";
import { pickKey, togglePick, type Pick } from "./packagePicks";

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
function FeedPackages({ feed, picks, setPicks, query }: { feed: Feed; picks: Pick[]; setPicks: (p: Pick[]) => void; query: string }) {
  // Feeds whose whole index staging reads (apt, F-Droid): listed from the server.
  const hasIndex = feed.kind === "apt" || feed.kind === "rpm" || feed.kind === "alpine" || feed.kind === "fdroid";
  // Feeds whose catalog staging copies for offline search (Chocolatey, winget community): listed
  // from the server once copied, searched live until then.
  const hasCatalog = feed.kind === "nuget_v2" || feed.kind === "winget_github";
  const [skip, setSkip] = useState(0);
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
      ? `/app-feeds/${feed.id}/packages?q=${encodeURIComponent(submitted)}${category ? `&category=${category}` : ""}&skip=${skip}&limit=${PAGE}`
      : null,
  );
  const catalogReady = hasCatalog && (aptPage?.index?.packages ?? 0) > 0;
  const isApt = hasIndex || catalogReady;
  // Whether to search live is known once the server said if it holds the catalog.
  const decided = hasIndex || !hasCatalog || aptPage !== null || aptErr !== null;
  const [sources] = useLoad<{ id: string; feed_id: string; package_id: string }[]>("/app-updates/sources");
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
  const tracked = (p: Pkg) => p.tracked || sources?.find((s) => s.feed_id === feed.id && s.package_id.toLowerCase() === p.id.toLowerCase())?.id;
  const blockedBy = (p: Pkg) => {
    if (p.blocked) return p.blocked;
    const re = (pat: string) => new RegExp("^" + pat.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$", "i");
    return blocks?.find((b) => (!b.feed_id || b.feed_id === feed.id) && re(b.pattern).test(p.id))?.pattern;
  };
  const pkgs: Pkg[] = isApt ? (aptPage?.packages ?? []) : (lookup?.results?.packages ?? []);
  const total = isApt ? aptPage?.total : undefined;
  const pending = isApt ? !aptPage && !aptErr : lookup?.status === "pending";
  const canPage = isApt || feed.kind.startsWith("nuget");
  const more = isApt ? (total ?? 0) > skip + PAGE : pkgs.length >= PAGE;
  const selectable = pkgs.filter((p) => !tracked(p) && !blockedBy(p));
  const allPicked = selectable.length > 0 && selectable.every((p) => picks.some((x) => pickKey(x) === pickKey({ feed_id: feed.id, package_id: p.id })));
  const pickAll = () => {
    let next = picks;
    for (const p of selectable)
      next = togglePick(
        next,
        {
          feed_id: feed.id,
          feed_name: feed.name,
          package_id: p.id,
          name: p.name,
        },
        !allPicked,
      );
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
        {(hasIndex || (hasCatalog && aptPage?.index !== undefined)) && (
          <button type="button" onClick={refresh}>
            <RefreshCw size={16} aria-hidden="true" /> {t("Read the index now")}
          </button>
        )}
      </form>
      {isApt && idx && (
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
      {isApt && !idx && aptPage && <Note>{t("Staging hasn't read this repository's index yet. It does so at its next round, or now with Read the index now.")}</Note>}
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
                <th>{feed.kind === "fdroid" ? t("Author") : t("Publisher")}</th>
                <th>{t("State")}</th>
              </tr>
            </thead>
            <tbody>
              {pkgs.map((p) => {
                const tr = tracked(p);
                const bl = blockedBy(p);
                const key = pickKey({ feed_id: feed.id, package_id: p.id });
                const on = picks.some((x) => pickKey(x) === key);
                return (
                  <tr
                    key={key}
                    className={tr || bl ? "" : "click"}
                    onClick={() =>
                      !tr &&
                      !bl &&
                      setPicks(
                        togglePick(
                          picks,
                          {
                            feed_id: feed.id,
                            feed_name: feed.name,
                            package_id: p.id,
                            name: p.name,
                          },
                          !on,
                        ),
                      )
                    }
                  >
                    <td onClick={(e) => e.stopPropagation()}>
                      <input
                        type="checkbox"
                        aria-label={t("Select {name}", { name: p.name })}
                        checked={on}
                        disabled={!!tr || !!bl}
                        onChange={() =>
                          setPicks(
                            togglePick(
                              picks,
                              {
                                feed_id: feed.id,
                                feed_name: feed.name,
                                package_id: p.id,
                                name: p.name,
                              },
                              !on,
                            ),
                          )
                        }
                      />
                    </td>
                    <td>
                      <strong>{p.name}</strong>
                      {p.name !== p.id && <div className="mono small-text">{p.id}</div>}
                      {p.description && <div className="muted small-text clamp-2">{p.description}</div>}
                    </td>
                    <td className="mono small-text">{p.latest_version ?? "—"}</td>
                    <td className="small-text">{p.publisher?.replace(/\s*<[^>]*>/g, "") || "—"}</td>
                    <td>{tr ? <Status value="active" label={t("Tracked")} /> : bl ? <Status value="failed" label={t("Blocked: {pattern}", { pattern: bl })} /> : null}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {canPage && (skip > 0 || more) && (
        <div className="row pager">
          <button disabled={skip === 0} onClick={() => setSkip(Math.max(0, skip - PAGE))}>
            {t("Previous")}
          </button>
          <span className="muted small-text">
            {total !== undefined
              ? t("{from}–{to} of {total}", {
                  from: skip + 1,
                  to: Math.min(skip + PAGE, total),
                  total,
                })
              : t("From {from}", { from: skip + 1 })}
          </span>
          <button disabled={!more} onClick={() => setSkip(skip + PAGE)}>
            {t("Next")}
          </button>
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

export function PackageBrowser({ go }: { go: (r: string) => void }) {
  const [feeds, ferr, reloadFeeds] = useLoad<Feed[]>("/app-feeds");
  const [tab, setTab] = useState("");
  const [query, setQuery] = useState("");
  const [picks, setPicks] = useState<Pick[]>([]);
  const [approval, setApproval] = useState("");
  const [results, setResults] = useState<ImportResult[] | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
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
  const current = tab || enabled[0]?.id || (products && products !== "none" ? "wsus" : "");
  const feed = enabled.find((f) => f.id === current);
  const track = async () => {
    try {
      const r = await api.post<{ added: number; results: ImportResult[] }>("/app-updates/sources/import", {
        packages: picks.map((p) => ({
          feed_id: p.feed_id,
          package_id: p.package_id,
          name: p.name !== p.package_id ? p.name : undefined,
        })),
        track: approval ? { approval } : undefined,
      });
      setResults(r.results);
      setMsg(t("{added} of {total} tracked. Staging checks the new ones now; their versions wait out the quarantine and follow their approval setting.", { added: r.added, total: r.results.length }));
      setPicks(picks.filter((p) => !r.results.some((x) => x.result === "added" && x.feed_id === p.feed_id && x.package_id === p.package_id)));
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <div ref={top}>
      <Section title={t("Allow list")} icon={ListChecks}>
        <p className="hint">
          {t(
            "Pick the apps you allow: type a name to get suggestions from tracked apps, repository indexes, recent searches and what devices report, or tick packages in the lists below. Tracked apps get the quarantine, approval and blocklist rules of App updates.",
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
        {picks.length > 0 ? (
          <>
            <div className="chips" aria-label={t("Selected packages")}>
              {picks.map((p) => (
                <span key={pickKey(p)} className="chip">
                  {p.name}
                  <span className="muted small-text"> {p.feed_name}</span>
                  <button aria-label={t("Remove {name}", { name: p.name })} onClick={() => setPicks(togglePick(picks, p, false))}>
                    <X size={12} aria-hidden="true" />
                  </button>
                </span>
              ))}
            </div>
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
              <button className="primary" disabled={picks.length > 200} onClick={track}>
                <Plus size={16} aria-hidden="true" /> {tn(picks.length, "Track {n} package", "Track {n} packages")}
              </button>
              <button onClick={() => setPicks([])}>{t("Clear")}</button>
            </div>
            {picks.length > 200 && <Note tone="bad">{t("At most 200 at a time.")}</Note>}
          </>
        ) : (
          <p className="muted small-text">{t("Nothing selected yet.")}</p>
        )}
        <Msg msg={msg} />
        {results && <ImportResults results={results} feeds={feeds} />}
        {results?.some((r) => r.result === "added") && (
          <button onClick={() => go("app-updates")}>
            <ClipboardList size={16} aria-hidden="true" /> {t("Open App updates")}
          </button>
        )}
      </Section>
      <Section title={t("Packages")} icon={Boxes}>
        {ferr && <Note tone="bad">{ferr}</Note>}
        {feeds && enabled.length === 0 && (!products || products === "none") && current !== "play" && (
          <Empty icon={Ban}>{t("No feeds yet. Add Chocolatey, NuGet, winget, an apt repository or an F-Droid repository under App updates, or add Google Play apps on the Google Play tab.")}</Empty>
        )}
        <div className="tabs" role="tablist">
          {enabled.map((f) => (
            <button key={f.id} role="tab" aria-selected={current === f.id} className={current === f.id ? "tab active" : "tab"} onClick={() => setTab(f.id)}>
              {f.name} <span className="muted small-text">{kindLabel(f.kind)}</span>
            </button>
          ))}
          <button role="tab" aria-selected={current === "play"} className={current === "play" ? "tab active" : "tab"} onClick={() => setTab("play")}>
            <Smartphone size={16} aria-hidden="true" /> {t("Google Play")}
          </button>
          {products && products !== "none" && (
            <button role="tab" aria-selected={current === "wsus"} className={current === "wsus" ? "tab active" : "tab"} onClick={() => setTab("wsus")}>
              <MonitorDown size={16} aria-hidden="true" /> {t("Windows Update products")}
            </button>
          )}
        </div>
        {feed && <FeedPackages key={feed.id} feed={feed} picks={picks} setPicks={setPicks} query={query} />}
        {current === "play" && <PlayApps />}
        {current === "wsus" &&
          products &&
          products !== "none" &&
          (products.length ? <WsusProducts products={products} /> : <Empty icon={MonitorDown}>{t("No Windows update catalog imported yet.")}</Empty>)}
      </Section>
      <ImportList feeds={feeds} onDone={reloadFeeds} />
    </div>
  );
}
