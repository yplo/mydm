// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// "Show as one app with" on an app's page (trackedApps.tsx, "On other platforms"): a searchable list of
// the catalog's groups, not its rows. The catalog has one row per feed a package is tracked from, so
// 7zip from eight Debian and Ubuntu feeds is eight rows of one group; joining any of them joins the group.
import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { t, tn } from "./i18n";
import { PlatformIcon, platformLabel } from "./ui";
import { feedPackage } from "./feedPackage";
import { groupApps, type Family } from "./appFamilies";

/** The fields of a catalog app the picker reads. */
export interface Pickable {
  id: string;
  name: string;
  identifier: string;
  platform: string;
  family?: Family | null;
  sources?: { feed_id: string; feed_name: string; package_id: string }[];
}

/** One group the app can join, with what tells it apart from groups of the same name. */
export interface GroupChoice<A extends Pickable = Pickable> {
  key: string;
  name: string;
  members: A[];
  platforms: string[];
  packages: string[];
  /** Feed names, without uploads and feeds no longer tracked. */
  feeds: string[];
  /** 3: the same name, 2: one name holds the other, 1: a word in common, 0: none. */
  likely: number;
}

/** Rows shown at once; the rest are found by typing. */
export const SHOWN = 50;

const flat = (s: string) => s.toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g, "");
/** Words in names and package IDs that say nothing about which app it is (org.mozilla.firefox, GNU Emacs). */
const COMMON = new Set(["org", "com", "net", "app", "apps", "the", "and", "for", "gnu", "free", "open", "source", "desktop", "client", "mobile", "full", "bin", "lib", "data", "common", "tools", "fdroid", "droid"]);
const words = (s: string) =>
  s
    .toLowerCase()
    .normalize("NFKD")
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length >= 3 && !COMMON.has(w));

/**
 * How alike two sets of names are (see GroupChoice.likely). "7-Zip" and "7zip" are the same name;
 * "VLC" and "VLC media player", or "Firefox" and "Firefox ESR", are similar; "F-Droid" and "Fennec
 * F-Droid" are not.
 */
export function likeness(mine: string[], theirs: string[]): number {
  let best = 0;
  for (const x of mine.filter(Boolean)) {
    for (const y of theirs.filter(Boolean)) {
      const [a, b] = [flat(x), flat(y)];
      if (!a || !b) continue;
      if (a === b) return 3;
      const [short, long] = a.length <= b.length ? [a, b] : [b, a];
      if (short.length >= 3 && short.length * 2 > long.length && long.includes(short)) best = 2;
      const [wx, wy] = [words(x), words(y)];
      const [ws, wl] = wx.length <= wy.length ? [wx, new Set(wy)] : [wy, new Set(wx)];
      if (ws.length > 0 && ws.every((w) => wl.has(w))) best = 2;
    }
  }
  if (best) return best;
  const mw = new Set(mine.flatMap(words));
  return theirs.flatMap(words).some((w) => mw.has(w)) ? 1 : 0;
}

const uniq = (xs: string[]) => [...new Set(xs)];
const ORDER = ["windows", "linux", "android", "freebsd"];
const at = (p: string) => (ORDER.includes(p) ? ORDER.indexOf(p) : ORDER.length);

/**
 * The groups `me` can join, best match first: the same or a similar name, then groups on a platform
 * `me` is not on, then by name. `query` keeps the groups whose name, package, feed or platform has
 * every word typed ("7zip debian" finds 7-Zip from a Debian feed).
 */
export function groupChoices<A extends Pickable>(me: A, apps: A[], query = ""): GroupChoice<A>[] {
  const mine = me.family?.key;
  const myNames = uniq([me.name, me.family?.name ?? "", feedPackage(me).pkg]);
  const tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
  const out: GroupChoice<A>[] = [];
  for (const g of groupApps(apps.filter((a) => a.id !== me.id && (!mine || a.family?.key !== mine)))) {
    const parts = g.members.map((a) => feedPackage(a));
    const packages = uniq(parts.map((p) => p.pkg));
    const feeds = uniq(parts.map((p) => p.feed ?? "").filter(Boolean));
    const platforms = uniq(g.members.map((a) => a.platform)).sort((a, b) => at(a) - at(b));
    if (tokens.length) {
      const hay = [g.name, ...g.members.map((a) => a.name), ...packages, ...feeds, ...platforms, ...platforms.map(platformLabel)].join(" ").toLowerCase();
      const flatHay = flat(hay);
      if (!tokens.every((w) => hay.includes(w) || (flat(w) !== "" && flatHay.includes(flat(w))))) continue;
    }
    const likely = likeness(myNames, [g.name, ...g.members.map((a) => a.name), ...packages]);
    out.push({ key: g.key, name: g.name, members: g.members, platforms, packages, feeds, likely });
  }
  const elsewhere = (c: GroupChoice<A>) => (c.platforms.some((p) => p !== me.platform) ? 0 : 1);
  return out.sort((a, b) => b.likely - a.likely || elsewhere(a) - elsewhere(b) || a.name.localeCompare(b.name));
}

/** Up to `max` items and how many more there are, e.g. "Debian 12, Debian 13, Ubuntu 24.04 +6". */
export function some(xs: string[], max: number): string {
  return xs.length > max ? `${xs.slice(0, max).join(", ")} +${xs.length - max}` : xs.join(", ");
}

/** The searchable list; `onPick` gets the id of one member of the chosen group. */
export function AppGroupPicker<A extends Pickable>({ me, apps, onPick, id }: { me: A; apps: A[]; onPick: (appId: string) => void; id: string }) {
  const [value, setValue] = useState("");
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const all = useMemo(() => groupChoices(me, apps, value), [me, apps, value]);
  const rows = all.slice(0, SHOWN);
  const pick = (c: GroupChoice<A>) => {
    onPick(c.members[0].id);
    setValue("");
    setOpen(false);
  };
  const shown = open && (rows.length > 0 || value.trim() !== "");
  return (
    <div className="suggest group-pick">
      <div className="searchbox">
        <Search size={16} aria-hidden="true" />
        <input
          className="search"
          role="combobox"
          aria-expanded={shown}
          aria-controls={id}
          aria-autocomplete="list"
          aria-activedescendant={shown && rows[active] ? `${id}-${active}` : undefined}
          aria-label={t("Show as one app with")}
          placeholder={t("Search apps by name, package or feed")}
          value={value}
          onChange={(e) => {
            setValue(e.target.value);
            setActive(0);
            setOpen(true);
          }}
          onFocus={() => setOpen(true)}
          onClick={() => setOpen(true)}
          onBlur={() => setTimeout(() => setOpen(false), 150)}
          onKeyDown={(e) => {
            const key = e.key;
            if (key === "ArrowDown") { // i18n-ignore
              e.preventDefault();
              setOpen(true);
              setActive((a) => Math.min(a + 1, rows.length - 1));
            } else if (key === "ArrowUp") { // i18n-ignore
              e.preventDefault();
              setActive((a) => Math.max(a - 1, 0));
            } else if (key === "Escape") setOpen(false); // i18n-ignore
            else if (key === "Enter" && shown && rows[active]) { // i18n-ignore
              e.preventDefault();
              pick(rows[active]);
            }
          }}
        />
      </div>
      {shown && (
        <ul className="suggest-list" id={id} role="listbox">
          {rows.length === 0 && (
            <li className="disabled" role="presentation">
              {t("No app matches.")}
            </li>
          )}
          {rows.map((c, i) => (
            <li
              key={c.key}
              id={`${id}-${i}`}
              role="option"
              aria-selected={i === active}
              className={i === active ? "active" : ""}
              onMouseEnter={() => setActive(i)}
              onMouseDown={(e) => {
                e.preventDefault();
                pick(c);
              }}
            >
              <span>
                <strong>{c.name}</strong>
                {c.platforms.map((p) => (
                  <span key={p} className="muted small-text group-pick-platform">
                    <PlatformIcon platform={p} size={13} /> {platformLabel(p)}
                  </span>
                ))}
                {c.likely >= 2 && <span className="group-pick-likely small-text">{t("likely the same app")}</span>}
                <div className="muted small-text">
                  <span className="mono">{some(c.packages, 3)}</span>
                  {c.feeds.length > 0 && ` · ${some(c.feeds, 3)}`}
                  {c.members.length > 1 && ` · ${tn(c.members.length, "{n} catalog entry", "{n} catalog entries")}`}
                </div>
              </span>
            </li>
          ))}
          {all.length > rows.length && (
            <li className="disabled" role="presentation">
              {tn(all.length - rows.length, "{n} more app: type to narrow the list", "{n} more apps: type to narrow the list")}
            </li>
          )}
        </ul>
      )}
    </div>
  );
}
