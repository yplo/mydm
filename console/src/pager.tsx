// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The one pager of every paged list: Previous and Next, numbered pages (1 2 3 … 19 20) and rows per page.
import { fmtNumber, t } from "./i18n";

/** Rows per page offered on every paged list (owner, 6 Dec 2026). */
export const PAGE_SIZES = [25, 50, 100, 500, 1000];

/** A numbered page, or a gap of left-out pages. `edge`: next to a gap and left out on narrow screens. */
export type PageLink = { page: number; edge?: boolean } | "gap";

/**
 * The pages to offer for page `current` of `count` (from 1): the first two, the last two and the
 * current one with its neighbours, with a gap where pages are left out. A gap never stands for a
 * single page. `more`: there are pages after `count`, but nobody knows how many (a live search of
 * a feed), so the list ends in a gap.
 */
export function pageLinks(current: number, count: number, more = false): PageLink[] {
  const near = (p: number) => Math.abs(p - current) <= 1;
  const want = new Set([1, 2, count - 1, count, current - 1, current, current + 1]);
  if (current <= 2) want.add(3);
  if (current >= count - 1) want.add(count - 2);
  const pages = [...want].filter((p) => p >= 1 && p <= count).sort((a, b) => a - b);
  const all = pages.flatMap((p, i) => (i > 0 && p - pages[i - 1] === 2 ? [p - 1, p] : [p]));
  const out: PageLink[] = [];
  all.forEach((p, i) => {
    const before = i > 0 && p - all[i - 1] > 1;
    const after = i < all.length - 1 && all[i + 1] - p > 1;
    if (before) out.push("gap");
    out.push(!near(p) && ((p === 2 && after) || (p === count - 1 && before)) ? { page: p, edge: true } : { page: p });
  });
  if (more) out.push("gap");
  return out;
}

export interface PagerProps {
  /** Rows before this page. */
  offset: number;
  /** Rows per page. */
  limit: number;
  /** Every row of the list; left out when nobody counted them, then `shown` and `hasNext` say what is known. */
  total?: number;
  shown?: number;
  hasNext?: boolean;
  onOffset: (offset: number) => void;
  /** Left out where the page size is fixed. */
  onLimit?: (limit: number) => void;
}

/** Under a paged list; nothing while the list fits on the smallest page. */
export function Pager({ offset, limit, total, shown = 0, hasNext = false, onOffset, onLimit }: PagerProps) {
  const current = Math.floor(offset / limit) + 1;
  const more = total === undefined ? hasNext : offset + limit < total;
  const smallest = onLimit ? PAGE_SIZES[0] : limit;
  if (total === undefined ? offset === 0 && !hasNext && shown <= smallest : total <= smallest) return null;
  // Without a total: the pages up to this one, and the next one when there is one.
  const count = total === undefined ? current + (hasNext ? 1 : 0) : Math.max(1, Math.ceil(total / limit));
  const to = total === undefined ? offset + shown : Math.min(offset + limit, total);
  const from = to > offset ? offset + 1 : 0;
  return (
    <div className="row pager">
      <span className="muted">
        {from > 0 && (total === undefined ? t("{from}–{to}", { from, to }) : t("{from}–{to} of {total}", { from, to, total }))}
      </span>
      <button type="button" disabled={offset === 0} onClick={() => onOffset(Math.max(0, offset - limit))}>
        {t("Previous")}
      </button>
      {count > 1 && (
        // Not a <nav>: style.css styles every nav as the sidebar.
        <div role="navigation" className="page-links" aria-label={t("Pages")}>
          {pageLinks(current, count, total === undefined && hasNext).map((l, i) =>
            l === "gap" ? (
              <span key={`gap${i}`} className="muted" aria-hidden="true">
                …
              </span>
            ) : (
              <button
                type="button"
                key={l.page}
                className={l.page === current ? "primary" : l.edge ? "edge" : undefined}
                aria-label={t("Page {n}", { n: l.page })}
                aria-current={l.page === current ? "page" : undefined}
                onClick={() => l.page !== current && onOffset((l.page - 1) * limit)}
              >
                {fmtNumber(l.page)}
              </button>
            ),
          )}
        </div>
      )}
      <button type="button" disabled={!more} onClick={() => onOffset(offset + limit)}>
        {t("Next")}
      </button>
      {onLimit && (
        <label className="field">
          <span className="label">{t("Rows")}</span>
          <select
            value={limit}
            onChange={(e) => {
              onLimit(Number(e.target.value));
              onOffset(0);
            }}
          >
            {PAGE_SIZES.map((n) => (
              <option key={n}>{n}</option>
            ))}
          </select>
        </label>
      )}
    </div>
  );
}
