// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Ticked rows of a paged list: kept while paging, with a bar that counts them and clears them.
import { useState, type ReactNode } from "react";
import { t, tn } from "./i18n";

/**
 * The ticked rows by key. The rows themselves are kept, not only their keys: a list paged by the
 * server holds one page at a time, and an action has to cover the rows ticked on the others too.
 */
export type Picked<T> = ReadonlyMap<string, T>;

/** Tick (`on`) or untick `rows`; rows of other pages stay as they are. */
export function pickRows<T>(picked: Picked<T>, rows: readonly T[], key: (row: T) => string, on: boolean): Picked<T> {
  const next = new Map(picked);
  for (const r of rows) {
    if (on) next.set(key(r), r);
    else next.delete(key(r));
  }
  return next;
}

const kept = new Map<string, Picked<unknown>>();

/** The ticked rows of the list called `list`, still ticked after opening a row's own page and coming back. Reloading the console forgets them. */
export function useKeptPicks<T>(list: string): [Picked<T>, (next: Picked<T> | ((before: Picked<T>) => Picked<T>)) => void] {
  const [picked, set] = useState<Picked<T>>(() => (kept.get(list) as Picked<T> | undefined) ?? new Map());
  return [
    picked,
    (next) =>
      set((before) => {
        const now = typeof next === "function" ? next(before) : next;
        kept.set(list, now);
        return now;
      }),
  ];
}

/** Forget them all: someone else may sign in next. */
export const forgetPicks = () => kept.clear();

export interface SelectionBarProps {
  /** Ticked rows, on every page. */
  count: number;
  /** Ticked rows on this page. */
  onPage: number;
  onClear: () => void;
  /** Every row the list's filters match; given while the whole page is ticked and others are not. */
  matching?: number;
  /** Tick them all. */
  onAll?: () => void;
  /** The actions on the ticked rows. */
  children?: ReactNode;
}

/** How many rows are ticked and how many of them are on other pages, "Select all … matching", the actions and Clear. */
export function SelectionBar({ count, onPage, onClear, matching, onAll, children }: SelectionBarProps) {
  if (count === 0) return null;
  const elsewhere = count - onPage;
  return (
    <div className="selection-bar" role="region" aria-label={t("Selection")}>
      <span>
        {tn(count, "{n} selected", "{n} selected")}
        {elsewhere > 0 && <span className="muted"> {t("({n} on other pages)", { n: elsewhere })}</span>}
      </span>
      {onAll && matching !== undefined && matching > count && (
        <button type="button" onClick={onAll}>
          {t("Select all {n} matching", { n: matching })}
        </button>
      )}
      {children}
      <button type="button" onClick={onClear}>
        {t("Clear")}
      </button>
    </div>
  );
}
