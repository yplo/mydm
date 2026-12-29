// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Narrow screens (phones): what CSS alone can't do. Tables turn into one card per row there (style.css,
// "phones"), and each cell then needs its column's name beside it: `labelTables` copies the headings into
// data-label attributes, so pages keep writing plain tables. `NarrowFold` folds a side list away.
import { useEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { ChevronDown } from "lucide-react";

/** What a cell holds: its colspan, whether it has text, and whether it has anything to see at all. */
export interface CellFacts {
  span: number;
  text: boolean;
  blank: boolean;
}

/** How each cell of a row shows in a card: `lead` (a tick box or icon before the title), `title` (the first
 * cell with text, which names the row), `blank` (nothing in it: left out), or a value with its column's
 * name. A cell over several columns is a panel, not a value, and gets no name. */
export function cellRoles(heads: { text: string; span: number }[], cells: CellFacts[]): { role: "lead" | "title" | "blank" | "value"; label: string }[] {
  const columns = heads.flatMap((h) => Array<string>(Math.max(1, h.span)).fill(h.text));
  const title = cells.findIndex((c) => c.text);
  let at = 0;
  return cells.map((c, i) => {
    const label = c.span > 1 ? "" : (columns[at] ?? "");
    at += Math.max(1, c.span);
    if (c.blank) return { role: "blank", label: "" };
    if (i < title) return { role: "lead", label: "" };
    return i === title ? { role: "title", label: "" } : { role: "value", label };
  });
}

const CONTROLS = "input, select, textarea, button, a, img, svg, canvas, progress, [style], .sizing-swatch";

/** Writes each cell's role and column name onto the cells of every table under `root`. */
export function labelTables(root: ParentNode) {
  for (const table of root.querySelectorAll("table")) {
    const head = table.tHead?.rows[0];
    if (!head) continue;
    const heads = [...head.cells].map((c) => ({ text: (c.textContent ?? "").trim(), span: c.colSpan }));
    for (const body of table.tBodies)
      for (const row of body.rows) {
        const cells = [...row.cells];
        const facts = cells.map((c) => {
          const text = (c.textContent ?? "").trim() !== "";
          return { span: c.colSpan, text, blank: !text && !c.querySelector(CONTROLS) };
        });
        cellRoles(heads, facts).forEach(({ role, label }, i) => {
          const d = cells[i].dataset;
          if (d.cell !== role) d.cell = role;
          if (d.label !== label) d.label = label;
        });
      }
  }
}

/** Keeps the tables under `ref` labelled as pages load and change, and the open tab of a tab strip
 * that scrolls sideways in view. */
export function useNarrowLayout(ref: RefObject<HTMLElement | null>, on: unknown) {
  useEffect(() => {
    const root = ref.current;
    if (!root) return;
    let frame = 0;
    const seen = new WeakMap<Element, Element>();
    const run = () => {
      frame = 0;
      labelTables(root);
      fitTables(root);
      for (const strip of root.querySelectorAll<HTMLElement>(".tabs")) {
        const tab = strip.querySelector<HTMLElement>(".tab.active");
        if (!tab || seen.get(strip) === tab) continue;
        seen.set(strip, tab);
        if (strip.scrollWidth > strip.clientWidth) strip.scrollLeft += tab.getBoundingClientRect().left - strip.getBoundingClientRect().left - 24;
      }
    };
    const later = () => {
      if (!frame) frame = requestAnimationFrame(run);
    };
    run();
    // Attributes aren't observed, so writing the labels doesn't start another round.
    const seer = new MutationObserver(later);
    seer.observe(root, { childList: true, subtree: true, characterData: true });
    window.addEventListener("resize", later);
    return () => {
      window.removeEventListener("resize", later);
      seer.disconnect();
      cancelAnimationFrame(frame);
    };
  }, [ref, on]);
}

/** Lets a table that is wider than its place scroll sideways by itself instead of widening the page.
 * Every table is measured as it wants to be first, so one that fits again goes back to normal. */
function fitTables(root: ParentNode) {
  const tables = [...root.querySelectorAll<HTMLElement>("table")].filter((x) => !x.closest(".table-scroll"));
  for (const x of tables) x.classList.remove("too-wide");
  const wide = tables.filter((x) => {
    const box = x.parentElement;
    if (!box) return false;
    const pad = getComputedStyle(box);
    return x.offsetWidth > box.clientWidth - parseFloat(pad.paddingLeft) - parseFloat(pad.paddingRight) + 1;
  });
  for (const x of wide) x.classList.add("too-wide");
}

/** A side list (settings sections, a policy's settings) that folds behind a button on narrow screens
 * and shows as it is on wide ones. Picking something in it folds it again, and so do Escape and any other
 * way to another place (`at`): a link elsewhere on the page, the browser's Back, a new item made here. */
export function NarrowFold({ label, at, children }: { label: ReactNode; /** Where the page is now. */ at?: string; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const toggle = useRef<HTMLButtonElement>(null);
  const body = useRef<HTMLDivElement>(null);
  // Folding hides what has the focus: hand it to the button, so the keyboard goes on from here.
  const fold = () => {
    if (open && body.current?.contains(document.activeElement)) toggle.current?.focus({ preventScroll: true });
    setOpen(false);
  };
  useEffect(fold, [at]);
  // The open list scrolls by itself: start it at the place that is open now.
  useEffect(() => {
    const box = body.current;
    const now = open && box?.querySelector<HTMLElement>("a.active");
    if (box && now) box.scrollTop += now.getBoundingClientRect().top - box.getBoundingClientRect().top - box.clientHeight / 3;
  }, [open]);
  return (
    <div
      className={open ? "narrow-fold open" : "narrow-fold"}
      onKeyDown={(e) => {
        if (e.key !== "Escape" || !open) return; // i18n-ignore
        fold();
        toggle.current?.focus({ preventScroll: true });
      }}
    >
      <button ref={toggle} type="button" className="narrow-fold-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span>{label}</span>
        <ChevronDown size={18} aria-hidden="true" />
      </button>
      <div
        ref={body}
        className="narrow-fold-body"
        onClick={(e) => {
          if ((e.target as Element).closest("a, .nav-link:not(.cat)")) fold();
        }}
      >
        {children}
      </div>
    </div>
  );
}
