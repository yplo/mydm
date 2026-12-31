// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Picking instead of typing: a searchable list for one value (Picker) and one with ticks for several
// (MultiPicker). Any field whose possible values the server or browser knows uses these; what a field
// can hold comes from knownPicker.tsx. Values saved earlier always stay and show, listed or not.
import { useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Check, ChevronDown, X } from "lucide-react";
import { t, tn } from "./i18n";
import { PlatformIcon } from "./ui";

/** One thing to pick. */
export interface Choice {
  value: string;
  label: string;
  /** Said in small print next to the label; searched too. */
  detail?: string;
  platform?: string;
  /** Other values that mean the same (a group's ID where its name is stored). */
  same?: string[];
}

/** Rows shown at once; the rest are found by typing. */
export const SHOWN = 100;

const flat = (s: string) => s.toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g, "");

/** The choices that have every word typed in their label, value or detail; labels that start with the text first. */
export function matching(choices: Choice[], query: string): Choice[] {
  const q = flat(query.trim());
  if (!q) return choices;
  const words = q.split(/\s+/);
  const hits = choices.filter((c) => {
    const hay = flat(`${c.label} ${c.value} ${c.detail ?? ""}`);
    return words.every((w) => hay.includes(w));
  });
  const first = (c: Choice) => (flat(c.label).startsWith(q) || flat(c.value).startsWith(q) ? 0 : 1);
  return hits.map((c, i) => ({ c, i })).sort((a, b) => first(a.c) - first(b.c) || a.i - b.i).map((x) => x.c);
}

/** The choice a stored value means, if it is listed. */
export function choiceOf(choices: Choice[], value: string): Choice | undefined {
  return choices.find((c) => c.value === value) ?? choices.find((c) => c.same?.includes(value));
}

/** Typed text as values: a listed choice as it is, else split at commas and new lines (pasted lists), each part a listed choice where it names one. */
export function typedValues(text: string, choices: Choice[]): string[] {
  const s = text.trim();
  const listed = (x: string) => choices.find((c) => [c.label, c.value, ...(c.same ?? [])].some((v) => flat(v) === flat(x)))?.value;
  const whole = listed(s);
  if (whole !== undefined) return [whole];
  return s
    .split(/[,\n]/)
    .map((x) => x.trim())
    .filter(Boolean)
    .map((x) => listed(x) ?? x);
}

/** `value` with `more` at the end, each once. */
export const withValues = (value: string[], more: string[]) => [...value, ...more.filter((v, i) => !value.includes(v) && more.indexOf(v) === i)];

/** Where the list goes: under its field, or above it when there is more room there. */
export function listPlace(field: { left: number; top: number; bottom: number; width: number }, width: number, height: number) {
  const below = height - field.bottom - 8;
  const above = field.top - 8;
  const up = below < 220 && above > below;
  const w = Math.min(Math.max(field.width, 240), width - 16);
  return {
    left: `${Math.max(8, Math.min(field.left, width - w - 8))}px`,
    width: `${w}px`,
    maxHeight: `${Math.max(80, Math.min(340, up ? above : below))}px`,
    top: up ? "auto" : `${field.bottom}px`,
    bottom: up ? `${height - field.top}px` : "auto",
  };
}

interface Common {
  id?: string;
  /** Accessible name, where no <label htmlFor> names the field. */
  label?: string;
  /** What can be picked; null while loading. */
  choices: Choice[] | null;
  placeholder?: string;
  disabled?: boolean;
  /** Values that aren't in the list may be typed too. */
  other?: boolean;
  /** Called with what is typed, when the server does the searching (`choices` are then its answer). */
  onSearch?: (q: string) => void;
}

interface Row {
  key: string;
  choice?: Choice;
  text: ReactNode;
  on: boolean;
  run: () => void;
}

/** The text field with its list below; Picker and MultiPicker decide what a row does. */
function Box({
  id,
  label,
  choices,
  placeholder,
  disabled,
  shown,
  query,
  setQuery,
  open,
  setOpen,
  rows,
  more,
  multi,
  onEnter,
  onErase,
  onLeave,
  clear,
}: Common & {
  shown: string;
  query: string | null;
  setQuery: (q: string | null) => void;
  open: boolean;
  setOpen: (o: boolean) => void;
  rows: Row[];
  more: number;
  multi?: boolean;
  /** Enter with no row marked. */
  onEnter?: () => void;
  /** Backspace in an empty field. */
  onErase?: () => void;
  onLeave: () => void;
  clear?: () => void;
}) {
  const own = useId();
  const list = `${own}-list`;
  const [active, setActive] = useState(-1);
  const ul = useRef<HTMLUListElement>(null);
  useEffect(() => {
    if (open && active >= 0) ul.current?.querySelector('[data-active="true"]')?.scrollIntoView({ block: "nearest" });
  }, [active, open]);
  // The list is a popover: drawn over everything, so a table or card that scrolls never cuts it off.
  const box = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const list = ul.current;
    if (!open || !list || !box.current) return;
    const place = () => {
      const r = box.current!.getBoundingClientRect();
      Object.assign(list.style, listPlace(r, window.innerWidth, window.innerHeight));
    };
    place();
    list.showPopover?.();
    const scrolled = (e: Event) => e.target !== list && place();
    window.addEventListener("scroll", scrolled, true);
    window.addEventListener("resize", place);
    return () => {
      window.removeEventListener("scroll", scrolled, true);
      window.removeEventListener("resize", place);
    };
  }, [open]);
  const show = () => {
    if (disabled || open) return;
    setActive(multi ? -1 : rows.findIndex((r) => r.on));
    setOpen(true);
  };
  const key = (e: KeyboardEvent) => {
    const k = e.key;
    if (k === "ArrowDown" || k === "ArrowUp") { // i18n-ignore
      e.preventDefault();
      if (!open) return show();
      setActive((a) => (k === "ArrowDown" ? Math.min(a + 1, rows.length - 1) : Math.max(a - 1, 0))); // i18n-ignore
    } else if (k === "Escape" && open) { // i18n-ignore
      e.preventDefault();
      setQuery(null);
      setOpen(false);
    } else if (k === "Enter" && open) { // i18n-ignore
      // Never submits the form around it while the list is open.
      e.preventDefault();
      if (rows[active]) rows[active].run();
      else onEnter?.();
    } else if (k === "Backspace" && !query) onErase?.(); // i18n-ignore
  };
  return (
    <div className={`pick-box${disabled ? " disabled" : ""}`} ref={box}>
      <input
        id={id}
        type="text"
        role="combobox"
        autoComplete="off"
        spellCheck={false}
        aria-label={label}
        aria-expanded={open}
        aria-controls={list}
        aria-autocomplete="list"
        aria-activedescendant={open && rows[active] ? `${list}-${active}` : undefined}
        disabled={disabled}
        placeholder={placeholder}
        value={query ?? shown}
        onChange={(e) => {
          setQuery(e.target.value);
          setActive(e.target.value.trim() ? 0 : -1);
          setOpen(true);
        }}
        onFocus={(e) => {
          e.target.select();
          show();
        }}
        onClick={show}
        onBlur={() => {
          onLeave();
          setQuery(null);
          setOpen(false);
        }}
        onKeyDown={key}
      />
      {clear && !disabled && (
        <button type="button" className="pick-clear" title={t("Clear")} aria-label={t("Clear")} onMouseDown={(e) => e.preventDefault()} onClick={clear}>
          <X size={14} aria-hidden="true" />
        </button>
      )}
      <ChevronDown className="pick-arrow" size={16} aria-hidden="true" />
      {open && (
        // The mouse never takes the focus from the field, so picking and scrolling don't close the list.
        <ul className="suggest-list pick-list" id={list} ref={ul} popover="manual" role="listbox" aria-multiselectable={multi || undefined} onMouseDown={(e) => e.preventDefault()}>
          {choices === null && (
            <li className="disabled" role="presentation">
              {t("Loading…")}
            </li>
          )}
          {choices !== null && rows.length === 0 && (
            <li className="disabled" role="presentation">
              {query?.trim() ? t("Nothing matches.") : t("Nothing to choose from yet.")}
            </li>
          )}
          {rows.map((r, i) => (
            <li key={r.key} id={`${list}-${i}`} role="option" aria-selected={r.on} data-active={i === active} className={i === active ? "active" : ""} onMouseEnter={() => setActive(i)} onClick={r.run}>
              <span className={multi ? `pick-tick${r.on ? " on" : ""}` : "suggest-check"}>{r.on && <Check size={14} aria-hidden="true" />}</span>
              {r.choice?.platform && <PlatformIcon platform={r.choice.platform} size={14} />}
              <span className="pick-text">
                {r.text}
                {r.choice?.detail && <small className="muted">{r.choice.detail}</small>}
              </span>
            </li>
          ))}
          {more > 0 && (
            <li className="disabled" role="presentation">
              {tn(more, "{n} more: type to narrow the list", "{n} more: type to narrow the list")}
            </li>
          )}
        </ul>
      )}
    </div>
  );
}

/** Keeps a click inside from reaching a <label> around the field, which would open the list again. */
const own = { onClick: (e: { preventDefault: () => void }) => e.preventDefault() };

/** One value from a list, found by typing. */
export function Picker({
  value,
  onChange,
  none,
  choices,
  other,
  onSearch,
  ...box
}: Common & {
  value: string;
  /** `label` is what the picked choice is called. */
  onChange: (v: string, label?: string) => void;
  /** What an empty value means ("No trial"); left out, the field can only be cleared when `other`. */
  none?: string;
}) {
  const [open, setOpen] = useState(false);
  const [query, setText] = useState<string | null>(null);
  // Found by the server, the choice may be gone from its next answer: remember what it was called.
  const [picked, setPicked] = useState<Choice | null>(null);
  const setQuery = (q: string | null) => {
    setText(q);
    onSearch?.(q ?? "");
    // Typed text counts at once where any text will do, so Save sees it.
    if (q !== null && other) onChange(q.trim());
  };
  const now = choiceOf(choices ?? [], value) ?? (picked?.value === value ? picked : undefined);
  const found = onSearch ? (choices ?? []) : matching(choices ?? [], query ?? "");
  const pick = (c: Choice | null) => {
    setPicked(c);
    onChange(c?.value ?? "", c?.label);
    setText(null);
    setOpen(false);
  };
  const rows: Row[] = found.slice(0, SHOWN).map((c) => ({ key: c.value, choice: c, text: c.label, on: c.value === now?.value, run: () => pick(c) }));
  if (none !== undefined && !query?.trim()) rows.unshift({ key: "", text: <span className="muted">{none}</span>, on: value === "", run: () => pick(null) });
  const gone = value !== "" && choices !== null && !now && !other && !onSearch;
  return (
    <div className="pick" {...own}>
      <Box
        {...box}
        choices={choices}
        placeholder={box.placeholder ?? none ?? t("Choose…")}
        shown={now?.label ?? value}
        query={query}
        setQuery={setQuery}
        open={open}
        setOpen={setOpen}
        rows={rows}
        more={found.length - SHOWN}
        onEnter={() => {
          setText(null);
          setOpen(false);
        }}
        onLeave={() => undefined}
        clear={value !== "" && (none !== undefined || other || gone) ? () => pick(null) : undefined}
      />
      {gone && <small className="bad">{t("“{value}” isn't there any more. Choose another or clear it.", { value })}</small>}
    </div>
  );
}

/** Several values from a list: ticked in the list, shown below the field in the order they were picked. */
export function MultiPicker({
  value,
  onChange,
  choices,
  other,
  onSearch,
  none,
  accepts,
  ...box
}: Common & {
  value: string[];
  onChange: (v: string[]) => void;
  /** What an empty list means ("Every group"). */
  none?: string;
  /** With `other`: whether a typed value outside the list will do; left out, any text does. */
  accepts?: (v: string) => boolean;
}) {
  const [open, setOpen] = useState(false);
  const [query, setText] = useState<string | null>(null);
  const setQuery = (q: string | null) => {
    setText(q);
    onSearch?.(q ?? "");
  };
  const listed = choices ?? [];
  const stored = (c: Choice) => value.find((v) => v === c.value || c.same?.includes(v));
  const toggle = (c: Choice) => {
    const v = stored(c);
    onChange(v === undefined ? [...value, c.value] : value.filter((x) => x !== v));
    if (query) setQuery("");
  };
  const typed = typedValues(query ?? "", listed);
  const fits = !accepts || typed.every((v) => accepts(v));
  const add = () => {
    if (!other || !typed.length || !fits) return;
    onChange(withValues(value, typed.filter((v) => !listed.some((c) => c.value === v && stored(c) !== undefined))));
    setQuery(null);
  };
  const found = onSearch ? listed : matching(listed, query ?? "");
  const rows: Row[] = found.slice(0, SHOWN).map((c) => ({ key: c.value, choice: c, text: c.label, on: stored(c) !== undefined, run: () => toggle(c) }));
  const text = query?.trim() ?? "";
  if (other && text && fits && !listed.some((c) => c.value === text || c.label === text)) {
    const row = { key: "\n", text: t("Add “{text}”", { text }), on: false, run: add };
    if (text.includes("*") || rows.length === 0) rows.unshift(row);
    else rows.push(row);
  }
  return (
    <div className="pick" {...own}>
      <Box
        {...box}
        choices={choices}
        placeholder={box.placeholder ?? (value.length ? t("Add another…") : (none ?? t("Choose…")))}
        shown=""
        query={query}
        setQuery={setQuery}
        open={open}
        setOpen={setOpen}
        rows={rows}
        more={found.length - SHOWN}
        multi
        onEnter={add}
        onErase={() => value.length > 0 && !box.disabled && onChange(value.slice(0, -1))}
        onLeave={add}
      />
      {value.length > 0 && (
        <div className="chips pick-chips">
          {value.map((v) => {
            const c = choiceOf(listed, v);
            const gone = choices !== null && !c && !other && !onSearch;
            const name = c?.label ?? v;
            return (
              <span key={v} className={`chip${gone ? " chip-gone" : ""}`} title={gone ? t("Not there any more") : c && c.label !== c.value ? c.value : undefined}>
                {c?.platform && <PlatformIcon platform={c.platform} size={13} />}
                {name}
                {!box.disabled && (
                  <button type="button" title={t("Remove")} aria-label={t("Remove {name}", { name })} onClick={() => onChange(value.filter((x) => x !== v))}>
                    <X size={13} aria-hidden="true" />
                  </button>
                )}
              </span>
            );
          })}
        </div>
      )}
    </div>
  );
}
