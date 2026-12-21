// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The save bar: while a page holds unsaved changes, their count, what they change (from what to what),
// Discard and the page's save buttons stay at the bottom of the window however far the page is scrolled.
// Every bar goes into the one SaveDock at the end of <main> (main.tsx), which sticks to the window's
// bottom edge, so it never covers the end of the page and several forms' bars stack.
import { useState, useSyncExternalStore, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { ArrowRight, ChevronDown, PencilLine, Undo2, X } from "lucide-react";
import type { Change } from "./changes";
import { t, tn } from "./i18n";
import { Note } from "./ui";

let dock: HTMLElement | null = null;
const listeners = new Set<() => void>();
const setDock = (el: HTMLElement | null) => {
  dock = el;
  listeners.forEach((f) => f());
};
const subscribe = (f: () => void) => {
  listeners.add(f);
  return () => listeners.delete(f);
};

/** Where the bars show; once, as the last thing in <main>. */
export function SaveDock() {
  return <div className="save-dock" ref={setDock} />;
}

/** A page's message: pages.tsx `Flash`, or the settings page's tone and text. */
export type BarMessage = string | { error: string } | { tone: "ok" | "bad"; text: string } | null;

/** The most changes listed at once; a policy made from a template can hold thousands. */
const LIMIT = 200;

/** The list behind "Show changes". */
export function ChangeList({ changes }: { changes: Change[] }) {
  const groups: { name?: string; items: Change[] }[] = [];
  for (const c of changes.slice(0, LIMIT)) {
    const last = groups[groups.length - 1];
    if (last && last.name === c.group) last.items.push(c);
    else groups.push({ name: c.group, items: [c] });
  }
  return (
    <div className="change-list">
      {groups.map((g, i) => (
        <div key={i}>
          {g.name && <h4>{g.name}</h4>}
          <ul>
            {g.items.map((c, j) => (
              <li key={j}>
                <span className="change-label">{c.label}</span>
                <span className="change-values">
                  {c.from === undefined ? <span className="muted">{t("Not set")}</span> : <del>{c.from}</del>}
                  <ArrowRight size={14} role="img" aria-label={t("changes to")} />
                  {c.to === undefined ? <span className="muted">{t("Not set")}</span> : <ins>{c.to}</ins>}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ))}
      {changes.length > LIMIT && <p className="muted small-text">{t("Showing the first {shown} of {total} changes.", { shown: LIMIT, total: changes.length })}</p>}
    </div>
  );
}

interface Props {
  /** What the changes belong to, e.g. the settings category or the policy's name. */
  title: string;
  /** Whether there is something to save. */
  open: boolean;
  /** What would change; null while that isn't known. */
  changes: Change[] | null;
  /** Says more than the number of changes, e.g. that they are saved as a draft. */
  status?: ReactNode;
  onDiscard: () => void;
  discardLabel?: string;
  busy?: boolean;
  /** The page's save buttons. */
  children: ReactNode;
  /** The result of saving or an error: it shows here, where the button was pressed. */
  msg?: BarMessage;
  onCloseMsg?: () => void;
}

export function SaveBar({ title, open, changes, status, onDiscard, discardLabel, busy, children, msg, onCloseMsg }: Props) {
  const [show, setShow] = useState(false);
  const target = useSyncExternalStore(subscribe, () => dock, () => null);
  if (!open && show) setShow(false);
  if (!open && !msg) return null;
  const note = !msg ? null : typeof msg === "string" ? { tone: "ok" as const, text: msg } : "error" in msg ? { tone: "bad" as const, text: msg.error } : msg;
  const n = changes?.length ?? 0;
  const bar = (
    <div className="save-bar" role="region" aria-label={t("Unsaved changes: {title}", { title })}>
      {note && (
        <div className="save-bar-msg" role="status">
          <Note tone={note.tone}>{note.text}</Note>
          {onCloseMsg && (
            <button type="button" className="icon-only" title={t("Close")} onClick={onCloseMsg}>
              <X size={16} aria-hidden="true" />
            </button>
          )}
        </div>
      )}
      {open && show && changes && (n > 0 ? <ChangeList changes={changes} /> : <p className="muted">{t("No differences.")}</p>)}
      {open && (
        <div className="save-bar-row">
          <PencilLine size={16} aria-hidden="true" />
          <span className="save-bar-text">
            <strong>{title}</strong> <span className="muted">{status ?? (n > 0 ? tn(n, "{n} unsaved change", "{n} unsaved changes") : t("Unsaved changes"))}</span>
          </span>
          {changes && (
            <button type="button" aria-expanded={show} onClick={() => setShow(!show)}>
              <ChevronDown size={16} aria-hidden="true" className={show ? "" : "flip"} /> {show ? t("Hide changes") : t("Show changes")}
            </button>
          )}
          <button type="button" onClick={onDiscard} disabled={busy}>
            <Undo2 aria-hidden="true" /> {discardLabel ?? t("Discard changes")}
          </button>
          {children}
        </div>
      )}
    </div>
  );
  return target ? createPortal(bar, target) : bar;
}
