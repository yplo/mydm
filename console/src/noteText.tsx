// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Shows the Markdown that docs/UPGRADING.md uses: nested lists, **bold**, *emphasis*, `code` and
// links. Everything becomes React elements, never HTML, so a tag in the text shows as written.
import type { ReactNode } from "react";
import { PROJECT_URL } from "./about";

/** Where a link of the upgrade notes goes: a web address as it is, a guide to the project's copy. */
export function noteHref(to: string): string | null {
  if (/^https?:\/\//i.test(to)) return to;
  if (to.startsWith("#")) return `${PROJECT_URL}/blob/main/docs/UPGRADING.md${to}`;
  if (/^(\.\.\/)?[\w-][\w./-]*(#[\w-]*)?$/.test(to)) return new URL(`docs/${to}`, `${PROJECT_URL}/blob/main/`).href;
  return null;
}

const INLINE = /`([^`]+)`|\*\*((?:[^*`]|`[^`]*`|\*(?!\*))+)\*\*|(?<![\w*])\*(?=\S)([^*]+?)\*(?!\w)|\[((?:[^\]`]|`[^`]*`)+)\]\(([^()\s]+)\)/g;

/** One line of text with its bold, emphasis, code and links. */
export function inline(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  for (const m of text.matchAll(INLINE)) {
    if (m.index > last) out.push(text.slice(last, m.index));
    last = m.index + m[0].length;
    const key = m.index;
    if (m[1] !== undefined) out.push(<code key={key}>{m[1]}</code>);
    else if (m[2] !== undefined) out.push(<strong key={key}>{inline(m[2])}</strong>);
    else if (m[3] !== undefined) out.push(<em key={key}>{inline(m[3])}</em>);
    else {
      const href = noteHref(m[5]);
      const label = inline(m[4]);
      out.push(
        href ? (
          <a key={key} href={href} target="_blank" rel="noreferrer">
            {label}
          </a>
        ) : (
          <span key={key}>{label}</span>
        ),
      );
    }
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

export interface NoteItem {
  text: string;
  items: NoteItem[];
}

/** The list items of a note, nested by their indent. A line without a dash continues the one before. */
export function noteItems(md: string): NoteItem[] {
  const top: NoteItem[] = [];
  const open: { indent: number; item: NoteItem }[] = [];
  for (const line of md.split("\n")) {
    const [, space, dash, text] = /^( *)(- )?(.*)$/.exec(line.trimEnd()) ?? ["", "", "", ""];
    if (!text) continue;
    if (!dash && open.length) {
      open[open.length - 1].item.text += ` ${text}`;
      continue;
    }
    while (open.length && open[open.length - 1].indent >= space.length) open.pop();
    const item = { text, items: [] };
    (open.length ? open[open.length - 1].item.items : top).push(item);
    open.push({ indent: space.length, item });
  }
  return top;
}

/** Upgrade notes as a formatted list. */
export function NoteList({ items }: { items: NoteItem[] }) {
  return (
    <ul className="note-list">
      {items.map((i, n) => (
        <li key={n}>
          {inline(i.text)}
          {i.items.length > 0 && <NoteList items={i.items} />}
        </li>
      ))}
    </ul>
  );
}
