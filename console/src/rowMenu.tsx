// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The "more actions" button of a table row and its menu, so that a row keeps one line of buttons.
import { useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent } from "react";
import { createPortal } from "react-dom";
import { Ellipsis, type LucideIcon } from "lucide-react";

export interface MenuItem {
  label: string;
  icon: LucideIcon;
  /** What it does, as a tooltip. */
  title?: string;
  run: () => void;
}

/** Where focus goes in a menu of `count` items; null for a key the menu doesn't use. */
export function menuMove(key: string, at: number, count: number): number | null {
  switch (key) {
    case "ArrowDown": // i18n-ignore
      return (at + 1) % count;
    case "ArrowUp": // i18n-ignore
      return (at - 1 + count) % count;
    case "Home": // i18n-ignore
      return 0;
    case "End": // i18n-ignore
      return count - 1;
    default:
      return null;
  }
}

export function RowMenu({ label, items, disabled }: { label: string; items: MenuItem[]; disabled?: boolean }) {
  const [open, setOpen] = useState(false);
  const [place, setPlace] = useState({ top: 0, left: 0 });
  const button = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  // Fixed to the window, since the table's own scroll box would cut it off.
  useLayoutEffect(() => {
    if (!open || !button.current || !menu.current) return;
    const b = button.current.getBoundingClientRect();
    const m = menu.current.getBoundingClientRect();
    const below = b.bottom + 4;
    setPlace({
      top: below + m.height > window.innerHeight ? Math.max(8, b.top - 4 - m.height) : below,
      left: Math.max(8, Math.min(b.right - m.width, window.innerWidth - m.width - 8)),
    });
    menu.current.querySelector("button")?.focus({ preventScroll: true });
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const close = () => setOpen(false);
    const outside = (e: PointerEvent) => {
      const at = e.target as Node;
      if (!menu.current?.contains(at) && !button.current?.contains(at)) close();
    };
    window.addEventListener("pointerdown", outside);
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    return () => {
      window.removeEventListener("pointerdown", outside);
      window.removeEventListener("scroll", close, true);
      window.removeEventListener("resize", close);
    };
  }, [open]);
  const keys = (e: KeyboardEvent) => {
    if (e.key === "Escape" || e.key === "Tab") { // i18n-ignore
      setOpen(false);
      button.current?.focus();
      if (e.key === "Escape") e.preventDefault(); // i18n-ignore
      return;
    }
    const all = [...(menu.current?.querySelectorAll("button") ?? [])];
    const to = menuMove(e.key, all.indexOf(document.activeElement as HTMLButtonElement), all.length);
    if (to === null) return;
    e.preventDefault();
    all[to].focus();
  };
  if (items.length === 0) return null;
  return (
    <>
      <button ref={button} className="icon-only" aria-haspopup="menu" aria-expanded={open} aria-label={label} title={label} disabled={disabled} onClick={() => setOpen(!open)}>
        <Ellipsis size={16} aria-hidden="true" />
      </button>
      {open &&
        createPortal(
          <div ref={menu} className="row-menu" role="menu" aria-label={label} style={place} onKeyDown={keys} onClick={(e) => e.stopPropagation()}>
            {items.map((i) => (
              <button
                key={i.label}
                role="menuitem"
                title={i.title}
                onClick={() => {
                  setOpen(false);
                  button.current?.focus();
                  i.run();
                }}
              >
                <i.icon size={16} aria-hidden="true" /> {i.label}
              </button>
            ))}
          </div>,
          document.body,
        )}
    </>
  );
}
