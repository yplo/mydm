// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A page with a tree of its sections beside the open one: Settings, a device, Groups. Each section is an
// address, so it can be bookmarked. The caller holds the search text, since what it searches differs.
import { useEffect, useRef, type ReactNode } from "react";
import { Search, type LucideIcon } from "lucide-react";
import { t } from "./i18n";
import { NarrowFold } from "./narrow";
import { routeOf } from "./place";

export interface SideNode {
  id: string;
  label: string;
  /** Address without `#/`. */
  route: string;
  icon?: LucideIcon;
  /** A short state after the name, such as a count. */
  badge?: ReactNode;
  /** Parts of this section, shown while it is open or a search finds them. */
  children?: SideNode[];
}

export interface SideGroup {
  id: string;
  label?: string;
  nodes: SideNode[];
}

/** The groups with only the nodes whose name, or a part's name, has the text; empty groups are left out. */
export function filterGroups(groups: SideGroup[], q: string): SideGroup[] {
  const s = q.trim().toLowerCase();
  if (!s) return groups;
  const hit = (n: SideNode): boolean => n.label.toLowerCase().includes(s) || !!n.children?.some(hit);
  return groups.map((g) => ({ ...g, nodes: g.label?.toLowerCase().includes(s) ? g.nodes : g.nodes.filter(hit) })).filter((g) => g.nodes.length > 0);
}

export function TreeLayout({
  label,
  groups,
  active,
  part,
  onAgain,
  search,
  empty,
  foot,
  children,
}: {
  /** What the tree lists, for screen readers. */
  label: string;
  groups: SideGroup[];
  /** Id of the open section. */
  active?: string;
  /** Id of the part of it the address is at. */
  part?: string;
  /** The address that is open already was picked again: the browser reports no change, so go back to it here. */
  onAgain?: () => void;
  search?: { label: string; value: string; onChange: (v: string) => void };
  /** Shown when a search finds nothing. */
  empty?: string;
  /** Under the tree, e.g. a form to add an item. */
  foot?: ReactNode;
  children: ReactNode;
}) {
  const body = useRef<HTMLDivElement>(null);
  const last = useRef(active);
  useEffect(() => {
    if (last.current === active) return;
    last.current = active;
    // The last section may have been scrolled down: start the new one at its top.
    if ((body.current?.getBoundingClientRect().top ?? 0) < 0) body.current?.scrollIntoView({ block: "start" });
  }, [active]);
  const open = groups.flatMap((g) => g.nodes).find((n) => n.id === active);
  const searching = !!search?.value.trim();
  const link = (n: SideNode, on: boolean, current: "page" | "location") => (
    <a
      key={n.id}
      href={`#/${n.route}`}
      className={on ? "active" : ""}
      aria-current={on ? current : undefined}
      onClick={() => {
        if (routeOf(window.location.hash) === n.route) onAgain?.();
      }}
    >
      {n.icon && <n.icon size={16} aria-hidden="true" />}
      <span className="settings-tree-name">{n.label}</span>
      {n.badge}
    </a>
  );
  return (
    <div className="settings-layout">
      <aside className="settings-tree" aria-label={label}>
        <NarrowFold label={open ? t("Section: {name}", { name: open.label }) : label} at={`${active ?? ""}/${part ?? ""}`}>
          {search && (
            <div className="searchbox">
              <Search size={16} aria-hidden="true" />
              <input className="search" aria-label={search.label} placeholder={search.label} value={search.value} onChange={(e) => search.onChange(e.target.value)} />
            </div>
          )}
          {groups.map((g) => (
            <div key={g.id} className="settings-tree-group">
              {g.label && <div className="nav-title">{g.label}</div>}
              {g.nodes.map((n) => (
                <div key={n.id}>
                  {link(n, active === n.id, "page")}
                  {n.children && (active === n.id || searching) && <div className="settings-tree-parts">{n.children.map((c) => link(c, active === n.id && part === c.id, "location"))}</div>}
                </div>
              ))}
            </div>
          ))}
          {searching && groups.length === 0 && <p className="muted small-text">{empty ?? t("Nothing matches.")}</p>}
          {foot}
        </NarrowFold>
      </aside>
      <div className="settings-body" ref={body}>
        {children}
      </div>
    </div>
  );
}
