// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The sidebar's tree (navTree.ts): the area you are in is open, the arrow opens another one without
// leaving the page. `PartStrip` shows the open page's neighbours above it where the sidebar is folded away.
import { useEffect, useState } from "react";
import { ChevronRight } from "lucide-react";
import type { NavNode } from "./navTree";
import { t, tn } from "./i18n";
import { useLoad } from "./pages";

/** A node's key: its first child has the same address. */
const keyOf = (n: NavNode, depth: number) => `${depth}:${n.label}`;

/** How many items wait for an admin on a page. */
function Waiting({ path, status }: { path: string; status?: string }) {
  // A plain list, or a paged one (`{items, total}`), whose total counts every page.
  const [got] = useLoad<{ status?: string }[] | { total: number }>(path);
  const n = Array.isArray(got) ? got.filter((r) => !status || r.status === status).length : (got?.total ?? 0);
  return n > 0 ? <span className="nav-count" title={tn(n, "{n} waiting", "{n} waiting")}>{n}</span> : null;
}

function Branch({ nodes, path, depth }: { nodes: NavNode[]; path: NavNode[]; depth: number }) {
  // What the arrows opened or closed; going to another page starts again from the page's own path.
  const [set, setSet] = useState<Record<string, boolean>>({});
  const here = path[depth];
  useEffect(() => setSet({}), [here?.label]);
  return (
    <ul className={depth ? "nav-sub" : "nav-tree"}>
      {nodes.map((n) => {
        const key = keyOf(n, depth);
        const inPath = here?.label === n.label;
        const open = !!n.children && (set[key] ?? inPath);
        const current = inPath && (path.length === depth + 1 || !open);
        return (
          <li key={key}>
            <div className="nav-row">
              <a href={`#/${n.route}`} className={current ? "active" : inPath ? "within" : ""} aria-current={current ? "page" : undefined} onClick={() => n.children && setSet({ ...set, [key]: true })}>
                <n.icon size={depth ? 15 : 18} aria-hidden="true" />
                {n.label}
                {n.waiting && <Waiting {...n.waiting} />}
              </a>
              {n.children && (
                <button type="button" className="nav-twisty" aria-expanded={open} aria-label={open ? t("Close {name}", { name: n.label }) : t("Open {name}", { name: n.label })} onClick={() => setSet({ ...set, [key]: !open })}>
                  <ChevronRight size={15} aria-hidden="true" />
                </button>
              )}
            </div>
            {open && <Branch nodes={n.children!} path={inPath ? path : []} depth={depth + 1} />}
          </li>
        );
      })}
    </ul>
  );
}

export function NavTree({ nodes, path }: { nodes: NavNode[]; path: NavNode[] }) {
  return <Branch nodes={nodes} path={path} depth={0} />;
}

/** Narrow screens only (style.css): the pages beside the open one, as a strip of tabs. */
export function PartStrip({ path }: { path: NavNode[] }) {
  const list = path[path.length - 2]?.children;
  const last = path[path.length - 1];
  if (!list || list.length < 2) return null;
  return (
    <div className="tabs part-strip">
      {list.map((n) => (
        <a key={n.label} href={`#/${n.route}`} className={n === last ? "tab active" : "tab"} aria-current={n === last ? "page" : undefined}>
          <n.icon size={16} aria-hidden="true" /> {n.label}
        </a>
      ))}
    </div>
  );
}
