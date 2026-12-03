// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Administrative Templates (docs/contracts/v1.md §16): import ADMX/ADML files, browse and search the
// policies they define, and the editor for windows.admin_templates@1 settings (a searchable policy
// picker with a folder tree like the Group Policy editor's and the template's own options, instead of the generated form). The server resolves each
// choice into registry values at publish; the preview here calls the same code.

import { useEffect, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Folder as FolderIcon, FolderOpen, FolderUp, LayoutTemplate, Monitor, Plus, Search, Trash2, User, X } from "lucide-react";
import { api } from "./api";
import { Empty, Note, Section } from "./ui";

import { t, tj, tn } from "./i18n";
type J = null | boolean | number | string | J[] | { [k: string]: J };

export interface PolicySummary {
  id: string;
  title: string;
  class: "machine" | "user" | "both";
  category: string[];
  category_id?: string;
  key: string;
  value_name?: string;
  supported_on?: string;
  file: string;
}

interface Element {
  id: string;
  kind: "boolean" | "decimal" | "text" | "multi_text" | "enum" | "list";
  label: string;
  default?: J;
  required?: boolean;
  min?: number;
  max?: number;
  max_length?: number;
  max_strings?: number;
  explicit_value?: boolean;
  value_prefix?: string;
  items?: { id: string; title: string }[];
}

interface PolicyDetail extends PolicySummary {
  explain?: string;
  elements: Element[];
}

interface TemplateInfo {
  file_name: string;
  namespace: string;
  revision: string;
  languages: string[];
  policy_count: number;
  imported_by: string;
  imported_at: string;
}

/** One entry of a windows.admin_templates@1 value. */
export interface ChosenPolicy {
  id: string;
  class: "machine" | "user";
  state: "enabled" | "disabled";
  elements?: Record<string, J>;
  title?: string;
  values?: J[];
}

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Template files are UTF-8 or UTF-16 with a byte order mark. */
export function decodeTemplate(b: Uint8Array): string {
  if (b[0] === 0xff && b[1] === 0xfe) return new TextDecoder("utf-16le").decode(b.subarray(2));
  if (b[0] === 0xfe && b[1] === 0xff) return new TextDecoder("utf-16be").decode(b.subarray(2));
  if (b[0] === 0x3c && b[1] === 0) return new TextDecoder("utf-16le").decode(b);
  return new TextDecoder("utf-8").decode(b);
}

/** Group picked files into templates: each .admx with the .adml of the same name per language folder. */
export function groupTemplates(files: { path: string; name: string }[], langs: string[]): Map<string, { admx?: number; adml: Record<string, number> }> {
  const out = new Map<string, { admx?: number; adml: Record<string, number> }>();
  const wanted = new Set(langs.map((l) => l.toLowerCase()));
  files.forEach((f, i) => {
    const lower = f.name.toLowerCase();
    const base = lower.replace(/\.(admx|adml)$/, "");
    const entry = out.get(base) ?? { adml: {} };
    if (lower.endsWith(".admx")) entry.admx = i;
    else if (lower.endsWith(".adml")) {
      const parts = f.path.split("/");
      const lang = parts.length >= 2 ? parts[parts.length - 2] : "en-US";
      if (wanted.size === 0 || wanted.has(lang.toLowerCase())) entry.adml[lang] = i;
    } else return;
    out.set(base, entry);
  });
  return out;
}

function Importer({ onDone }: { onDone: () => void }) {
  const [status, setStatus] = useState<string | null>(null);
  const [errors, setErrors] = useState<string[]>([]);
  const [langs, setLangs] = useState("en-US");
  const run = async (list: FileList | null) => {
    if (!list || !list.length) return;
    const files = Array.from(list);
    const groups = groupTemplates(
      files.map((f) => ({ path: (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name, name: f.name })),
      langs.split(/[ ,]+/).filter(Boolean),
    );
    const todo = [...groups.entries()].filter(([, g]) => g.admx !== undefined);
    const errs: string[] = [];
    let n = 0;
    for (const [, g] of todo) {
      const admxFile = files[g.admx!];
      setStatus(t("Importing {v1} of {length}: {name}", { v1: ++n, length: todo.length, name: admxFile.name }));
      try {
        const adml: Record<string, string> = {};
        for (const [lang, i] of Object.entries(g.adml)) adml[lang] = decodeTemplate(new Uint8Array(await files[i].arrayBuffer()));
        const admx = decodeTemplate(new Uint8Array(await admxFile.arrayBuffer()));
        await api.put(`/admx/${encodeURIComponent(admxFile.name)}`, { admx, adml });
      } catch (e) {
        errs.push(`${admxFile.name}: ${msg(e)}`);
      }
    }
    setErrors(errs);
    setStatus(todo.length ? t("Imported {v1} of {length} templates.", { v1: todo.length - errs.length, length: todo.length }) : t("No .admx files in what you picked."));
    onDone();
  };
  return (
    <div className="admx-import">
      <p className="hint">
        {tj("Pick a {folder} folder (on any Windows PC: {path}, or the Administrative Templates Microsoft and other vendors publish for Edge, Office, Chrome…). Each {admx} is imported with its {adml} files from the language folders below. Importing a file again replaces it.", {
          folder: <span className="mono">PolicyDefinitions</span>, // i18n-ignore
          path: <span className="mono">C:\Windows\PolicyDefinitions</span>, // i18n-ignore
          admx: <span className="mono">.admx</span>,
          adml: <span className="mono">.adml</span>,
        })}
      </p>
      <label className="field">
        <span className="label">{t("Languages")}<small className="hint">{t("Language folders to import, e.g. en-US, de-DE.")}</small></span>
        <input value={langs} onChange={(e) => setLangs(e.target.value)} />
      </label>
      <div className="row">
        <label className="button">
          <FolderUp size={16} /> {t("Import a folder")}
          <input
            type="file"
            hidden
            multiple
            // Folder picking: not in React's typings, but supported by every current browser.
            {...({ webkitdirectory: "", directory: "" } as Record<string, string>)}
            onChange={(e) => run(e.target.files)}
          />
        </label>
        <label className="button">
          <Plus size={16} /> {t("Import files")}
          <input type="file" hidden multiple accept=".admx,.adml" onChange={(e) => run(e.target.files)} />
        </label>
      </div>
      {status && <Note>{status}</Note>}
      {errors.length > 0 && (
        <Note tone="bad">
          {errors.slice(0, 10).map((e) => (
            <div key={e}>{e}</div>
          ))}
          {errors.length > 10 && <div>{t("… and {n} more", { n: errors.length - 10 })}</div>}
        </Note>
      )}
    </div>
  );
}

/** A category as `GET /admx/categories` sends it, with its direct policy counts per class. */
export interface Category {
  id: string;
  title: string;
  parent?: string;
  machine?: number;
  user?: number;
}

export type Cls = "machine" | "user";

export interface TreeNode {
  id: string;
  title: string;
  /** Policies in this folder itself, and in it with all its subfolders. */
  direct: number;
  total: number;
  children: TreeNode[];
}

/**
 * The Administrative Templates folders under Computer or User Configuration, as the Group Policy
 * editor shows them: categories nested by parent (ids compare case-insensitively; a parent that
 * isn't imported puts the folder at the top), sorted by title, without folders that hold no policy
 * for that class. Counts missing (an older server) keep every folder.
 */
export function buildTree(cats: Category[], cls: Cls): TreeNode[] {
  const byId = new Map<string, Category>();
  for (const c of cats) byId.set(c.id.toLowerCase(), c);
  const kids = new Map<string, Category[]>();
  const roots: Category[] = [];
  for (const c of cats) {
    const p = c.parent?.toLowerCase();
    if (p && byId.has(p) && p !== c.id.toLowerCase()) kids.set(p, [...(kids.get(p) ?? []), c]);
    else roots.push(c);
  }
  const seen = new Set<string>();
  const make = (c: Category): TreeNode | null => {
    const key = c.id.toLowerCase();
    if (seen.has(key)) return null; // a parent loop in a broken template
    seen.add(key);
    const children = (kids.get(key) ?? []).map(make).filter((n): n is TreeNode => n !== null);
    children.sort((a, b) => a.title.localeCompare(b.title));
    const counted = c.machine !== undefined || c.user !== undefined;
    const direct = counted ? (c[cls] ?? 0) : 1;
    const total = direct + children.reduce((n, k) => n + k.total, 0);
    return total > 0 ? { id: c.id, title: c.title, direct, total, children } : null;
  };
  return roots
    .map(make)
    .filter((n): n is TreeNode => n !== null)
    .sort((a, b) => a.title.localeCompare(b.title));
}

/** Folder titles from the top down to `id` (empty when it isn't in the tree). */
export function pathTo(nodes: TreeNode[], id: string): TreeNode[] {
  for (const n of nodes) {
    if (n.id.toLowerCase() === id.toLowerCase()) return [n];
    const below = pathTo(n.children, id);
    if (below.length) return [n, ...below];
  }
  return [];
}

const PAGE = 100;

function usePolicyList(q: string, cls: Cls | "", category: string | null, direct: boolean, enabled: boolean) {
  const [res, setRes] = useState<{ total: number; items: PolicySummary[] } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [limit, setLimit] = useState(PAGE);
  useEffect(() => setLimit(PAGE), [q, cls, category, direct]);
  // Another folder: drop the last one's list at once rather than show it until the answer comes.
  useEffect(() => setRes(null), [cls, category, direct]);
  useEffect(() => {
    if (!enabled) {
      setRes(null);
      return;
    }
    let live = true;
    const t = setTimeout(
      () => {
        const p = new URLSearchParams({ q, limit: String(Math.min(limit, 200)) });
        if (cls) p.set("class", cls);
        if (category) p.set("category", category);
        if (direct) p.set("direct", "true");
        api
          .get<{ total: number; items: PolicySummary[] }>(`/admx/policies?${p}`)
          .then((r) => live && (setRes(r), setErr(null)))
          .catch((e) => live && setErr(msg(e)));
      },
      q ? 250 : 0,
    );
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [q, cls, category, direct, limit, enabled]);
  return { res, err, more: () => setLimit((l) => Math.min(l + PAGE, 200)), canMore: limit < 200 };
}

const classLabel = (c: string) => (c === "machine" ? t("Computer") : c === "user" ? t("User") : t("Computer or user"));
const ROOTS: { cls: Cls; title: string }[] = [
  { cls: "machine", title: t("Computer Configuration") },
  { cls: "user", title: t("User Configuration") },
];

/** Where the browser points: a class root, or one folder under it. */
interface Spot {
  cls: Cls;
  id: string | null;
}

function FolderItem({ node, cls, depth, spot, open, toggle, select }: { node: TreeNode; cls: Cls; depth: number; spot: Spot | null; open: Set<string>; toggle: (k: string) => void; select: (s: Spot) => void }) {
  const key = `${cls}/${node.id.toLowerCase()}`;
  const isOpen = open.has(key);
  const current = spot?.cls === cls && spot.id?.toLowerCase() === node.id.toLowerCase();
  return (
    <li role="treeitem" aria-expanded={node.children.length ? isOpen : undefined} aria-selected={current}>
      <div className={`admx-node${current ? " current" : ""}`} style={{ paddingLeft: 4 + depth * 14 }}>
        {node.children.length ? (
          <button className="twisty" onClick={() => toggle(key)} title={isOpen ? t("Collapse") : t("Expand")}>
            {isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
          </button>
        ) : (
          <span className="twisty" />
        )}
        <button className="link" onClick={() => select({ cls, id: node.id })}>
          {isOpen ? <FolderOpen size={14} /> : <FolderIcon size={14} />}
          <span>{node.title}</span>
          <small>{node.total}</small>
        </button>
      </div>
      {isOpen && node.children.length > 0 && (
        <ul role="group">
          {node.children.map((k) => (
            <FolderItem key={k.id} node={k} cls={cls} depth={depth + 1} spot={spot} open={open} toggle={toggle} select={select} />
          ))}
        </ul>
      )}
    </li>
  );
}

/**
 * Browse Administrative Templates like the Group Policy editor: Computer and User Configuration
 * with their folders on the left, the policies of the chosen folder on the right; the search box
 * searches inside the chosen folder and everything below it, or everywhere when none is chosen.
 * `onPick` gets the class of the tree the policy was picked from.
 */
export function PolicyBrowser({ onPick, onClose }: { onPick: (p: PolicySummary, cls: Cls) => void; onClose?: () => void }) {
  const [cats, setCats] = useState<Category[] | null>(null);
  const [catErr, setCatErr] = useState<string | null>(null);
  const [spot, setSpot] = useState<Spot | null>(null);
  const [open, setOpen] = useState<Set<string>>(new Set(["machine", "user"]));
  const [q, setQ] = useState("");
  useEffect(() => {
    api
      .get<{ items: Category[] }>("/admx/categories")
      .then((r) => setCats(r.items))
      .catch((e) => setCatErr(msg(e)));
  }, []);
  const trees = useMemo(() => ({ machine: buildTree(cats ?? [], "machine"), user: buildTree(cats ?? [], "user") }), [cats]);
  const searching = q.trim() !== "";
  const list = usePolicyList(q.trim(), spot?.cls ?? "", spot?.id ?? null, !searching, searching || !!spot?.id);
  const toggle = (k: string) =>
    setOpen((o) => {
      const n = new Set(o);
      if (n.has(k)) n.delete(k);
      else n.add(k);
      return n;
    });
  const select = (s: Spot) => {
    setSpot(s);
    // Open the folder and everything above it, so the tree shows where you are.
    setOpen((o) => {
      const n = new Set(o).add(s.cls);
      if (s.id) for (const f of pathTo(trees[s.cls], s.id)) if (f.children.length) n.add(`${s.cls}/${f.id.toLowerCase()}`);
      return n;
    });
  };
  const path = spot?.id ? pathTo(trees[spot.cls], spot.id) : [];
  const here = path[path.length - 1];
  const rootTitle = spot ? ROOTS.find((r) => r.cls === spot.cls)!.title : "";
  const crumbs = spot && (
    <p className="admx-crumbs">
      <button className="link" onClick={() => setSpot({ cls: spot.cls, id: null })}>
        {rootTitle}
      </button>
      {path.map((f) => (
        <span key={f.id}>
          {" › "}
          <button className="link" onClick={() => select({ cls: spot.cls, id: f.id })}>
            {f.title}
          </button>
        </span>
      ))}
    </p>
  );
  const subfolders = spot ? (spot.id ? (here?.children ?? []) : trees[spot.cls]) : [];
  const empty = cats !== null && cats.length === 0;
  return (
    <div className="admx-picker">
      <div className="row">
        <Search size={16} />
        <input
          autoFocus
          placeholder={here ? t("Search in {title}: name, explanation, registry key…", { title: here.title }) : spot ? t("Search {rootTitle}…", { rootTitle }) : t("Search all policies: name, explanation, registry key…")}
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        {q && (
          <button onClick={() => setQ("")} title={t("Clear the search")}>
            <X size={16} />
          </button>
        )}
        {onClose && (
          <button onClick={onClose} title={t("Close")}>
            <X size={16} /> {t("Close")}
          </button>
        )}
      </div>
      {catErr && <Note tone="bad">{catErr}</Note>}
      {empty ? (
        <Empty icon={LayoutTemplate}>{t("No templates imported yet. Import them under Administrative Templates first.")}</Empty>
      ) : (
        <div className="admx-browser">
          <div className="admx-tree" role="navigation" aria-label={t("Administrative Templates folders")}>
            {cats === null && !catErr && <p className="hint">{t("Loading folders…")}</p>}
            <ul role="tree">
              {cats !== null &&
                ROOTS.map((r) => {
                  const isOpen = open.has(r.cls);
                  const current = spot?.cls === r.cls && !spot.id;
                  return (
                    <li key={r.cls} role="treeitem" aria-expanded={isOpen} aria-selected={current}>
                      <div className={`admx-node root${current ? " current" : ""}`}>
                        <button className="twisty" onClick={() => toggle(r.cls)} title={isOpen ? t("Collapse") : t("Expand")}>
                          {isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                        </button>
                        <button className="link" onClick={() => select({ cls: r.cls, id: null })}>
                          {r.cls === "machine" ? <Monitor size={14} /> : <User size={14} />}
                          <span>{r.title}</span>
                        </button>
                      </div>
                      {isOpen && (
                        <ul role="group">
                          {trees[r.cls].map((n) => (
                            <FolderItem key={n.id} node={n} cls={r.cls} depth={1} spot={spot} open={open} toggle={toggle} select={select} />
                          ))}
                        </ul>
                      )}
                    </li>
                  );
                })}
            </ul>
          </div>
          <div className="admx-pane">
            {crumbs}
            {!spot && !searching && <p className="hint">{t("Pick a folder on the left, or search all policies.")}</p>}
            {!searching && subfolders.length > 0 && (
              <ul className="admx-results admx-folders">
                {subfolders.map((f) => (
                  <li key={f.id}>
                    <button className="link" onClick={() => select({ cls: spot!.cls, id: f.id })}>
                      <span className="row">
                        <FolderIcon size={14} /> <strong>{f.title}</strong>
                      </span>
                      <small>
                        {tn(f.total, "{n} policy", "{n} policies")}
                      </small>
                    </button>
                  </li>
                ))}
              </ul>
            )}
            {list.err && <Note tone="bad">{list.err}</Note>}
            {!list.res && !list.err && (searching || spot?.id) && subfolders.length === 0 && <p className="hint">{t("Loading…")}</p>}
            {list.res && list.res.total === 0 && (searching || subfolders.length === 0) && <p className="hint">{searching ? t("No policy matches.") : t("No policies in this folder.")}</p>}
            {list.res && list.res.total > 0 && (
              <>
                <p className="hint">
                  {(() => {
                    const n = list.res.total;
                    const where = searching ? (here ? "below" : spot ? "root" : "all") : "all";
                    const count =
                      where === "below"
                        ? tn(n, "{n} policy in {folder} and below", "{n} policies in {folder} and below", { folder: here!.title })
                        : where === "root"
                          ? tn(n, "{n} policy in {folder}", "{n} policies in {folder}", { folder: rootTitle })
                          : tn(n, "{n} policy", "{n} policies");
                    return n > list.res.items.length ? t("{count}, showing the first {shown}.", { count, shown: list.res.items.length }) : t("{count}.", { count });
                  })()}
                </p>
                <ul className="admx-results">
                  {list.res.items.map((p) => (
                    <li key={p.id}>
                      <button className="link" onClick={() => onPick(p, spot?.cls ?? (p.class === "user" ? "user" : "machine"))}>
                        <strong>{p.title}</strong>
                        <small>
                          {spot ? "" : `${classLabel(p.class)} · `}
                          {searching ? p.category.join(" › ") || p.file : ""}
                          {searching && p.supported_on ? " · " : ""}
                          {p.supported_on ?? ""}
                        </small>
                      </button>
                    </li>
                  ))}
                </ul>
                {list.res.total > list.res.items.length &&
                  (list.canMore ? (
                    <button onClick={list.more}>{t("Show more")}</button>
                  ) : (
                    <p className="hint">{t("Narrow the search or pick a smaller folder to see the rest.")}</p>
                  ))}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function ElementInput({ el, value, onChange }: { el: Element; value: J | undefined; onChange: (v: J | undefined) => void }) {
  const label = (
    <span className="label">
      {el.label}
      {el.required ? " *" : ""}
      {el.kind === "decimal" && <small className="hint">{t("Allowed: {v1} to {v2}.", { v1: el.min ?? 0, v2: el.max ?? "…" })}</small>}
    </span>
  );
  const placeholder = el.default !== undefined && el.default !== null ? `default: ${String(el.default)}` : "";
  switch (el.kind) {
    case "boolean":
      return (
        <label className="field check">
          <input type="checkbox" checked={Boolean(value ?? el.default ?? false)} onChange={(e) => onChange(e.target.checked)} />
          {el.label}
        </label>
      );
    case "decimal":
      return (
        <label className="field">
          {label}
          <input type="number" min={el.min} max={el.max} placeholder={placeholder} value={value === undefined ? "" : String(value)} onChange={(e) => onChange(e.target.value === "" ? undefined : Number(e.target.value))} />
        </label>
      );
    case "text":
      return (
        <label className="field">
          {label}
          <input maxLength={el.max_length} placeholder={placeholder} value={(value as string) ?? ""} onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value)} />
        </label>
      );
    case "enum": {
      const items = el.items ?? [];
      const def = typeof el.default === "number" ? items[el.default]?.id : undefined;
      return (
        <label className="field">
          {label}
          <select value={(value as string) ?? def ?? ""} onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value)}>
            {!el.required && def === undefined && <option value="">{t("(not set)")}</option>}
            {items.map((i) => (
              <option key={i.id} value={i.id}>
                {i.title}
              </option>
            ))}
          </select>
        </label>
      );
    }
    case "multi_text":
    case "list": {
      if (el.kind === "list" && el.explicit_value) {
        const rows = (Array.isArray(value) ? value : []) as { name: string; value: string }[];
        const set = (r: { name: string; value: string }[]) => onChange(r as unknown as J);
        return (
          <div className="field">
            {label}
            <table className="kv">
              <tbody>
                {rows.map((r, i) => (
                  <tr key={i}>
                    <td>
                      <input value={r.name} placeholder={t("name")} onChange={(e) => set(rows.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)))} />
                    </td>
                    <td>
                      <input value={r.value} placeholder={t("value")} onChange={(e) => set(rows.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)))} />
                    </td>
                    <td>
                      <button onClick={() => set(rows.filter((_, j) => j !== i))}>{t("Remove")}</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <button onClick={() => set([...rows, { name: "", value: "" }])}>{t("Add")}</button>
          </div>
        );
      }
      const lines = (Array.isArray(value) ? value : []) as string[];
      return (
        <label className="field">
          <span className="label">
            {el.label}
            <small className="hint">{t("One entry per line.")}</small>
          </span>
          <textarea rows={4} value={lines.join("\n")} onChange={(e) => onChange(e.target.value.split("\n").map((s) => s.trim()).filter(Boolean))} />
        </label>
      );
    }
    default:
      return null;
  }
}

/** Edit one chosen policy: computer or user, Enabled or Disabled, its options, a registry preview. */
function PolicyForm({ chosen, onChange, onRemove }: { chosen: ChosenPolicy; onChange: (c: ChosenPolicy) => void; onRemove: () => void }) {
  const [detail, setDetail] = useState<PolicyDetail | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [preview, setPreview] = useState<J[] | null>(null);
  const [open, setOpen] = useState(!chosen.title);
  useEffect(() => {
    api
      .get<PolicyDetail>(`/admx/policies/${encodeURIComponent(chosen.id)}`)
      .then(setDetail)
      .catch((e) => setErr(t("{policy}: {error} (is its template imported?)", { policy: chosen.id, error: msg(e) })));
  }, [chosen.id]);
  const set = (p: Partial<ChosenPolicy>) => {
    setPreview(null);
    onChange({ ...chosen, ...p });
  };
  const showPreview = async () => {
    try {
      const r = await api.post<{ values: J[] }>("/admx/resolve", { id: chosen.id, class: chosen.class, state: chosen.state, elements: chosen.elements ?? {} });
      setPreview(r.values);
      setErr(null);
    } catch (e) {
      setErr(msg(e));
    }
  };
  const title = detail?.title ?? chosen.title ?? chosen.id;
  return (
    <div className="list-item admx-policy">
      <div className="row">
        <button className="link" onClick={() => setOpen(!open)}>
          <strong>{title}</strong>
        </button>
        <span className={`status status-${chosen.state === "enabled" ? "ok" : "warn"}`}>{chosen.state === "enabled" ? t("Enabled") : t("Disabled")}</span>
        <span className="status status-neutral">{chosen.class === "machine" ? t("Computer") : t("User")}</span>
        <button onClick={onRemove} title={t("Remove (Not configured)")}>
          <Trash2 size={16} />
        </button>
      </div>
      {err && <Note tone="bad">{err}</Note>}
      {open && detail && (
        <>
          {detail.category.length > 0 && <p className="hint">{detail.category.join(" › ")}</p>}
          {detail.supported_on && <p className="hint">{t("Supported on:")} {detail.supported_on}</p>}
          <div className="row">
            {detail.class === "both" && (
              <label className="field">
                <span className="label">{t("Applies to")}</span>
                <select value={chosen.class} onChange={(e) => set({ class: e.target.value as ChosenPolicy["class"] })}>
                  <option value="machine">{t("The computer (Computer Configuration)")}</option>
                  <option value="user">{t("Every user who signs in (User Configuration)")}</option>
                </select>
              </label>
            )}
            <label className="field">
              <span className="label">{t("State")}</span>
              <select value={chosen.state} onChange={(e) => set({ state: e.target.value as ChosenPolicy["state"] })}>
                <option value="enabled">{t("Enabled")}</option>
                <option value="disabled">{t("Disabled")}</option>
              </select>
            </label>
          </div>
          {chosen.state === "enabled" &&
            detail.elements.map((el) => (
              <ElementInput
                key={el.id}
                el={el}
                value={chosen.elements?.[el.id]}
                onChange={(v) => {
                  const next = { ...(chosen.elements ?? {}) };
                  if (v === undefined) delete next[el.id];
                  else next[el.id] = v;
                  set({ elements: next });
                }}
              />
            ))}
          {detail.explain && (
            <details>
              <summary>{t("Help")}</summary>
              <p className="hint pre">{detail.explain}</p>
            </details>
          )}
          <button onClick={showPreview}>{t("Show registry values")}</button>
          {preview && (
            <table className="mono small">
              <tbody>
                {preview.map((v, i) => {
                  const o = v as Record<string, J>;
                  return (
                    <tr key={i}>
                      <td>{o.key as string}</td>
                      <td>{(o.name as string) || "(list)"}</td>
                      <td>{o.type as string}</td>
                      <td>{o.data === undefined ? "" : JSON.stringify(o.data)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </>
      )}
    </div>
  );
}

/** The editor for a windows.admin_templates@1 value: `{"policies": [...]}`. */
export function AdmxEditor({ value, onChange }: { value: J | undefined; onChange: (v: J | undefined) => void }) {
  const obj = (value && typeof value === "object" && !Array.isArray(value) ? value : {}) as { policies?: ChosenPolicy[] };
  const list = obj.policies ?? [];
  const [adding, setAdding] = useState(list.length === 0);
  const save = (next: ChosenPolicy[]) => onChange({ ...obj, policies: next } as unknown as J);
  return (
    <div className="admx-editor">
      <span className="label">
        {t("Policies")}
        <small className="hint">{t("Policies left out stay Not configured. The registry values are worked out from the imported templates when the policy is published.")}</small>
      </span>
      {list.map((c, i) => (
        <PolicyForm key={`${c.id}/${c.class}`} chosen={c} onChange={(n) => save(list.map((x, j) => (j === i ? n : x)))} onRemove={() => save(list.filter((_, j) => j !== i))} />
      ))}
      {adding ? (
        <PolicyBrowser
          onClose={list.length ? () => setAdding(false) : undefined}
          onPick={(p, cls) => {
            if (!list.some((c) => c.id === p.id && c.class === cls)) save([...list, { id: p.id, class: cls, state: "enabled", elements: {} }]);
            setAdding(false);
          }}
        />
      ) : (
        <button onClick={() => setAdding(true)}>
          <Plus size={16} /> {t("Add a policy")}
        </button>
      )}
    </div>
  );
}

/** Page: imported templates, import, and a policy browser. */
export function AdminTemplates() {
  const [items, setItems] = useState<TemplateInfo[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [picked, setPicked] = useState<PolicyDetail | null>(null);
  const load = () =>
    api
      .get<{ items: TemplateInfo[] }>("/admx")
      .then((r) => (setItems(r.items), setErr(null)))
      .catch((e) => setErr(msg(e)));
  useEffect(() => {
    load();
  }, []);
  const total = (items ?? []).reduce((n, t) => n + t.policy_count, 0);
  return (
    <>
      <Section title={t("Browse policies")} icon={Search}>
        <p className="hint">{t("Add them to a policy with the setting Administrative Templates (Windows).")}</p>
        <PolicyBrowser onPick={(p) => api.get<PolicyDetail>(`/admx/policies/${encodeURIComponent(p.id)}`).then(setPicked).catch((e) => setErr(msg(e)))} />
        {picked && (
          <div className="list-item">
            <div className="row">
              <strong>{picked.title}</strong>
              <button onClick={() => setPicked(null)} title={t("Close")}>
                <X size={16} />
              </button>
            </div>
            <p className="hint">
              {classLabel(picked.class)} · {picked.category.join(" › ")} · <span className="mono">{picked.id}</span>
            </p>
            <p className="hint">
              <span className="mono">
                {picked.key}
                {picked.value_name ? ` \\ ${picked.value_name}` : ""}
              </span>
            </p>
            {picked.explain && <p className="pre">{picked.explain}</p>}
          </div>
        )}
      </Section>
      <Section title={items ? t("Imported templates ({files} files, {policies} policies)", { files: items.length, policies: total }) : t("Imported templates")} icon={LayoutTemplate}>
        {err && <Note tone="bad">{err}</Note>}
        <Importer onDone={load} />
        {items && items.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>{t("File")}</th>
                <th>{t("Namespace")}</th>
                <th>{t("Languages")}</th>
                <th>{t("Policies")}</th>
                <th>{t("Imported")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {items.map((tpl) => (
                <tr key={tpl.file_name}>
                  <td className="mono">{tpl.file_name}</td>
                  <td className="mono small">{tpl.namespace}</td>
                  <td>{tpl.languages.join(", ")}</td>
                  <td>{tpl.policy_count}</td>
                  <td>{new Date(tpl.imported_at).toLocaleString()}</td>
                  <td>
                    <button
                      title={t("Remove the template (published policies keep their values)")}
                      onClick={() =>
                        confirm(t("Remove {file_name}? Published policies keep their values; you can't add its policies again until it is re-imported.", { file_name: tpl.file_name })) &&
                        api.del(`/admx/${encodeURIComponent(tpl.file_name)}`).then(load, (e) => setErr(msg(e)))
                      }
                    >
                      <Trash2 size={16} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
    </>
  );
}
