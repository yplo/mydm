// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Making application templates of your own (docs/design/application-templates-pre-approved-app-
// bundles.md, "Build spec: own templates"): what to start from, the editor, and what has changed in
// a template since it was applied to each group.
import { useRef, useState } from "react";
import { FileUp, ListChecks, Plus, Save, Store, Trash2, X } from "lucide-react";
import { api, type Group } from "./api";
import type { Feed } from "./appUpdates";
import { fmtDateTime, t, tn } from "./i18n";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Note } from "./ui";
import { templateCategoryLabel } from "./templateCategories";
import {
  CATEGORIES,
  emptyTemplate,
  FEED_KINDS,
  feedRef,
  fromRows,
  hasPackage,
  newApp,
  toRow,
  type AppName,
  type AppRow,
  type GroupDifference,
  type Licence,
  type Template,
  type TemplateSummary,
} from "./ownTemplates";

export interface Editing {
  template: Template;
  /** Set when an existing template is changed; absent for a new one. */
  revision?: number;
  skipped?: { name: string; reason: string }[];
}

interface Tracked {
  id: string;
  name: string;
  package_id: string;
  feed_name: string;
  feed_kind: string;
  variant?: string;
}

const WINDOWS_KINDS = [
  ["winget", "winget"],
  ["chocolatey", "Chocolatey"], // i18n-ignore
];
/** What the fields look like filled in: names, the same in every language. */
const EXAMPLE = { winget: "VideoLAN.VLC", linux: "vlc", site: "https://", licence: "GPL-3.0-or-later" };

export function licensingLabel(l: Licence): string {
  if (l === "open_source") return t("Open source");
  return l === "freeware" ? t("Free of charge") : t("Any license");
}

function skippedLabel(reason: string): string {
  switch (reason) {
    case "upload":
      return t("uploaded, or no longer tracked");
    case "feed_kind":
      return t("templates don't take apps from this kind of feed");
    case "variant":
      return t("only one line of its package is tracked");
    default:
      return reason;
  }
}

/** The buttons that start a template, and the picker behind each. */
export function StartTemplate({ onDraft, onImported }: { onDraft: (e: Editing) => void; onImported: (id: string, note: string) => void }) {
  const [from, setFrom] = useState<"apps" | "group" | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const file = useRef<HTMLInputElement>(null);
  const draft = async (body: object) => {
    setMsg(null);
    try {
      const d = await api.post<Editing>("/app-templates/draft", body);
      setFrom(null);
      onDraft(d);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const read = async (f: File) => {
    setMsg(null);
    try {
      const r = await api.post<{ template: TemplateSummary; ignored: string[] }>("/app-templates/import", JSON.parse(await f.text()));
      const done = t("Imported {name}.", { name: r.template.name });
      onImported(r.template.id, r.ignored.length ? `${done} ${t("Left out, because this server doesn't know them: {names}", { names: r.ignored.join(", ") })}` : done);
    } catch (e) {
      setMsg(e instanceof SyntaxError ? { error: t("This file is not an application template.") } : fail(e));
    }
  };
  return (
    <>
      <div className="row">
        <button type="button" onClick={() => onDraft({ template: emptyTemplate() })}>
          <Plus aria-hidden="true" /> {t("New template")}
        </button>
        <button type="button" onClick={() => setFrom(from === "apps" ? null : "apps")}>
          <ListChecks aria-hidden="true" /> {t("From tracked apps")}
        </button>
        <button type="button" onClick={() => setFrom(from === "group" ? null : "group")}>
          <Store aria-hidden="true" /> {t("From a group's App Store")}
        </button>
        <button type="button" onClick={() => file.current?.click()}>
          <FileUp aria-hidden="true" /> {t("Import a template")}
        </button>
        <input
          ref={file}
          type="file"
          accept=".json,application/json"
          hidden
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (f) void read(f);
          }}
        />
      </div>
      {from === "apps" && <PickApps onPick={(sources) => void draft({ sources })} />}
      {from === "group" && <PickGroup onPick={(group_id) => void draft({ group_id })} />}
      <Msg msg={msg} />
    </>
  );
}

function PickApps({ onPick }: { onPick: (sources: string[]) => void }) {
  const [list, err] = useLoad<Tracked[]>("/app-updates/sources");
  const [q, setQ] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  if (err) return <Note tone="bad">{err}</Note>;
  const words = q.trim().toLowerCase();
  const usable = (list ?? []).filter((s) => FEED_KINDS.includes(s.feed_kind) && !s.variant);
  const shown = usable.filter((s) => `${s.name} ${s.package_id} ${s.feed_name}`.toLowerCase().includes(words));
  return (
    <div className="stack">
      <input className="table-search" type="search" aria-label={t("Search")} placeholder={t("Search")} value={q} onChange={(e) => setQ(e.target.value)} />
      <div className="own-template-picker">
        {shown.map((s) => (
          <label key={s.id} className="check">
            <input type="checkbox" checked={picked.includes(s.id)} onChange={(e) => setPicked(e.target.checked ? [...picked, s.id] : picked.filter((x) => x !== s.id))} />
            <span>
              {s.name}{" "}
              <small className="muted">
                {s.package_id} · {s.feed_name}
              </small>
            </span>
          </label>
        ))}
        {list && shown.length === 0 && <p className="muted">{t("No tracked app matches.")}</p>}
      </div>
      <div>
        <button className="primary" type="button" disabled={picked.length === 0} onClick={() => onPick(picked)}>
          {t("Continue")}
        </button>
      </div>
    </div>
  );
}

function PickGroup({ onPick }: { onPick: (group: string) => void }) {
  const [groups] = useLoad<Group[]>("/device-groups");
  const [group, setGroup] = useState("");
  return (
    <div className="row">
      <label>
        {t("Device group")}{" "}
        <select value={group} onChange={(e) => setGroup(e.target.value)}>
          <option value="">{t("Choose a group")}</option>
          {(groups ?? []).map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
      </label>
      <button className="primary" type="button" disabled={!group} onClick={() => onPick(group)}>
        {t("Continue")}
      </button>
    </div>
  );
}

export function TemplateEditor({ editing, onSaved, onCancel }: { editing: Editing; onSaved: (s: TemplateSummary) => void; onCancel: () => void }) {
  const [head, setHead] = useState(editing.template);
  const [rows, setRows] = useState<AppRow[]>(() => editing.template.apps.map(toRow));
  const next = useRef(editing.template.apps.length);
  const [feeds] = useLoad<Feed[]>("/app-feeds");
  const [presets] = useLoad<(Feed & { id: string })[]>("/app-feeds/presets");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const set = (id: number, change: Partial<AppRow>) => setRows(rows.map((r) => (r.id === id ? { ...r, ...change } : r)));
  // Only once the presets are here: before that a feed would be named by its own name.
  const names = presets ? [...new Set((feeds ?? []).filter((f) => FEED_KINDS.includes(f.kind)).map((f) => feedRef(f, presets)))].sort() : [];
  const feedName = (ref: string) => presets?.find((p) => p.id === ref)?.name ?? ref;
  const ready = !!head.name.trim() && rows.length > 0 && rows.every((r) => r.app.name.trim() && hasPackage(r));
  const save = async () => {
    setBusy(true);
    setMsg(null);
    try {
      const body = fromRows(head, rows);
      onSaved(
        editing.revision === undefined
          ? await api.post<TemplateSummary>("/app-templates", body)
          : await api.putWith<TemplateSummary>(`/app-templates/${encodeURIComponent(head.id)}`, body, { "If-Match": `"${editing.revision}"` }),
      );
    } catch (e) {
      setMsg(fail(e));
      setBusy(false);
    }
  };
  return (
    <form
      className="stack"
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      <h3>{editing.revision === undefined ? t("New template") : t("Change {name}", { name: editing.template.name })}</h3>
      {editing.revision !== undefined && <Note>{t("Groups this template was applied to stay as they are until you apply it again.")}</Note>}
      {(editing.skipped?.length ?? 0) > 0 && (
        <Note>
          {t("These apps can't be part of a template:")}
          <ul>
            {editing.skipped!.map((s, i) => (
              <li key={i}>
                {s.name}: {skippedLabel(s.reason)}
              </li>
            ))}
          </ul>
        </Note>
      )}
      <label className="field">
        <span className="label">{t("Name")}</span>
        <input value={head.name} maxLength={100} required onChange={(e) => setHead({ ...head, name: e.target.value })} />
      </label>
      <label className="field">
        <span className="label">{t("Description")}</span>
        <textarea rows={2} maxLength={2000} value={head.description} onChange={(e) => setHead({ ...head, description: e.target.value })} />
      </label>
      <div className="row">
        <label className="stacked">
          {t("Category")}
          <select value={head.category} onChange={(e) => setHead({ ...head, category: e.target.value })}>
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {templateCategoryLabel(c)}
              </option>
            ))}
          </select>
        </label>
        <label className="stacked">
          {t("License")}
          <LicenceSelect value={head.licensing} onChange={(licensing) => setHead({ ...head, licensing })} />
        </label>
      </div>
      {rows.map((r) => (
        <fieldset key={r.id}>
          <legend>{r.app.name.trim() || t("New app")}</legend>
          <div className="own-template-app">
            <label className="stacked">
              {t("Name")}
              <input value={r.app.name} maxLength={100} required onChange={(e) => set(r.id, { app: { ...r.app, name: e.target.value } })} />
            </label>
            {(r.app.runtimes?.length ?? 0) > 0 ? (
              <p className="muted">{tn(r.app.runtimes!.length, "Installs {n} runtime package; it is kept as it is.", "Installs {n} runtime packages; they are kept as they are.")}</p>
            ) : (
              <>
                <label className="stacked">
                  {t("Windows package")}
                  <span className="own-template-windows">
                    <select aria-label={t("Kind of feed")} value={r.windowsKind} onChange={(e) => set(r.id, { windowsKind: e.target.value as AppRow["windowsKind"] })}>
                      {WINDOWS_KINDS.map(([kind, name]) => (
                        <option key={kind} value={kind}>
                          {name}
                        </option>
                      ))}
                    </select>
                    <input className="mono" value={r.windows} maxLength={200} placeholder={r.windowsKind === "winget" ? EXAMPLE.winget : EXAMPLE.linux} onChange={(e) => set(r.id, { windows: e.target.value })} />
                  </span>
                </label>
                <label className="stacked">
                  {t("Debian and Ubuntu packages")}
                  <input className="mono" value={r.apt} placeholder={EXAMPLE.linux} onChange={(e) => set(r.id, { apt: e.target.value })} />
                </label>
                <label className="stacked">
                  {t("Red Hat and Fedora packages")}
                  <input className="mono" value={r.dnf} placeholder={EXAMPLE.linux} onChange={(e) => set(r.id, { dnf: e.target.value })} />
                </label>
                <div className="stacked">
                  <label className="stacked">
                    {t("Only from these feeds")}
                    <select
                      value=""
                      onChange={(e) => {
                        if (e.target.value) set(r.id, { app: { ...r.app, feeds: [...(r.app.feeds ?? []), e.target.value] } });
                      }}
                    >
                      <option value="">{r.app.feeds?.length ? t("Add a feed") : t("Any feed of the kind")}</option>
                      {names
                        .filter((n) => !r.app.feeds?.includes(n))
                        .map((n) => (
                          <option key={n} value={n}>
                            {feedName(n)}
                          </option>
                        ))}
                    </select>
                  </label>
                  {(r.app.feeds ?? []).map((f) => (
                    <span key={f}>
                      {feedName(f)}{" "}
                      <button
                        type="button"
                        className="icon-only"
                        aria-label={t("Remove {name}", { name: feedName(f) })}
                        onClick={() => set(r.id, { app: { ...r.app, feeds: r.app.feeds?.filter((x) => x !== f) } })}
                      >
                        <X size={14} aria-hidden="true" />
                      </button>
                    </span>
                  ))}
                </div>
              </>
            )}
            <label className="stacked">
              {t("Website")}
              <input type="url" value={r.app.homepage} maxLength={500} placeholder={EXAMPLE.site} onChange={(e) => set(r.id, { app: { ...r.app, homepage: e.target.value } })} />
            </label>
            <label className="stacked">
              {t("License")}
              <LicenceSelect value={r.app.licence_kind} onChange={(licence_kind) => set(r.id, { app: { ...r.app, licence_kind } })} />
            </label>
            <label className="stacked">
              {t("License name")}
              <input value={r.app.licence} maxLength={100} placeholder={EXAMPLE.licence} onChange={(e) => set(r.id, { app: { ...r.app, licence: e.target.value } })} />
            </label>
            <label className="stacked">
              {t("Heading in the list")}
              <input value={r.app.group} maxLength={60} onChange={(e) => set(r.id, { app: { ...r.app, group: e.target.value } })} />
            </label>
            <label className="stacked">
              {t("Note")}
              <input value={r.app.note ?? ""} maxLength={500} onChange={(e) => set(r.id, { app: { ...r.app, note: e.target.value } })} />
            </label>
          </div>
          <button type="button" onClick={() => setRows(rows.filter((x) => x.id !== r.id))}>
            <Trash2 aria-hidden="true" /> {t("Remove")}
          </button>
        </fieldset>
      ))}
      <div className="row">
        <button type="button" disabled={rows.length >= 200} onClick={() => setRows([...rows, toRow(newApp(), next.current++)])}>
          <Plus aria-hidden="true" /> {t("Add an app")}
        </button>
        <button className="primary" disabled={busy || !ready}>
          <Save aria-hidden="true" /> {t("Save")}
        </button>
        <button type="button" onClick={onCancel}>
          {t("Cancel")}
        </button>
      </div>
      <Msg msg={msg} />
    </form>
  );
}

function LicenceSelect({ value, onChange }: { value: Licence; onChange: (l: Licence) => void }) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value as Licence)}>
      {(["open_source", "freeware", "other"] as const).map((l) => (
        <option key={l} value={l}>
          {licensingLabel(l)}
        </option>
      ))}
    </select>
  );
}

/** The groups an own template was applied to, and what has changed in it since. */
export function TemplateGroups({ id, revision, onAgain }: { id: string; revision?: number; onAgain: (d: GroupDifference) => void }) {
  const [list, err] = useLoad<GroupDifference[]>(`/app-templates/${encodeURIComponent(id)}/groups`, [id, revision]);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!list?.length) return null;
  const names = (a: AppName[]) => a.map((x) => x.name).join(", ") || "—";
  return (
    <>
      <h3>{t("Applied to")}</h3>
      <p className="hint">{t("Changing a template changes nothing on these groups. Apply it again to add what is new. Apps no longer in the template stay until you take them out of the group's policy.")}</p>
      <table>
        <thead>
          <tr>
            <th>{t("Group")}</th>
            <th>{t("Last applied")}</th>
            <th>{t("New since")}</th>
            <th>{t("Changed")}</th>
            <th>{t("No longer in it")}</th>
            <th>{t("Left out")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {list.map((d) => (
            <tr key={d.group_id}>
              <td>{d.group_name}</td>
              <td>
                {fmtDateTime(d.applied_at)} <small className="muted">{d.applied_by}</small>
              </td>
              <td>{names(d.added)}</td>
              <td>{names(d.changed)}</td>
              <td>{names(d.removed)}</td>
              <td>{names(d.left_out)}</td>
              <td>
                {d.added.length + d.changed.length > 0 && (
                  <button type="button" onClick={() => onAgain(d)}>
                    {t("Apply again")}
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
