// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// App control (PLAN.md, "Application allow and block lists (app control)"): allow and block lists
// built from the apps devices reported, training and its suggested list, auto-approve rules,
// linking entries to feed packages, publishing, the replay check, events, users' requests, and on
// a device page its training run, suspension and recent blocks.

import { useState, type FormEvent } from "react";
import { Ban, Check, Eye, GraduationCap, Inbox, ListChecks, Play, RefreshCw, Send, ShieldBan, Square, Trash2, VolumeX } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, PlatformIcon, platformLabel, Empty, Note, ObjLink, Section, Status } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";
import { usePaged } from "./readable";
import { appCategoryKey, appCategoryLabel, categoryCounts, ofCategory } from "./packageCategories";
import { ApprovedFiles } from "./allowedFiles";
import { pickRows, SelectionBar, type Picked } from "./selection";
import { batches } from "./versionDecision";
import { LearntVersions, TraceRuleFields, type TraceRule } from "./traceLearning";
import { useKept, useKeptFlag, useKeptNumber } from "./place";

// ---------------------------------------------------------------------------------------------
// Types (as /api/v1 sends them)
// ---------------------------------------------------------------------------------------------

export interface Rule {
  kind: string;
  publisher?: string;
  product?: string;
  file_name?: string;
  min_version?: string;
  package_family?: string;
  sha256?: string;
  path?: string;
  package?: string;
  repo_key?: string;
  signing_cert_sha256?: string;
  /** Catalog app the entry stands for. */
  app_id?: string;
  channel?: string;
}

export interface Program {
  path?: string;
  sha256?: string;
  file_name?: string;
  signed?: boolean;
  publisher?: string;
  product?: string;
  version?: string;
  package?: string;
  package_version?: string;
  repo_key?: string;
  signing_cert_sha256?: string;
  user_writable?: boolean;
}

export interface AppList {
  id: string;
  name: string;
  platform: string;
  kind: string;
  description?: string;
  publish_mode: string;
  auto_link: boolean;
  entries: number;
  version?: number;
  unpublished: boolean;
}

interface EntryRow {
  id: string;
  name: string;
  action: string;
  rule: Rule;
  app_key?: string;
  notify_on_use: boolean;
  notify_on_block: boolean;
  source: string;
  links: Rule[];
  app_source_id?: string;
  created_at: string;
  created_by: string;
  /** The catalog category of the tracked app the entry came from, if any. */
  category?: string | null;
}

interface RuleRow {
  id: string;
  rule: { kind: string; apps?: string[]; publishers?: string[]; products?: string[]; keys?: string[]; certificates?: string[]; min_devices?: number; platform_percent?: number | null; min_percent?: number; min_days?: number; scan_days?: number | null; train_group?: string | null; update_policies?: boolean };
}

interface ListDetail extends AppList {
  entries_list?: never;
  rules: RuleRow[];
  versions: { version: number; entries: number; note?: string; created_at: string; created_by: string }[];
}

interface Suggestion {
  key: string;
  name: string;
  match: Rule;
  devices: number;
  runs: number;
  first_seen: string;
  last_seen: string;
  flags: string[];
  sample: Program;
  paths: string[];
  state: string;
  decided_via?: string;
  on_list: boolean;
  auto?: string;
  blocked_elsewhere: boolean;
  in_catalog: boolean;
}

interface CatalogItem {
  source: string;
  key: string;
  name: string;
  match?: Rule;
  devices: number;
  runs?: number;
  program?: Program;
  app_key?: string;
  publisher?: string;
  versions?: string[];
  flags?: string[];
  platform: string;
}

interface EventRow {
  id: string;
  device_id: string;
  hostname?: string;
  at: string;
  kind: string;
  program: Program;
  entry?: string;
  count: number;
  mode: string;
  user_name?: string;
  mechanism?: string;
}

interface RequestRow {
  id: string;
  device_id: string;
  hostname?: string;
  requested_at: string;
  expires_at: string;
  program: Program;
  reason?: string;
  minutes: number;
  user_name?: string;
  status: string;
  decided_by?: string;
  decision_note?: string;
  until?: string;
  list_id?: string;
}

interface TrainingRun {
  id: string;
  device_id: string;
  hostname?: string;
  started_at: string;
  until: string;
  note?: string;
  created_by: string;
  stopped_at?: string;
}

// ---------------------------------------------------------------------------------------------
// Wording
// ---------------------------------------------------------------------------------------------

/** A rule in a few words. */
export function describeRule(r: Rule): string {
  switch (r.kind) {
    case "publisher":
      return r.product ? `${r.publisher} – ${r.product}` : t("Anything signed by {publisher}", { publisher: r.publisher ?? "" });
    case "package_family":
      return t("Store app {name}", { name: r.package_family ?? "" });
    case "hash":
      return t("File {hash}", { hash: (r.sha256 ?? "").slice(0, 16) + "…" });
    case "path":
      return t("Path {path}", { path: r.path ?? "" });
    case "package":
      return r.repo_key ? t("Package {name} from {repo}", { name: r.package ?? "", repo: r.repo_key }) : t("Package {name}", { name: r.package ?? "" });
    case "android_package":
      return t("App {name}", { name: r.package ?? "" });
    case "origin":
      return r.channel === "store" ? t("App {name} installed by Google Play", { name: r.package ?? "" }) : t("Installed by MyDM from the app catalog");
    default:
      return r.kind;
  }
}

/** What a flag on a suggestion means. */
export function flagLabel(f: string): string {
  return (
    {
      unsigned: t("unsigned"),
      user_writable: t("in a folder users can write"),
      single_device: t("one device only"),
      remote_access: t("remote-access tool"),
      blocked_elsewhere: t("blocked in another list"),
      installed_elsewhere: t("name in catalog, installed elsewhere"),
    }[f] ?? f
  );
}

export function durationLabel(m: number): string {
  if (m >= 1440 && m % 1440 === 0) return tn(m / 1440, "{n} day", "{n} days");
  if (m >= 60 && m % 60 === 0) return tn(m / 60, "{n} hour", "{n} hours");
  return tn(m, "{n} minute", "{n} minutes");
}

function programName(p: Program): string {
  return p.product || p.package || p.file_name || (p.path ?? "").split(/[\\/]/).pop() || t("unknown program");
}

const when = (v?: string) => fmtDateTime(v);

// ---------------------------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------------------------

/** App control, at `#/apps/control/<part>`: lists (and one list's editor), training, events, requests
 * and quiet reporting; the sidebar lists the parts (navTree.ts). */
export function AppControlPage({ go, args }: { go: (r: string) => void; args: string[] }) {
  switch (args[0]) {
    case "list":
      return args[1] ? <ListEditor id={args[1]} go={go} /> : <Lists go={go} />;
    case "training":
      return <TrainingRuns go={go} />;
    case "events":
      return <Events go={go} />;
    case "requests":
      return <Requests go={go} />;
    case "quiet":
      return <QuietReporting go={go} />;
    case "files":
      return <ApprovedFiles listId={args[1]} go={go} />;
    default:
      return <Lists go={go} />;
  }
}

function Lists({ go }: { go: (r: string) => void }) {
  const [lists, err, reload] = useLoad<AppList[]>("/app-lists");
  const [msg, setMsg] = useState<Flash>(null);
  const [name, setName] = useState("");
  const [platform, setPlatform] = useState("windows");
  const [kind, setKind] = useState("allow");
  const create = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const l = await api.post<AppList>("/app-lists", { name: name.trim(), platform, kind });
      setName("");
      reload();
      go(`app-control/list/${l.id}`);
    } catch (er) {
      setMsg(fail(er));
    }
  };
  const paged = usePaged(lists ?? [], "appLists");
  return (
    <Section title={t("App lists")} icon={ListChecks}>
      <p className="hint">{t("An allow list lets only its apps run; a block list stops only its apps. Put a list in a policy with the App control setting: train first, then audit, then enforce.")}</p>
      <form className="row" onSubmit={create}>
        <input placeholder={t("New list name")} value={name} maxLength={200} onChange={(e) => setName(e.target.value)} />
        <select value={platform} onChange={(e) => setPlatform(e.target.value)} aria-label={t("Platform")}>
          {["windows", "linux", "android"].map((p) => (
            <option key={p} value={p}>
              {platformLabel(p)}
            </option>
          ))}
        </select>
        <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label={t("List type")}>
          <option value="allow">{t("Allow list")}</option>
          <option value="block">{t("Block list")}</option>
        </select>
        <button type="submit" disabled={!name.trim()}>
          {t("Create list")}
        </button>
      </form>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {lists && lists.length === 0 && <Empty icon={ListChecks}>{t("No lists yet.")}</Empty>}
      {lists && lists.length > 0 && (
        <>
          <table>
            <thead>
              <tr>
                <th>{t("Name")}</th>
                <th>{t("Platform")}</th>
                <th>{t("Type")}</th>
                <th>{t("Entries")}</th>
                <th>{t("Published")}</th>
              </tr>
            </thead>
            <tbody>
              {paged.page.map((l) => (
                <tr key={l.id}>
                  <td>
                    <a href={`#/app-control/list/${l.id}`} onClick={(e) => (e.preventDefault(), go(`app-control/list/${l.id}`))}>
                      <strong>{l.name}</strong>
                    </a>
                  </td>
                  <td>
                    <PlatformIcon platform={l.platform} /> {platformLabel(l.platform)}
                  </td>
                  <td>{l.kind === "allow" ? t("Allow list") : t("Block list")}</td>
                  <td>{l.entries}</td>
                  <td>
                    {l.version ? t("Version {v}", { v: l.version }) : <span className="muted">—</span>}
                    {l.unpublished && <Status value="pending" label={t("changes not published")} />}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {paged.pager}
        </>
      )}
    </Section>
  );
}

// ---------------------------------------------------------------------------------------------
// One list
// ---------------------------------------------------------------------------------------------

function ListEditor({ id, go }: { id: string; go: (r: string) => void }) {
  const [detail, err, reload] = useLoad<ListDetail & { entries: EntryRow[] }>(`/app-lists/${id}`);
  const [msg, setMsg] = useState<Flash>(null);
  const [note, setNote] = useState("");
  const done = (m: Flash) => {
    setMsg(m);
    reload();
  };
  if (err) return <Note tone="bad">{err}</Note>;
  if (!detail) return null;
  const l = detail;
  const publish = async () => {
    try {
      const v = await api.post<{ version: number }>(`/app-lists/${id}/publish`, { note: note || undefined });
      setNote("");
      done(t("Published version {v}. Policies that use the latest version get it when they are published next.", { v: v.version }));
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const remove = async () => {
    if (!confirm(t("Delete this list? Published versions stay for the policies that use them."))) return;
    try {
      await api.del(`/app-lists/${id}`);
      go("app-control");
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const setOpt = async (body: object) => {
    try {
      await api.patch(`/app-lists/${id}`, body);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <>
      <Section
        title={l.name}
        icon={l.kind === "allow" ? ListChecks : ShieldBan}
        actions={
          <button onClick={remove}>
            <Trash2 size={16} aria-hidden="true" /> {t("Delete list")}
          </button>
        }
      >
        <p>
          <PlatformIcon platform={l.platform} /> {platformLabel(l.platform)} · {l.kind === "allow" ? t("Allow list") : t("Block list")} ·{" "}
          {l.version ? t("Version {v}", { v: l.version }) : t("not published yet")} · <a href={`#/apps/control/files/${l.id}`}>{t("See the files it covers")}</a>
        </p>
        <div className="row">
          <label className="inline">
            <input type="checkbox" checked={l.publish_mode === "auto"} onChange={(e) => setOpt({ publish_mode: e.target.checked ? "auto" : "manual" })} />{" "}
            {t("Publish automatic approvals at once")}
          </label>
          <label className="inline">
            <input type="checkbox" checked={l.auto_link} onChange={(e) => setOpt({ auto_link: e.target.checked })} /> {t("Link new entries to feed packages")}
          </label>
        </div>
        <Msg msg={msg} />
        <div className="row">
          <input placeholder={t("Note for this version (optional)")} value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
          <button onClick={publish} disabled={!l.unpublished && !!l.version}>
            <Send size={16} aria-hidden="true" /> {t("Publish")}
          </button>
        </div>
      </Section>
      <Entries list={l} entries={detail.entries} onChange={done} />
      <Suggestions list={l} onChange={done} />
      <AddFromInventory list={l} onChange={done} />
      {l.kind === "allow" && <AutoRules list={l} rules={detail.rules} entries={detail.entries} onChange={done} />}
      {l.kind === "allow" && l.platform !== "android" && <LearntVersions listId={l.id} rules={detail.rules.length} onChange={done} />}
      <Replay list={l} />
      <Section title={t("Versions")} icon={RefreshCw}>
        {detail.versions.length === 0 ? (
          <Empty icon={RefreshCw}>{t("No versions yet.")}</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>{t("Version")}</th>
                <th>{t("Entries")}</th>
                <th>{t("Note")}</th>
                <th>{t("Published")}</th>
              </tr>
            </thead>
            <tbody>
              {detail.versions.map((v) => (
                <tr key={v.version}>
                  <td>{v.version}</td>
                  <td>{v.entries}</td>
                  <td>{v.note ?? <span className="muted">—</span>}</td>
                  <td className="small-text">
                    {when(v.created_at)} · {v.created_by}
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

function Entries({ list, entries, onChange }: { list: AppList; entries: EntryRow[]; onChange: (m: Flash) => void }) {
  // Category: the catalog category of the tracked app an entry came from; others count as Other.
  const [category, setCategory] = useKept("appListEntries.category", "");
  const categoryOf = (e: EntryRow) => appCategoryKey(e.category);
  const categories = entries.some((e) => categoryOf(e)) ? categoryCounts(entries, categoryOf, appCategoryLabel(entries, (e) => e.category)) : [];
  const shown = ofCategory(entries, categories.length > 0 ? category : "", categoryOf);
  const paged = usePaged(shown, "appListEntries");
  const remove = async (e: EntryRow) => {
    try {
      await api.del(`/app-lists/${list.id}/entries/${e.id}`);
      onChange(t("Removed {name}.", { name: e.name }));
    } catch (er) {
      onChange(fail(er));
    }
  };
  const toggle = async (e: EntryRow, field: "notify_on_use" | "notify_on_block") => {
    try {
      await api.patch(`/app-lists/${list.id}/entries/${e.id}`, { [field]: !e[field] });
      onChange(null);
    } catch (er) {
      onChange(fail(er));
    }
  };
  return (
    <Section title={tn(entries.length, "{n} entry", "{n} entries")} icon={ListChecks}>
      {entries.length === 0 ? (
        <Empty icon={ListChecks}>{t("Add apps from the suggestions or the apps your devices reported.")}</Empty>
      ) : (
        <>
          {categories.length > 0 && (
            <div className="row">
              <select aria-label={t("Category")} value={category} onChange={(e) => setCategory(e.target.value)}>
                <option value="">{t("All categories")}</option>
                {categories.map((c) => (
                  <option key={c.category} value={c.category}>
                    {c.label} ({c.count})
                  </option>
                ))}
              </select>
            </div>
          )}
          <table>
            <thead>
              <tr>
                <th>{t("App")}</th>
                <th>{t("Matches")}</th>
                <th>{t("Added")}</th>
                <th>{t("Tell admins when")}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {paged.page.map((e) => (
                <tr key={e.id}>
                  <td>
                    <strong>{e.name}</strong>
                    {e.action === "block" && list.kind === "allow" && <Status value="failed" label={t("blocked")} />}
                    {e.rule.app_id ? (
                      <div className="small-text">
                        <InnerLink href={`#/app/${e.rule.app_id}`}>{t("App in the catalog")}</InnerLink>
                      </div>
                    ) : e.app_source_id ? (
                      <div className="small-text">
                        <a href={`#/app-update/${e.app_source_id}`}>{t("Kept updated from its feed")}</a>
                      </div>
                    ) : (
                      list.platform !== "android" && <div className="muted small-text">{t("Not linked to a feed package")}</div>
                    )}
                  </td>
                  <td className="small-text">
                    {describeRule(e.rule)}
                    {e.links.map((r, i) => (
                      <div key={i} className="muted">
                        + {describeRule(r)}
                      </div>
                    ))}
                  </td>
                  <td className="small-text">
                    {e.source.startsWith("auto:") ? t("approved automatically ({rule})", { rule: e.source.slice(5) }) : e.source}
                  </td>
                  <td className="small-text">
                    <label className="inline">
                      <input type="checkbox" checked={e.notify_on_use} onChange={() => toggle(e, "notify_on_use")} /> {t("used")}
                    </label>{" "}
                    <label className="inline">
                      <input type="checkbox" checked={e.notify_on_block} onChange={() => toggle(e, "notify_on_block")} /> {t("blocked")}
                    </label>
                  </td>
                  <td>
                    <button onClick={() => remove(e)} aria-label={t("Remove")}>
                      <Trash2 size={16} aria-hidden="true" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {paged.pager}
        </>
      )}
    </Section>
  );
}

function Suggestions({ list, onChange }: { list: AppList; onChange: (m: Flash) => void }) {
  const [days, setDays] = useKeptNumber("appSuggestions.days", 14, [1, 7, 14, 30, 90]);
  const [hideDecided, setHideDecided] = useKeptFlag("appSuggestions.undecided", true);
  const [data, err, reload] = useLoad<{ training_devices: number; suggestions: Suggestion[] }>(`/app-control/suggest?list_id=${list.id}&days=${days}`, [days]);
  const [picked, setPicked] = useState<Picked<Suggestion>>(new Map());
  const rows = (data?.suggestions ?? []).filter((s) => !hideDecided || (s.state === "pending" && !s.on_list));
  const paged = usePaged(rows, "appSuggestions");
  const key = (s: Suggestion) => s.key;
  // Only what the list still shows: a ticked app that a filter hides is not decided on.
  const chosen = rows.filter((s) => picked.has(s.key)).map(key);
  const onPage = paged.page.filter((s) => picked.has(s.key)).length;
  const decideChosen = (state: string) => {
    if (chosen.length > onPage && !window.confirm(tn(chosen.length, "Decide on {n} app, also on other pages?", "Decide on {n} apps, also on other pages?"))) return;
    void decide(state, chosen);
  };
  const decide = async (state: string, keys: string[]) => {
    try {
      for (const b of batches(keys, 500)) await api.post(`/app-lists/${list.id}/decisions`, { keys: b, state });
      setPicked(new Map());
      reload();
      onChange(tn(keys.length, "{n} app updated.", "{n} apps updated."));
    } catch (e) {
      onChange(fail(e));
    }
  };
  const runAuto = async () => {
    try {
      const r = await api.post<{ approved: number }>(`/app-lists/${list.id}/auto-approve`);
      reload();
      onChange(tn(r.approved, "{n} app approved by the rules.", "{n} apps approved by the rules."));
    } catch (e) {
      onChange(fail(e));
    }
  };
  const approveLabel = list.kind === "allow" ? t("Approve") : t("Block");
  const approveState = list.kind === "allow" ? "approved" : "blocked";
  return (
    <Section
      title={t("Suggested from training")}
      icon={GraduationCap}
      actions={
        <span className="row">
          <select value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label={t("Seen in the last")}>
            {[1, 7, 14, 30, 90].map((d) => (
              <option key={d} value={d}>
                {tn(d, "last {n} day", "last {n} days")}
              </option>
            ))}
          </select>
          {list.kind === "allow" && <button onClick={runAuto}>{t("Run auto-approve rules")}</button>}
        </span>
      }
    >
      <p className="hint">{data ? tn(data.training_devices, "What {n} device ran, grouped into the strongest rules.", "What {n} devices ran, grouped into the strongest rules.") : null}</p>
      <label className="inline">
        <input type="checkbox" checked={hideDecided} onChange={(e) => setHideDecided(e.target.checked)} /> {t("Only undecided apps")}
      </label>
      {err && <Note tone="bad">{err}</Note>}
      <SelectionBar count={chosen.length} onPage={onPage} onClear={() => setPicked(new Map())} matching={paged.page.every((s) => picked.has(s.key)) ? rows.length : undefined} onAll={() => setPicked(pickRows(picked, rows, key, true))}>
        <button onClick={() => decideChosen(approveState)}>{approveLabel}</button>
        <button onClick={() => decideChosen("ignored")}>{t("Ignore")}</button>
      </SelectionBar>
      {rows.length === 0 ? (
        <Empty icon={GraduationCap}>{t("Nothing to decide. Turn on training in a policy, or for one device on its page.")}</Empty>
      ) : (
        <>
          <table>
            <thead>
              <tr>
                <th>
                  <input
                    type="checkbox"
                    aria-label={t("Select all on this page")}
                    checked={paged.page.every((s) => picked.has(s.key))}
                    onChange={(e) => setPicked(pickRows(picked, paged.page, key, e.target.checked))}
                  />
                </th>
                <th>{t("App")}</th>
                <th>{t("Rule")}</th>
                <th>{t("Devices")}</th>
                <th>{t("Look at")}</th>
                <th>{t("State")}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {paged.page.map((s) => (
                <tr key={s.key}>
                  <td>
                    <input type="checkbox" checked={picked.has(s.key)} onChange={(e) => setPicked(pickRows(picked, [s], key, e.target.checked))} aria-label={s.name} />
                  </td>
                  <td>
                    <strong>{s.name}</strong>
                    {s.paths[0] && <div className="muted small-text mono">{s.paths[0]}</div>}
                  </td>
                  <td className="small-text">{describeRule(s.match)}</td>
                  <td>
                    {s.devices} <span className="muted small-text">({tn(s.runs, "{n} run", "{n} runs")})</span>
                  </td>
                  <td className="small-text">
                    {[...s.flags.map(flagLabel), ...(s.blocked_elsewhere ? [flagLabel("blocked_elsewhere")] : [])].join(", ") || <span className="muted">—</span>}
                    {s.in_catalog && <div className="muted">{t("in the app catalog")}</div>}
                  </td>
                  <td className="small-text">
                    <Status value={s.state === "approved" ? "done" : s.state === "blocked" ? "failed" : s.state === "ignored" ? "retired" : "pending"} label={s.state} />
                    {s.auto && s.state === "pending" && <div className="muted">{t("the {rule} rule approves it", { rule: s.auto })}</div>}
                  </td>
                  <td className="row">
                    <button onClick={() => decide(approveState, [s.key])}>{approveLabel}</button>
                    {list.kind === "allow" && <button onClick={() => decide("blocked", [s.key])}>{t("Block")}</button>}
                    <button onClick={() => decide("ignored", [s.key])}>{t("Ignore")}</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {paged.pager}
        </>
      )}
    </Section>
  );
}

function AddFromInventory({ list, onChange }: { list: AppList; onChange: (m: Flash) => void }) {
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [items, err] = useLoad<CatalogItem[]>(query ? `/app-control/catalog?platform=${list.platform}&q=${encodeURIComponent(query)}&limit=50` : null, [query]);
  const add = async (i: CatalogItem) => {
    try {
      const body = i.program ? { program: i.program, name: i.name, source: "inventory" } : { app_key: i.app_key, name: i.name, source: "inventory" };
      const r = await api.post<{ created: boolean }>(`/app-lists/${list.id}/entries`, body);
      onChange(r.created ? t("Added {name}.", { name: i.name }) : t("{name} is on the list already.", { name: i.name }));
    } catch (e) {
      onChange(fail(e));
    }
  };
  return (
    <Section title={t("Add from inventory")} icon={ListChecks}>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          setQuery(q.trim());
        }}
      >
        <input placeholder={t("Search apps your devices reported")} value={q} maxLength={200} onChange={(e) => setQ(e.target.value)} />
        <button type="submit">{t("Search")}</button>
      </form>
      {err && <Note tone="bad">{err}</Note>}
      {items && items.length === 0 && <Empty icon={ListChecks}>{t("No app matches.")}</Empty>}
      {items && items.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("App")}</th>
              <th>{t("Rule")}</th>
              <th>{t("Devices")}</th>
              <th>{t("From")}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {items.map((i) => (
              <tr key={i.key}>
                <td>
                  <strong>{i.name}</strong>
                  {i.publisher && <div className="muted small-text">{i.publisher}</div>}
                </td>
                <td className="small-text">{i.match ? describeRule(i.match) : <span className="muted">{t("from the installed app's name")}</span>}</td>
                <td>{i.devices}</td>
                <td className="small-text">{i.source === "training" ? t("training") : t("installed apps")}</td>
                <td>
                  <button onClick={() => add(i)}>{list.kind === "allow" ? t("Add to allow list") : t("Add to block list")}</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}

function ruleText(r: RuleRow["rule"], entries: EntryRow[]): string {
  switch (r.kind) {
    case "self_update":
      return r.apps?.length
        ? t("Update themselves and stay allowed: {list}", { list: r.apps.map((a) => entries.find((e) => e.rule.app_id === a)?.name ?? a).join(", ") })
        : t("Every app on this list may update itself");
    case "catalog":
      return t("Apps from the MyDM app catalog and tracked feed packages");
    case "publisher":
      return t("Signed by: {list}", { list: (r.publishers ?? []).join(", ") });
    case "repository":
      return t("Packages from repositories: {list}", { list: (r.keys ?? []).join(", ") });
    case "android_signer":
      return t("Android apps signed by {n} certificates", { n: (r.certificates ?? []).length });
    case "spread":
      return t("Seen on at least {devices} devices ({percent} %) for {days} days, with no warning flags", { devices: r.min_devices ?? 0, percent: r.min_percent ?? 0, days: r.min_days ?? 0 });
    case "trace":
      return (
        (r.platform_percent != null
          ? t("New versions of approved apps that at least {share} % of all devices on the platform report, {percent} % of them with the same programs, for {days} days", { share: r.platform_percent, percent: r.min_percent ?? 0, days: r.min_days ?? 0 })
          : t("New versions of approved apps that at least {devices} devices report, {percent} % of them with the same programs, for {days} days", { devices: r.min_devices ?? 0, percent: r.min_percent ?? 0, days: r.min_days ?? 0 })) +
        (r.scan_days != null ? " · " + t("or {days} days in quarantine with clean malware scans", { days: r.scan_days }) : "") +
        (r.train_group ? " · " + t("learns from installs on its training group") : "") +
        " · " +
        (r.update_policies ? t("updates policies by itself") : t("waits for you to publish"))
      );
    default:
      return r.kind;
  }
}

function AutoRules({ list, rules, entries, onChange }: { list: AppList; rules: RuleRow[]; entries: EntryRow[]; onChange: (m: Flash) => void }) {
  const [kind, setKind] = useState("publisher");
  const [values, setValues] = useState("");
  const [trace, setTrace] = useState<TraceRule>({ min_devices: 5, min_percent: 80, min_days: 3, update_policies: false });
  const apps = entries.filter((e) => e.action === "allow" && e.rule.kind === "origin" && e.rule.app_id);
  const [every, setEvery] = useState(false);
  const [chosen, setChosen] = useState<string[]>([]);
  const add = async (e: FormEvent) => {
    e.preventDefault();
    const v = values
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
    const body =
      kind === "catalog"
        ? { kind }
        : kind === "trace"
        ? { kind, ...trace }
        : kind === "self_update"
        ? { kind, apps: every ? [] : chosen }
        : kind === "publisher"
          ? { kind, publishers: v }
          : kind === "repository"
            ? { kind, keys: v }
            : kind === "android_signer"
              ? { kind, certificates: v }
              : { kind, min_devices: Number(v[0] ?? 3), min_percent: Number(v[1] ?? 0), min_days: Number(v[2] ?? 7) };
    try {
      await api.post(`/app-lists/${list.id}/rules`, body);
      setValues("");
      onChange(kind === "self_update" ? t("Rule added. Publish the list to put it into effect.") : t("Rule added."));
    } catch (er) {
      onChange(fail(er));
    }
  };
  const remove = async (r: RuleRow) => {
    try {
      await api.del(`/app-lists/${list.id}/rules/${r.id}`);
      onChange(r.rule.kind === "self_update" ? t("Rule removed. Publish the list to put it into effect.") : t("Rule removed."));
    } catch (er) {
      onChange(fail(er));
    }
  };
  return (
    <Section title={t("Auto-approve rules")} icon={Check}>
      <p className="hint">{t("Apps these rules cover are approved without asking you; unsigned programs, remote-access tools and anything a block list names never are. Rules run every 15 minutes.")}</p>
      <p className="hint">{t("With the App catalog rule, every app you add to the catalog is approved on this list as MyDM installs it. An approval you remove stays removed.")}</p>
      {rules.length > 0 && (
        <ul>
          {rules.map((r) => (
            <li key={r.id}>
              {ruleText(r.rule, entries)}{" "}
              <button onClick={() => remove(r)} aria-label={t("Remove")}>
                <Trash2 size={14} aria-hidden="true" />
              </button>
            </li>
          ))}
        </ul>
      )}
      <form className="row" onSubmit={add}>
        <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label={t("Rule")}>
          <option value="catalog">{t("App catalog")}</option>
          <option value="publisher">{t("Publishers")}</option>
          <option value="repository">{t("Repositories")}</option>
          <option value="android_signer">{t("Android signers")}</option>
          <option value="spread">{t("Seen on many devices")}</option>
          {list.platform !== "android" && <option value="trace">{t("Learned from install traces")}</option>}
          {list.platform !== "android" && <option value="self_update">{t("Apps that update themselves")}</option>}
        </select>
        {kind === "trace" && <TraceRuleFields value={trace} onChange={setTrace} />}
        {kind === "self_update" && (
          <>
            <label className="inline">
              <input type="checkbox" checked={every} onChange={(e) => setEvery(e.target.checked)} /> {t("Every app on this list")}
            </label>
            {!every &&
              apps.map((a) => (
                <label className="inline" key={a.id}>
                  <input type="checkbox" checked={chosen.includes(a.rule.app_id!)} onChange={(e) => setChosen(e.target.checked ? [...chosen, a.rule.app_id!] : chosen.filter((x) => x !== a.rule.app_id))} /> {a.name}
                </label>
              ))}
            <Note>{t("MyDM reads who signed the app's programs when it installs the app, and adds entries for that publisher and product. New versions signed the same way then run at once, without quarantine or approval. Block lists still win.")}</Note>
          </>
        )}
        {kind !== "catalog" && kind !== "trace" && kind !== "self_update" && (
          <input
            placeholder={kind === "spread" ? t("devices, percent, days (e.g. 5, 10, 7)") : t("Comma-separated")}
            value={values}
            maxLength={4000}
            onChange={(e) => setValues(e.target.value)}
          />
        )}
        <button type="submit" disabled={kind === "self_update" && !every && chosen.length === 0}>
          {t("Add rule")}
        </button>
      </form>
    </Section>
  );
}

function Replay({ list }: { list: AppList }) {
  const [res, setRes] = useState<{ devices_checked: number; devices_blocked: number; percent: number; warn: boolean; devices: { device_id: string; hostname?: string; blocked: { name: string; runs: number }[] }[] } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const run = async (draft: boolean) => {
    try {
      setErr(null);
      setRes(await api.get(`/app-control/replay?list_id=${list.id}&days=14${draft ? "&draft=true" : ""}`));
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  return (
    <Section title={t("Check against training data")} icon={Play}>
      <p className="hint">{t("What this list would have blocked in the last 14 days if it had been enforced on its own.")}</p>
      <div className="row">
        <button onClick={() => run(false)} disabled={!list.version}>
          {t("Check the published version")}
        </button>
        <button onClick={() => run(true)}>{t("Check the draft")}</button>
      </div>
      {err && <Note tone="bad">{err}</Note>}
      {res && (
        <>
          <Note tone={res.warn ? "bad" : "ok"}>
            {t("{blocked} of {checked} devices would have had programs blocked ({percent} %).", { blocked: res.devices_blocked, checked: res.devices_checked, percent: res.percent.toFixed(1) })}
          </Note>
          {res.devices.slice(0, 50).map((d) => (
            <div key={d.device_id} className="small-text">
              <strong>
                <ObjLink kind="device" id={d.device_id}>
                  {d.hostname ?? d.device_id.slice(0, 8)}
                </ObjLink>
              </strong>
              : {d.blocked.map((b) => b.name).join(", ")}
            </div>
          ))}
        </>
      )}
    </Section>
  );
}

// ---------------------------------------------------------------------------------------------
// Training runs, events and requests
// ---------------------------------------------------------------------------------------------

// Quiet reporting (PLAN.md, "Quiet reporting: special handling for noisy apps"): programs that
// change all the time are grouped on the device and reported only when it matters.
interface QuietRule {
  rule: string;
  devices: number;
  groups_reported: number;
  runs_reported: number;
  groups_counted: number;
  files_counted: number;
  runs_counted: number;
}
interface QuietGroup {
  device_id: string;
  hostname?: string | null;
  identity_key: string;
  quiet: { rule: string; group: string; files: number; runs: number; why: string };
  program: { path?: string; file_name?: string };
  runs: number;
  blocked: number;
  first_seen: string;
  last_seen: string;
}

function quietRuleName(rule: string): string {
  switch (rule) {
    case "developer_builds":
      return t("Developer builds");
    case "self_updating_apps":
      return t("Self-updating apps");
    case "installers":
      return t("Installer helpers");
    case "package_manager_tools":
      return t("Package-manager tools");
    case "inventory_churn":
      return t("Version churn in the inventory");
    case "server_budget":
      return t("Over the server's daily limit");
    default:
      return rule;
  }
}

function quietWhy(why: string): string {
  switch (why) {
    case "first_seen":
      return t("First seen");
    case "still_in_use":
      return t("Still in use");
    case "left_location":
      return t("Left its folder");
    case "elevated":
      return t("Run elevated");
    case "other_account":
      return t("Run by another account");
    case "blocked":
      return t("Blocked");
    default:
      return why;
  }
}

function QuietReporting({ go }: { go: (r: string) => void }) {
  const [days, setDays] = useKeptNumber("quietReporting.days", 30, [7, 30, 90]);
  const [data, err] = useLoad<{ rules: QuietRule[]; groups: QuietGroup[] }>(`/app-control/quiet?days=${days}`, [days]);
  return (
    <Section
      title={t("Quiet reporting")}
      icon={VolumeX}
      actions={
        <select aria-label={t("Period")} value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {[7, 30, 90].map((d) => (
            <option key={d} value={d}>
              {tn(d, "Last {n} day", "Last {n} days")}
            </option>
          ))}
        </select>
      }
    >
      <p className="hint">
        {t("Programs that change all the time (developer builds, self-updating apps, installer helpers, package-manager tools) are grouped on each device and reported only when first seen, still in use after a few days, copied out of their folder, run elevated or by another account, or blocked. Set it up in each app control setting under Quiet reporting.")}
      </p>
      {err && <Note tone="bad">{err}</Note>}
      {data && data.rules.length === 0 && <Empty icon={VolumeX}>{t("Nothing grouped in this period.")}</Empty>}
      {data && data.rules.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Group")}</th>
              <th>{t("Devices")}</th>
              <th>{t("Reported")}</th>
              <th>{t("Counted only")}</th>
            </tr>
          </thead>
          <tbody>
            {data.rules.map((r) => (
              <tr key={r.rule}>
                <td>{quietRuleName(r.rule)}</td>
                <td>{r.devices}</td>
                <td>{tn(r.groups_reported, "{n} group", "{n} groups")}</td>
                <td>
                  {tn(r.files_counted, "{n} file", "{n} files")}, {tn(r.runs_counted, "{n} run", "{n} runs")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {data && data.groups.length > 0 && (
        <>
          <h3>{t("Reported groups")}</h3>
          <table>
            <thead>
              <tr>
                <th>{t("Device")}</th>
                <th>{t("Program")}</th>
                <th>{t("Group")}</th>
                <th>{t("Why reported")}</th>
                <th>{t("Builds or versions")}</th>
                <th>{t("Last seen")}</th>
              </tr>
            </thead>
            <tbody>
              {data.groups.map((g) => (
                <tr key={`${g.device_id}/${g.identity_key}`}>
                  <td>
                    <DeviceLink id={g.device_id} name={g.hostname ?? undefined} go={go} />
                  </td>
                  <td className="mono small-text">{g.program.file_name ?? g.program.path ?? "—"}</td>
                  <td>{quietRuleName(g.quiet.rule)}</td>
                  <td>
                    <Status value={g.quiet.why === "blocked" || g.quiet.why === "elevated" ? "failed" : "pending"} label={quietWhy(g.quiet.why)} />
                  </td>
                  <td>{g.quiet.files}</td>
                  <td>{fmtDateTime(g.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </Section>
  );
}

function DeviceLink({ id, name }: { id: string; name?: string; go?: (r: string) => void }) {
  return (
    <InnerLink href={`#/device/${id}`}>
      {name ?? id.slice(0, 8)}
    </InnerLink>
  );
}

function TrainingRuns({ go }: { go: (r: string) => void }) {
  const [runs, err] = useLoad<TrainingRun[]>("/app-control/training?limit=200");
  const now = Date.now();
  return (
    <Section title={t("Training on single devices")} icon={GraduationCap}>
      <p className="hint">{t("Start training on a device's page. Training for whole groups is set in a policy's App control setting.")}</p>
      {err && <Note tone="bad">{err}</Note>}
      {runs && runs.length === 0 && <Empty icon={GraduationCap}>{t("No training runs yet.")}</Empty>}
      {runs && runs.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Device")}</th>
              <th>{t("Until")}</th>
              <th>{t("Note")}</th>
              <th>{t("Started by")}</th>
            </tr>
          </thead>
          <tbody>
            {runs.map((r) => (
              <tr key={r.id}>
                <td>
                  <DeviceLink id={r.device_id} name={r.hostname} go={go} />
                </td>
                <td>{!r.stopped_at && new Date(r.until).getTime() > now ? <Status value="active" label={when(r.until)} /> : <span className="muted">{r.stopped_at ? t("stopped {when}", { when: when(r.stopped_at) }) : t("ended {when}", { when: when(r.until) })}</span>}</td>
                <td>{r.note ?? <span className="muted">—</span>}</td>
                <td className="small-text">{r.created_by}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}

const KINDS: Record<string, string> = {
  blocked: t("Blocked"),
  would_block: t("Would be blocked"),
  used: t("Used"),
};

function EventTable({ rows, go, showDevice }: { rows: EventRow[]; go?: (r: string) => void; showDevice: boolean }) {
  return (
    <table>
      <thead>
        <tr>
          <th>{t("When")}</th>
          {showDevice && <th>{t("Device")}</th>}
          <th>{t("App")}</th>
          <th>{t("What")}</th>
          <th>{t("User")}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((e) => (
          <tr key={e.id}>
            <td className="small-text">{when(e.at)}</td>
            {showDevice && <td>{go ? <DeviceLink id={e.device_id} name={e.hostname} go={go} /> : e.hostname}</td>}
            <td>
              <strong>{programName(e.program)}</strong>
              {e.program.path && <div className="muted small-text mono">{e.program.path}</div>}
            </td>
            <td>
              <Status value={e.kind === "blocked" ? "failed" : e.kind === "would_block" ? "pending" : "done"} label={KINDS[e.kind] ?? e.kind} />
              {e.count > 1 && <span className="muted small-text"> ×{e.count}</span>}
              <div className="muted small-text">{e.mechanism}</div>
            </td>
            <td className="small-text">{e.user_name ?? <span className="muted">—</span>}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Events({ go }: { go: (r: string) => void }) {
  const [kind, setKind] = useKept("appEvents.kind", "", ["", ...Object.keys(KINDS)]);
  const [rows, err] = useLoad<EventRow[]>(`/app-control/events?limit=200${kind ? `&kind=${kind}` : ""}`, [kind]);
  return (
    <Section
      title={t("Events")}
      icon={Eye}
      actions={
        <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label={t("What")}>
          <option value="">{t("Everything")}</option>
          {Object.entries(KINDS).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
      }
    >
      {err && <Note tone="bad">{err}</Note>}
      {rows && rows.length === 0 && <Empty icon={Eye}>{t("No events yet.")}</Empty>}
      {rows && rows.length > 0 && <EventTable rows={rows} go={go} showDevice />}
    </Section>
  );
}

function Requests({ go }: { go: (r: string) => void }) {
  const [open, setOpen] = useState(true);
  const [rows, err, reload] = useLoad<RequestRow[]>(`/app-control/requests?open=${open}&limit=200`, [open]);
  const [lists] = useLoad<AppList[]>("/app-lists");
  const [msg, setMsg] = useState<Flash>(null);
  const act = async (r: RequestRow, what: "approve" | "deny", body: object) => {
    try {
      await api.post(`/app-control/requests/${r.id}/${what}`, body);
      setMsg(what === "approve" ? t("Approved {name}.", { name: programName(r.program) }) : t("Declined {name}.", { name: programName(r.program) }));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section
      title={t("Users' requests")}
      icon={Inbox}
      actions={
        <label className="inline">
          <input type="checkbox" checked={!open} onChange={(e) => setOpen(!e.target.checked)} /> {t("Show finished requests")}
        </label>
      }
    >
      <p className="hint">{t("Users ask from the notification, the dialog box or the tray's Blocked apps menu. Allow an app on that device for a while, or add it to an allow list for everyone.")}</p>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {rows && rows.length === 0 && <Empty icon={Inbox}>{t("No requests waiting.")}</Empty>}
      {rows && rows.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Device")}</th>
              <th>{t("App")}</th>
              <th>{t("Reason")}</th>
              <th>{t("State")}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td>
                  <DeviceLink id={r.device_id} name={r.hostname} go={go} />
                  {r.user_name && <div className="muted small-text">{r.user_name}</div>}
                </td>
                <td>
                  <strong>{programName(r.program)}</strong>
                  {r.program.path && <div className="muted small-text mono">{r.program.path}</div>}
                </td>
                <td>
                  {r.reason ?? <span className="muted">—</span>}
                  <div className="muted small-text">{t("asked for {duration}", { duration: durationLabel(r.minutes) })}</div>
                </td>
                <td>
                  <Status value={r.status === "approved" ? "done" : r.status === "denied" ? "failed" : r.status} label={r.status} />
                  {r.until && <div className="muted small-text">{t("until {when}", { when: when(r.until) })}</div>}
                </td>
                <td>{r.status === "pending" && <Decide r={r} lists={(lists ?? []).filter((l) => l.kind === "allow")} act={act} />}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}

function Decide({ r, lists, act }: { r: RequestRow; lists: AppList[]; act: (r: RequestRow, what: "approve" | "deny", body: object) => void }) {
  const [minutes, setMinutes] = useState(r.minutes);
  const [to, setTo] = useState("");
  const [note, setNote] = useState("");
  const choices = Array.from(new Set([60, 1440, 7 * 1440, 30 * 1440, r.minutes])).sort((a, b) => a - b);
  return (
    <div className="row">
      <select value={to} onChange={(e) => setTo(e.target.value)} aria-label={t("Allow")}>
        <option value="">{t("On this device")}</option>
        {lists.map((l) => (
          <option key={l.id} value={l.id}>
            {t("Add to {list}", { list: l.name })}
          </option>
        ))}
      </select>
      {!to && (
        <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} aria-label={t("How long")}>
          {choices.map((m) => (
            <option key={m} value={m}>
              {durationLabel(m)}
            </option>
          ))}
        </select>
      )}
      <input placeholder={t("Note to the user (optional)")} value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
      <button onClick={() => act(r, "approve", to ? { add_to_list: to, publish: true, note: note || undefined } : { minutes, note: note || undefined })}>{t("Approve")}</button>
      <button onClick={() => act(r, "deny", { note: note || undefined })}>{t("Deny")}</button>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// On a device page
// ---------------------------------------------------------------------------------------------

interface DeviceView {
  training: TrainingRun[];
  training_until?: string;
  events: EventRow[];
  requests: RequestRow[];
  can_train: boolean;
}

const TRAIN_CHOICES = [60, 1440, 3 * 1440, 7 * 1440, 14 * 1440, 30 * 1440];

export function DeviceAppControl({ deviceId }: { deviceId: string }) {
  const [v, err, reload] = useLoad<DeviceView>(`/devices/${deviceId}/app-control`);
  const [minutes, setMinutes] = useState(7 * 1440);
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  const start = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await api.post(`/devices/${deviceId}/app-control/training`, { minutes, note: note || undefined });
      setNote("");
      setMsg(t("Training starts when the device gets the command and ends by itself after {duration}.", { duration: durationLabel(minutes) }));
      reload();
    } catch (er) {
      setMsg(fail(er));
    }
  };
  const stop = async () => {
    try {
      await api.del(`/devices/${deviceId}/app-control/training`);
      setMsg(t("Training stopped."));
      reload();
    } catch (er) {
      setMsg(fail(er));
    }
  };
  const suspend = async (m: number) => {
    try {
      await api.post(`/devices/${deviceId}/app-control/suspend`, { minutes: m });
      setMsg(m ? t("Enforcement becomes audit for {duration} when the device gets the command.", { duration: durationLabel(m) }) : t("Enforcement is back on when the device gets the command."));
    } catch (er) {
      setMsg(fail(er));
    }
  };
  if (err) return <Note tone="bad">{err}</Note>;
  if (!v) return null;
  return (
    <>
      {v.training_until ? (
        <p>
          <Status value="active" label={t("Training until {when}", { when: when(v.training_until) })} />{" "}
          <button onClick={stop}>
            <Square size={14} aria-hidden="true" /> {t("Stop training")}
          </button>
        </p>
      ) : (
        <form className="row" onSubmit={start}>
          <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} aria-label={t("How long")}>
            {TRAIN_CHOICES.map((m) => (
              <option key={m} value={m}>
                {durationLabel(m)}
              </option>
            ))}
          </select>
          <input placeholder={t("Note (optional)")} value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
          <button type="submit" disabled={!v.can_train}>
            <GraduationCap size={16} aria-hidden="true" /> {t("Start training")}
          </button>
        </form>
      )}
      {!v.can_train && <p className="hint">{t("This device's agent is too old to train on its own; update it, or turn training on in a policy.")}</p>}
      <div className="row">
        <button onClick={() => suspend(60)}>
          <Ban size={14} aria-hidden="true" /> {t("Suspend enforcement for an hour")}
        </button>
        <button onClick={() => suspend(0)}>{t("End suspension")}</button>
      </div>
      <Msg msg={msg} />
      {v.events.length > 0 ? <EventTable rows={v.events} showDevice={false} /> : <p className="muted">{t("No blocks on this device.")}</p>}
    </>
  );
}

// ---------------------------------------------------------------------------------------------
// In the policy editor: pick the lists for the App control setting
// ---------------------------------------------------------------------------------------------

export function AppListPicker({ value, onChange, platforms }: { value: unknown; onChange: (v: unknown) => void; platforms: string[] }) {
  const [lists] = useLoad<AppList[]>("/app-lists");
  const chosen = Array.isArray(value) ? (value as { id: string; version?: number }[]) : [];
  const ids = new Set(chosen.map((c) => c.id));
  const toggle = (id: string) => {
    if (ids.has(id)) onChange(chosen.filter((c) => c.id !== id));
    else onChange([...chosen, { id }]);
  };
  const usable = (lists ?? []).filter((l) => platforms.includes(l.platform));
  return (
    <fieldset>
      <legend>{t("App lists")}</legend>
      <p className="hint">{t("The newest published version of each list is used when the policy is published.")}</p>
      {usable.length === 0 && <p className="muted">{t("No lists for these platforms yet: create one on the App control page.")}</p>}
      {usable.map((l) => (
        <label key={l.id} className="inline" style={{ display: "block" }}>
          <input type="checkbox" checked={ids.has(l.id)} onChange={() => toggle(l.id)} disabled={!l.version} /> <PlatformIcon platform={l.platform} /> {l.name} ·{" "}
          {l.kind === "allow" ? t("Allow list") : t("Block list")}
          {!l.version && <span className="muted"> ({t("not published yet")})</span>}
        </label>
      ))}
    </fieldset>
  );
}
