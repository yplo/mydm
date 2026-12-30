// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Application templates on the App updates page (PLAN.md, "Application templates (pre-approved app
// bundles)"): pick a ready-made set of free apps, tick the apps, preview what the site's feeds can
// supply and apply it to a device group. The apps are tracked with automatic approval and appear in
// the group's App Store once their first version is approved. Templates of the admin's own are listed
// with the built-in ones and applied the same way (ownTemplatesView.tsx makes and edits them).
import { useEffect, useMemo, useRef, useState } from "react";
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  LayoutGrid,
  Pencil,
  Play,
  ScanSearch,
  Trash2,
} from "lucide-react";
import { api, type Group } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Note, PlatformIcon, Section, Status } from "./ui";
import { t } from "./i18n";
import { inCategory, templateCategories, templateCategoryLabel } from "./templateCategories";
import { againPicked, type GroupDifference, type Template, type TemplateApp, type TemplateSummary } from "./ownTemplates";
import { licensingLabel, StartTemplate, TemplateEditor, TemplateGroups, type Editing } from "./ownTemplatesView";
import { useKept } from "./place";

interface Outcome {
  key: string;
  name: string;
  platform: string;
  source: string;
  package_id: string;
  result: string;
  feed_name?: string;
  installed_linked?: number;
  error?: string;
}

interface ApplyResult {
  policy_id: string | null;
  dry_run: boolean;
  linked: number;
  offered: number;
  results: Outcome[];
}

/** Whether an app of a template has a package for a platform. */
function runsOn(a: TemplateApp, platform: "windows" | "linux"): boolean {
  const linux = (source: string) => source === "apt" || source === "dnf";
  return !!a[platform] || (a.runtimes ?? []).some((r) => linux(r.source) === (platform === "linux"));
}

/** Plain words for each outcome of applying (`results[].result`). */
function outcomeLabel(r: string): [string, string] {
  switch (r) {
    case "added":
      return ["done", t("Tracked")];
    case "already_tracked":
      return ["done", t("Already tracked")];
    case "not_in_feed":
      return ["unsupported", t("Not in your feeds")];
    case "no_feed":
      return ["unsupported", t("No feed of this kind")];
    case "blocked":
      return ["failed", t("Blocked")];
    case "invalid":
      return ["failed", t("Refused")];
    default:
      return ["pending", r];
  }
}

export function AppTemplates({ onApplied }: { onApplied: () => void }) {
  const [list, err, reload] = useLoad<TemplateSummary[]>("/app-templates");
  const [groups] = useLoad<Group[]>("/device-groups");
  const [selKept, setSelKept] = useKept("appTemplates.open", "");
  // A template that was deleted since is not open.
  const sel = selKept && list?.some((x) => x.id === selKept) ? selKept : null;
  const setSel = (id: string | null) => setSelKept(id ?? "");
  const [category, setCategory] = useKept("appTemplates.category", "");
  const [tpl, setTpl] = useState<Template | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [group, setGroup] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ApplyResult | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [editing, setEditing] = useState<Editing | null>(null);
  const applyRow = useRef<HTMLDivElement>(null);
  const summary = list?.find((x) => x.id === sel);
  const revision = summary?.revision;

  useEffect(() => {
    setTpl(null);
    setResult(null);
    if (!sel) return;
    api
      .get<Template>(`/app-templates/${encodeURIComponent(sel)}`)
      .then((x) => {
        setTpl(x);
        // Alpha and beta apps are opt-in.
        setPicked(new Set(x.apps.filter((a) => !a.maturity).map((a) => a.key)));
      })
      .catch((e) => setMsg(fail(e)));
  }, [sel, revision]);

  const byGroup = useMemo(() => {
    const m = new Map<string, TemplateApp[]>();
    for (const a of tpl?.apps ?? [])
      m.set(a.group, [...(m.get(a.group) ?? []), a]);
    return [...m.entries()];
  }, [tpl]);

  const apply = async (dry: boolean) => {
    if (!tpl || !group) return;
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.post<ApplyResult>(
        `/app-templates/${encodeURIComponent(tpl.id)}/apply`,
        {
          group_id: group,
          apps: [...picked],
          dry_run: dry,
        },
      );
      setResult(r);
      if (!dry) {
        setMsg(
          installs
            ? t(
                "Applied. The packages are installed on the group's devices once their first version has passed the quarantine.",
              )
            : t(
                "Applied. The apps appear in the group's App Store once their first version has passed the quarantine.",
              ),
        );
        onApplied();
      }
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };

  const installs = !!summary?.installs;

  /** Show a template of one's own that was just made or changed. */
  const show = (id: string, note: string) => {
    setEditing(null);
    setCategory("");
    setSel(id);
    setMsg(note);
    reload();
  };
  const copy = async () => {
    if (!tpl) return;
    setMsg(null);
    try {
      setEditing(await api.post<Editing>("/app-templates/draft", { template: tpl.id, name: t("Copy of {name}", { name: tpl.name }) }));
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const remove = async () => {
    if (!tpl || !window.confirm(t("Delete the template {name}? Its apps stay on the groups it was applied to.", { name: tpl.name }))) return;
    try {
      await api.del(`/app-templates/${encodeURIComponent(tpl.id)}`);
      setSel(null);
      setMsg(t("Deleted {name}.", { name: tpl.name }));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const save = () => {
    if (!tpl) return;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(tpl, null, 2) + "\n"], { type: "application/json" }));
    a.download = `${tpl.id}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  };
  const again = (d: GroupDifference) => {
    if (!tpl) return;
    setGroup(d.group_id);
    setPicked(againPicked(tpl, d));
    setResult(null);
    applyRow.current?.scrollIntoView({ behavior: "smooth", block: "center" });
  };

  const toggle = (k: string) => {
    const n = new Set(picked);
    if (n.has(k)) n.delete(k);
    else n.add(k);
    setPicked(n);
    setResult(null);
  };

  return (
    <Section title={t("Start from an application template")} icon={LayoutGrid}>
      <p className="hint">
        {t(
          "Ready-made sets of free apps. Applying one to a device group tracks each app from your own feeds with automatic approval (new versions still wait out the quarantine and the malware scan), links copies the group's devices already have, and offers the apps in the group's App Store.",
        )}
      </p>
      {err && <Note tone="bad">{err}</Note>}
      {editing ? (
        <TemplateEditor
          editing={editing}
          onSaved={(x) => show(x.id, t("Saved {name}.", { name: x.name }))}
          onCancel={() => setEditing(null)}
        />
      ) : (
        <StartTemplate
          onDraft={(e) => {
            setMsg(null);
            setEditing(e);
          }}
          onImported={show}
        />
      )}
      {(list?.length ?? 0) > 0 && (
        <div className="row filters">
          <select
            aria-label={t("Category")}
            value={category}
            onChange={(e) => {
              setCategory(e.target.value);
              // A picked template another category hides is let go, so nothing is applied unseen.
              const c = e.target.value;
              if (c && sel && list?.find((x) => x.id === sel)?.category !== c) setSel(null);
            }}
          >
            <option value="">{t("All categories")}</option>
            {templateCategories(list ?? []).map((c) => (
              <option key={c.id} value={c.id}>
                {c.label} ({c.count})
              </option>
            ))}
          </select>
        </div>
      )}
      <div className="profile-tiles" role="radiogroup">
        {inCategory(list ?? [], category)
          .sort(
            (a, b) =>
              a.name.localeCompare(b.name) ||
              a.licensing.localeCompare(b.licensing),
          )
          .map((x) => (
            <button
              key={x.id}
              type="button"
              role="radio"
              aria-checked={sel === x.id}
              className={
                sel === x.id ? "profile-tile selected" : "profile-tile"
              }
              onClick={() => setSel(sel === x.id ? null : x.id)}
            >
              <LayoutGrid size={22} aria-hidden="true" />
              <span className="profile-tile-text">
                {/* The badge line says open source or free of charge; the tile shows the category. */}
                <b title={x.name}>
                  {x.name.replace(/ \((open source|free of charge)\)$/, "")}
                </b>
                <span className="hint">
                  {templateCategoryLabel(x.category)} ·{" "}
                  {licensingLabel(x.licensing)} ·{" "}
                  {t("{n} apps", { n: x.apps })}
                  {x.own && (
                    <>
                      {" "}
                      · <b>{t("Your own")}</b>
                    </>
                  )}
                </span>
              </span>
              {sel === x.id && (
                <Check
                  className="profile-tile-check"
                  size={16}
                  aria-hidden="true"
                />
              )}
            </button>
          ))}
      </div>
      {tpl && !editing && (
        <>
          {tpl.description && <p>{tpl.description}</p>}
          <div className="row">
            {summary?.own && (
              <button type="button" onClick={() => setEditing({ template: tpl, revision })}>
                <Pencil aria-hidden="true" /> {t("Edit")}
              </button>
            )}
            <button type="button" onClick={() => void copy()}>
              <Copy aria-hidden="true" /> {t("Copy")}
            </button>
            <button type="button" onClick={save}>
              <Download aria-hidden="true" /> {t("Export")}
            </button>
            {summary?.own && (
              <button type="button" className="danger" onClick={() => void remove()}>
                <Trash2 aria-hidden="true" /> {t("Delete")}
              </button>
            )}
          </div>
          {summary?.own && <TemplateGroups id={tpl.id} revision={revision} onAgain={again} />}
          {installs && (
            <p className="hint">
              {t(
                "These are installed on the group's devices by themselves, each only on the releases it is for. A newer copy is left alone, and other devices report the setting as unsupported, which counts as compliant.",
              )}
            </p>
          )}
          <table>
            <thead>
              <tr>
                <th aria-label={t("Take")} />
                <th>{t("App")}</th>
                <th>{t("License")}</th>
                <th>{t("Platforms")}</th>
                <th>{t("Note")}</th>
              </tr>
            </thead>
            {byGroup.map(([g, apps]) => (
              <tbody key={g}>
                {g && (
                  <tr>
                    <th colSpan={5} className="group-row">
                      {g}
                    </th>
                  </tr>
                )}
                {apps.map((a) => (
                  <tr key={a.key}>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={a.name}
                        checked={picked.has(a.key)}
                        onChange={() => toggle(a.key)}
                      />
                    </td>
                    <td>
                      {a.homepage ? (
                        <a
                          href={a.homepage}
                          target="_blank"
                          rel="noreferrer noopener"
                        >
                          {a.name} <ExternalLink size={12} aria-hidden="true" />
                        </a>
                      ) : (
                        a.name
                      )}
                      {a.homepage_linux && (
                        <>
                          {" · "}
                          <a
                            href={a.homepage_linux}
                            target="_blank"
                            rel="noreferrer noopener"
                          >
                            {t("Linux app")}{" "}
                            <ExternalLink size={12} aria-hidden="true" />
                          </a>
                        </>
                      )}
                      {a.maturity && (
                        <>
                          {" "}
                          <Status
                            value="pending"
                            label={
                              a.maturity === "alpha" ? t("Alpha") : t("Beta")
                            }
                          />
                        </>
                      )}
                    </td>
                    <td className="small-text">
                      <span className="mono">{a.licence}</span>
                      {a.licence_kind === "freeware" && (
                        <div className="muted">
                          {t("Free of charge, not open source")}
                        </div>
                      )}
                    </td>
                    <td className="nowrap">
                      {runsOn(a, "windows") && <PlatformIcon platform="windows" />}{" "}
                      {runsOn(a, "linux") && <PlatformIcon platform="linux" />}
                    </td>
                    <td className="small-text muted">{a.note}</td>
                  </tr>
                ))}
              </tbody>
            ))}
          </table>
          <div className="row" ref={applyRow}>
            <label>
              {t("Device group")}{" "}
              <select
                value={group}
                onChange={(e) => {
                  setGroup(e.target.value);
                  setResult(null);
                }}
              >
                <option value="">{t("Choose a group")}</option>
                {(groups ?? []).map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
            </label>
            <button
              disabled={busy || !group || picked.size === 0}
              onClick={() => apply(true)}
            >
              <ScanSearch size={16} aria-hidden="true" /> {t("Preview")}
            </button>
            <button
              className="primary"
              disabled={busy || !group || picked.size === 0}
              onClick={() => apply(false)}
            >
              <Play size={16} aria-hidden="true" />{" "}
              {t("Apply {n} apps", { n: picked.size })}
            </button>
          </div>
        </>
      )}
      <Msg msg={msg} />
      {result && (
        <>
          <p className="hint">
            {result.dry_run
              ? t(
                  "Preview: nothing was changed. {linked} installed copies would be linked.",
                  { linked: result.linked },
                )
              : t(
                  "{linked} installed copies linked, {offered} apps offered now; the rest follow as their first version is approved.",
                  { linked: result.linked, offered: result.offered },
                )}
          </p>
          <table>
            <thead>
              <tr>
                <th>{t("App")}</th>
                <th>{t("Platform")}</th>
                <th>{t("Package")}</th>
                <th>{t("Result")}</th>
                <th>{t("Feed")}</th>
              </tr>
            </thead>
            <tbody>
              {result.results.map((r) => {
                const [tone, label] = outcomeLabel(r.result);
                return (
                  <tr key={`${r.key}/${r.source}/${r.package_id}`}>
                    <td>{r.name}</td>
                    <td>
                      <PlatformIcon platform={r.platform} />
                    </td>
                    <td className="mono">{r.package_id}</td>
                    <td>
                      <Status value={tone} label={label} />
                      {r.error && (
                        <div className="small-text bad-text">{r.error}</div>
                      )}
                    </td>
                    <td>{r.feed_name ?? "—"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </>
      )}
    </Section>
  );
}
