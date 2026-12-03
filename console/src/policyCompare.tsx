// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Compare and merge (PLAN.md, "Compare and merge policies"): two policies, policy versions or policy
// templates side by side; per setting the admin takes the left one, the right one or leaves it out,
// and saves the result as a new policy or as the next version of an existing one. Uses only the
// existing /api/v1 policy endpoints, so nothing changes for the server or devices.

import { useEffect, useMemo, useState } from "react";
import { ArrowLeftRight, ChevronDown, ChevronRight, Columns2, Equal, FilePlus2, GitMerge, LayoutTemplate, Minus, ShieldCheck, SquareDashed, SquareMinus, SquarePlus } from "lucide-react";
import { api, type Policy, type PolicyTemplate, type PolicyTemplateSummary, type Setting, type SettingType } from "./api";
import { ExportButtons } from "./exportButtons";
import { t, tn } from "./i18n";
import { CategoryIcon, Err, fail, Msg, useLoad, type Flash } from "./pages";
import { type Choice, defaultChoices, diffSettings, type DiffRow, effectiveChoice, formatRef, mergeSettings, parseRef, type Preset, type SourceRef, summarize } from "./policyMerge";
import { choiceLabel, diffSheet, fieldSchema, settingsSheet, statusLabel } from "./settingsExport";
import { saveSheets } from "./sheet";
import { Empty, Note, Platforms, Section, Stat } from "./ui";

type Go = (route: string) => void;
type PolicyDetail = Policy & { versions: { version: number; published_at: string }[] };

interface Loaded {
  name: string;
  settings: Setting[];
  platforms?: string[];
}

/** Settings of one side: a policy version (latest when none is given) or a template. */
function useSide(ref: SourceRef | null, templates: PolicyTemplateSummary[] | undefined): [Loaded | null, PolicyDetail | null, string | null] {
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [detail, setDetail] = useState<PolicyDetail | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const key = formatRef(ref);
  useEffect(() => {
    setLoaded(null);
    setErr(null);
    if (!ref) return setDetail(null);
    if (ref.kind === "template") {
      setDetail(null);
      if (templates && !templates.some((x) => x.id === ref.id)) {
        setErr(t("Template not found."));
        return;
      }
    }
    let live = true;
    (async () => {
      try {
        if (ref.kind === "template") {
          // The list holds summaries only; a template's settings come by id.
          const tpl = await api.get<PolicyTemplate>(`/policy-templates/${encodeURIComponent(ref.id)}`);
          if (live) setLoaded({ name: tpl.name, settings: tpl.settings, platforms: tpl.platforms });
          return;
        }
        const d = await api.get<PolicyDetail>(`/policies/${ref.id}`);
        if (!live) return;
        setDetail(d);
        const v = ref.version ?? d.latest_version;
        if (!v) return setLoaded({ name: d.name, settings: [] });
        const r = await api.get<{ policy: { settings: Setting[] } }>(`/policies/${ref.id}/versions/${v}`);
        if (live) setLoaded({ name: `${d.name} v${v}`, settings: r.policy.settings });
      } catch (e) {
        if (live) setErr(e instanceof Error ? e.message : String(e));
      }
    })();
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, templates]);
  return [loaded, detail, err];
}

/** Picks one side: a policy (and its version) or a template. */
function SourcePicker({ which, side, value, detail, policies, templates, onChange }: { which: "left" | "right"; side: string; value: SourceRef | null; detail: PolicyDetail | null; policies: Policy[]; templates: PolicyTemplateSummary[]; onChange: (r: SourceRef | null) => void }) {
  const sel = value ? (value.kind === "policy" ? `p.${value.id}` : `t.${value.id}`) : "";
  return (
    <div className={`merge-source merge-source-${which}`}>
      <span className="merge-side-label">{side}</span>
      <select aria-label={t("{side} side", { side })} value={sel} onChange={(e) => onChange(parseRef(e.target.value))}>
        <option value="">{t("Choose a policy or template…")}</option>
        <optgroup label={t("Policies")}>
          {policies
            .filter((p) => p.latest_version)
            .map((p) => (
              <option key={p.id} value={`p.${p.id}`}>
                {p.name}
              </option>
            ))}
        </optgroup>
        {templates.length > 0 && (
          <optgroup label={t("Templates")}>
            {templates.map((x) => (
              <option key={x.id} value={`t.${x.id}`}>
                {x.name}
              </option>
            ))}
          </optgroup>
        )}
      </select>
      {value?.kind === "policy" && detail && detail.versions.length > 0 && (
        <select aria-label={t("Version")} className="merge-version" value={value.version ?? detail.latest_version ?? ""} onChange={(e) => onChange({ ...value, version: Number(e.target.value) })}>
          {detail.versions.map((v) => (
            <option key={v.version} value={v.version}>
              {v.version === detail.latest_version ? t("v{version} (latest)", { version: String(v.version) }) : `v${v.version}`}
            </option>
          ))}
        </select>
      )}
      {value?.kind === "template" && (
        <span className="tag">
          <LayoutTemplate size={12} aria-hidden="true" /> {t("template")}
        </span>
      )}
    </div>
  );
}

const STATUS_ICON = { same: Equal, different: ArrowLeftRight, left_only: SquareMinus, right_only: SquarePlus };

/** Left / right / leave out, as a segmented control. */
function ChoiceSwitch({ row, value, onChange }: { row: DiffRow; value: Choice; onChange: (c: Choice) => void }) {
  const opts: { c: Choice; ok: boolean }[] = [
    { c: "left", ok: !!row.left },
    { c: "right", ok: !!row.right },
    { c: "omit", ok: true },
  ];
  return (
    <div className="segmented" role="radiogroup" aria-label={t("Take this setting from")}>
      {opts.map(({ c, ok }) => (
        <button key={c} role="radio" aria-checked={value === c} className={`${value === c ? "sel" : ""} seg-${c}`} disabled={!ok} onClick={() => onChange(c)}>
          {c === "omit" ? <Minus aria-hidden="true" /> : null}
          {c === "left" && row.status === "same" ? t("Keep") : choiceLabel(c)}
        </button>
      ))}
    </div>
  );
}

/** One setting: its status, the choice and its fields side by side. */
function MergeRow({ row, choice, onChoice, schema }: { row: DiffRow; choice: Choice; onChoice: (c: Choice) => void; schema?: SettingType["schema"] }) {
  const [open, setOpen] = useState(row.status === "different");
  const [all, setAll] = useState(false);
  const I = STATUS_ICON[row.status];
  const changed = row.fields.filter((f) => !f.same);
  const fields = all || row.status !== "different" ? row.fields : changed;
  const LIMIT = 200;
  return (
    <div className={`merge-row merge-${row.status}${choice === "omit" ? " merge-omitted" : ""}`}>
      <div className="merge-row-head">
        <button className="icon-only merge-toggle" aria-expanded={open} title={open ? t("Hide fields") : t("Show fields")} onClick={() => setOpen(!open)}>
          {open ? <ChevronDown aria-hidden="true" /> : <ChevronRight aria-hidden="true" />}
        </button>
        <CategoryIcon category={schema?.["x-category"]} />
        <div className="merge-row-title">
          <strong>{schema?.title ?? row.type}</strong>
          <span className="mono muted small-text">
            {row.type}
            {row.id !== "default" && ` · ${row.id}`}
          </span>
        </div>
        <span className={`merge-status merge-status-${row.status}`}>
          <I size={14} aria-hidden="true" /> {statusLabel(row.status)}
          {row.status === "different" && <> · {tn(changed.length, "{n} field", "{n} fields")}</>}
        </span>
        <ChoiceSwitch row={row} value={choice} onChange={onChoice} />
      </div>
      {open && (
        <div className="merge-fields">
          <table>
            <thead>
              <tr>
                <th>{t("Field")}</th>
                <th>{t("Left")}</th>
                <th>{t("Right")}</th>
              </tr>
            </thead>
            <tbody>
              {fields.slice(0, LIMIT).map((f) => (
                <tr key={f.path} className={f.same ? "" : "merge-changed"}>
                  <td>
                    <span className="mono">{f.path.replace(/^value\.?/, "") || t("(value)")}</span>
                    {fieldSchema(schema, f.path)?.title && <small className="merge-field-title">{fieldSchema(schema, f.path)?.title}</small>}
                  </td>
                  <td className={`merge-cell${choice === "left" ? " merge-picked" : ""}`}>{f.left ?? <span className="muted">{t("(not set)")}</span>}</td>
                  <td className={`merge-cell${choice === "right" ? " merge-picked" : ""}`}>{f.right ?? <span className="muted">{t("(not set)")}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {fields.length > LIMIT && <p className="muted small-text">{t("Showing {shown} of {total} fields. Export the comparison to see them all.", { shown: LIMIT, total: fields.length })}</p>}
          {row.status === "different" && changed.length < row.fields.length && (
            <button className="link small-text" onClick={() => setAll(!all)}>
              {all ? t("Show only the fields that differ") : tn(row.fields.length - changed.length, "Also show the one field that is the same", "Also show the {n} fields that are the same")}
            </button>
          )}
        </div>
      )}
    </div>
  );
}

const PRESETS: { p: Preset; label: () => string; hint: () => string }[] = [
  { p: "union_left", label: () => t("Everything, left wins"), hint: () => t("Every setting from both sides; where both have it, the left one.") },
  { p: "union_right", label: () => t("Everything, right wins"), hint: () => t("Every setting from both sides; where both have it, the right one.") },
  { p: "left", label: () => t("Only the left's settings"), hint: () => t("The left side's settings; where the right differs, still the left value.") },
  { p: "right", label: () => t("Only the right's settings"), hint: () => t("The right side's settings; where the left differs, still the right value.") },
  { p: "common", label: () => t("Only what both share"), hint: () => t("Only settings that are the same on both sides.") },
];

export function PolicyCompare({ args, go }: { args: string[]; go: Go }) {
  const [policies] = useLoad<Policy[]>("/policies");
  const [tpl] = useLoad<{ items: PolicyTemplateSummary[] }>("/policy-templates?summary=true");
  const [types] = useLoad<{ items: SettingType[] }>("/setting-types");
  const left = parseRef(args[0]);
  const right = parseRef(args[1]);
  const templates = tpl?.items;
  const [l, lDetail, lErr] = useSide(left, templates);
  const [r, rDetail, rErr] = useSide(right, templates);
  const schemaFor = (x: string) => types?.items.find((i) => i.type === x)?.schema;

  const rows = useMemo(() => (l && r ? diffSettings(l.settings, r.settings) : []), [l, r]);
  const [choices, setChoices] = useState<Record<string, Choice>>({});
  const [preset, setPreset] = useState<Preset>("union_left");
  const [showSame, setShowSame] = useState(false);
  useEffect(() => setChoices(defaultChoices(rows, preset)), [rows]); // eslint-disable-line react-hooks/exhaustive-deps

  const setRoute = (a: SourceRef | null, b: SourceRef | null) => go(`policy-merge/${formatRef(a)}/${formatRef(b)}`);
  const merged = mergeSettings(rows, choices);
  const counts = summarize(rows);
  const shown = rows.filter((x) => showSame || x.status !== "same");
  const leftName = l?.name ?? t("Left");
  const rightName = r?.name ?? t("Right");
  const applyPreset = (p: Preset) => {
    setPreset(p);
    setChoices(defaultChoices(rows, p));
  };

  const exportDiff = (format: "xlsx" | "csv") => {
    const diff = diffSheet(rows, choices, leftName, rightName, schemaFor);
    saveSheets(t("{left} vs {right}", { left: leftName, right: rightName }), [diff, settingsSheet(t("Merged result"), merged, schemaFor)], format);
  };

  return (
    <>
      <div className="crumbs">
        <a href="#/policies">{t("Policies")}</a> / {t("Compare and merge")}
      </div>
      <Section title={t("Compare and merge")} icon={GitMerge}>
        <p className="muted">
          {t("Pick two policies, policy versions or templates. Settings are matched by type and setting ID. For each one that differs, take the left value, the right value or leave it out, then save the result as a new policy or as the next version of an existing one.")}
        </p>
        <div className="merge-sources">
          <SourcePicker which="left" side={t("Left")} value={left} detail={lDetail} policies={policies ?? []} templates={templates ?? []} onChange={(x) => setRoute(x, right)} />
          <button className="icon-only merge-swap" title={t("Swap sides")} aria-label={t("Swap sides")} disabled={!left && !right} onClick={() => setRoute(right, left)}>
            <ArrowLeftRight aria-hidden="true" />
          </button>
          <SourcePicker which="right" side={t("Right")} value={right} detail={rDetail} policies={policies ?? []} templates={templates ?? []} onChange={(x) => setRoute(left, x)} />
        </div>
        <Err msg={lErr ?? rErr} />
      </Section>

      {(!left || !right) && (
        <Empty icon={Columns2}>{t("Choose a policy or template on each side to compare them.")}</Empty>
      )}

      {l && r && (
        <>
          <div className="stats">
            <Stat icon={ArrowLeftRight} label={t("Different")} value={counts.different} tone={counts.different ? "warn" : undefined} />
            <Stat icon={SquareMinus} label={t("Only on the left")} value={counts.left_only} />
            <Stat icon={SquarePlus} label={t("Only on the right")} value={counts.right_only} />
            <Stat icon={Equal} label={t("Same on both sides")} value={counts.same} tone="ok" />
          </div>
          <Section
            title={t("Settings")}
            icon={Columns2}
            actions={<ExportButtons label={t("Export the comparison")} onExport={exportDiff} disabled={rows.length === 0} />}
          >
            <div className="merge-toolbar">
              <span className="muted">{t("Start from:")}</span>
              {PRESETS.map((x) => (
                <button key={x.p} className={`small${preset === x.p ? " sel" : ""}`} title={x.hint()} onClick={() => applyPreset(x.p)}>
                  {x.label()}
                </button>
              ))}
              {counts.same > 0 && (
              <label className="check merge-show-same">
                <input type="checkbox" checked={showSame} onChange={(e) => setShowSame(e.target.checked)} />
                {tn(counts.same, "Show the one setting that is the same", "Show the {n} settings that are the same")}
              </label>
              )}
            </div>
            {rows.length === 0 && <Empty icon={SquareDashed}>{t("Neither side has any settings.")}</Empty>}
            {rows.length > 0 && shown.length === 0 && <Note tone="ok">{t("Both sides have the same settings.")}</Note>}
            {shown.map((row) => (
              <MergeRow key={row.key} row={row} schema={schemaFor(row.type)} choice={effectiveChoice(row, choices[row.key])} onChoice={(c) => setChoices({ ...choices, [row.key]: c })} />
            ))}
          </Section>
          <SaveMerged key={`${l.name}|${r.name}`} merged={merged} policies={policies ?? []} left={left} leftName={l.name} rightName={r.name} schemaFor={schemaFor} go={go} />
        </>
      )}
    </>
  );
}

/** Saves the merged settings as a new policy or the next version of an existing one. */
function SaveMerged({ merged, policies, left, leftName, rightName, schemaFor, go }: { merged: Setting[]; policies: Policy[]; left: SourceRef | null; leftName: string; rightName: string; schemaFor: (x: string) => SettingType["schema"] | undefined; go: Go }) {
  const editable = policies.filter((p) => !p.managed_group_id);
  const [mode, setMode] = useState<"new" | "version">("new");
  const [name, setName] = useState(t("Merged: {left} + {right}", { left: leftName, right: rightName }));
  const [description, setDescription] = useState("");
  const [target, setTarget] = useState(left?.kind === "policy" && editable.some((p) => p.id === left.id) ? left.id : "");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const targetPolicy = editable.find((p) => p.id === target);
  const platforms = Array.from(new Set(merged.flatMap((s) => (s.platforms?.length ? s.platforms : schemaFor(s.type)?.["x-platforms"] ?? [])))).sort();

  const save = async () => {
    setBusy(true);
    setMsg(null);
    try {
      let id = target;
      if (mode === "new") {
        const p = await api.post<Policy>("/policies", { name, description: description || undefined });
        id = p.id;
      }
      await api.post<{ version: number }>(`/policies/${id}/versions`, { settings: merged });
      go(`policy/${id}`);
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section
      title={t("Result")}
      icon={GitMerge}
      actions={<ExportButtons label={t("Export the merged settings")} disabled={merged.length === 0} onExport={(f) => saveSheets(name || t("Merged result"), [settingsSheet(t("Merged result"), merged, schemaFor)], f)} />}
    >
      <p className="applies">
        {tn(merged.length, "The merged policy has one setting.", "The merged policy has {n} settings.")} {platforms.length > 0 && <Platforms list={platforms} />}
      </p>
      <div className="segmented merge-save-mode" role="radiogroup" aria-label={t("Save as")}>
        <button role="radio" aria-checked={mode === "new"} className={mode === "new" ? "sel" : ""} onClick={() => setMode("new")}>
          <FilePlus2 aria-hidden="true" /> {t("New policy")}
        </button>
        <button role="radio" aria-checked={mode === "version"} className={mode === "version" ? "sel" : ""} disabled={editable.length === 0} onClick={() => setMode("version")}>
          <ShieldCheck aria-hidden="true" /> {t("New version of a policy")}
        </button>
      </div>
      {mode === "new" ? (
        <>
          <label className="field">
            <span className="label">{t("Name")}</span>
            <input value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="field">
            <span className="label">
              {t("Description")}
              <small className="hint">{t("What the policy is for and which devices should get it.")}</small>
            </span>
            <textarea rows={2} value={description} onChange={(e) => setDescription(e.target.value)} />
          </label>
        </>
      ) : (
        <label className="field">
          <span className="label">
            {t("Policy")}
            <small className="hint">{t("The merged settings replace this policy's settings in its next version. Groups keep the version they are assigned until you assign the new one.")}</small>
          </span>
          <select value={target} onChange={(e) => setTarget(e.target.value)}>
            <option value="">{t("Choose a policy…")}</option>
            {editable.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} {p.latest_version ? `(v${p.latest_version})` : ""}
              </option>
            ))}
          </select>
        </label>
      )}
      <Note>{t("Publishing signs the new version. Nothing changes on devices until a group is assigned it.")}</Note>
      <button className="primary" disabled={busy || merged.length === 0 || (mode === "new" ? !name.trim() : !targetPolicy)} onClick={save}>
        <ShieldCheck aria-hidden="true" />
        {busy
          ? t("Publishing…")
          : mode === "new"
            ? t("Create and publish v1")
            : t("Publish and sign v{version}", { version: String((targetPolicy?.latest_version ?? 0) + 1) })}
      </button>
      <Msg msg={msg} />
    </Section>
  );
}
