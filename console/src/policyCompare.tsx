// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Compare and merge (PLAN.md, "Compare and merge policies"): two policies, policy versions or policy
// templates side by side; per setting the admin takes the left one, the right one, the stricter of both
// value by value (policyStrict.ts) or leaves it out, and saves the result as a new policy or as the next version of an existing one. Uses only the
// existing /api/v1 policy endpoints, so nothing changes for the server or devices.

import { useEffect, useMemo, useState } from "react";
import { ArrowLeftRight, ChevronDown, ChevronRight, Columns2, Equal, FilePlus2, GitMerge, LayoutTemplate, Minus, ShieldCheck, SquareDashed, SquareMinus, SquarePlus } from "lucide-react";
import { api, type Policy, type PolicyTemplate, type PolicyTemplateSummary, type Setting, type SettingType } from "./api";
import { ExportButtons } from "./exportButtons";
import { t, tn } from "./i18n";
import { CategoryIcon, Err, fail, Msg, publishWithConfirm, useLoad, type Flash } from "./pages";
import { type Choice, defaultChoices, diffSettings, type DiffRow, effectiveChoice, formatRef, mergeSettings, parseRef, type Preset, type SourceRef, summarize } from "./policyMerge";
import { checksOf, pickKey, type Picks, type Side, strictMerge, type StrictField, strictRows, type StrictRow, uniqueIds } from "./policyStrict";
import { choiceLabel, diffSheet, fieldSchema, settingsSheet, statusLabel } from "./settingsExport";
import { editable, platformsOf } from "./settingPlatforms";
import { saveSheets } from "./sheet";
import { Empty, Note, Platforms, Section, Stat } from "./ui";
import { useKeptFlag } from "./place";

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
        if (live) setLoaded({ name: `${d.name} v${v}`, settings: editable(r.policy.settings) });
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

/** Left / right / stricter / leave out, as a segmented control. */
function ChoiceSwitch({ row, value, strict, onChange }: { row: DiffRow; value: Choice; strict: boolean; onChange: (c: Choice) => void }) {
  const opts: { c: Choice; ok: boolean }[] = [
    { c: "left", ok: !!row.left },
    { c: "right", ok: !!row.right },
    ...(strict && row.status === "different" ? [{ c: "strict" as const, ok: true }] : []),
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

const NOT_SET = () => <span className="muted">{t("(not set)")}</span>;

/** Where a merged value came from; a choice where neither side is clearly stricter. */
function StrictResult({ field, picked, onPick }: { field: StrictField; picked?: Side; onPick: (s: Side) => void }) {
  if (field.from !== "ask")
    return (
      <>
        {field.result ?? NOT_SET()}
        {field.from !== "same" && <small className="merge-field-title">{{ left: t("from the left"), right: t("from the right"), both: t("both together") }[field.from]}</small>}
      </>
    );
  return (
    <div className="merge-ask">
      <span className="segmented" role="radiogroup" aria-label={t("Choose a value")}>
        {(["left", "right"] as const).map((s) => (
          <button key={s} role="radio" aria-checked={picked === s} className={picked === s ? "sel" : ""} onClick={() => onPick(s)}>
            {choiceLabel(s)}
          </button>
        ))}
      </span>
      {!picked && <small className="merge-field-title">{t("Neither is clearly stricter. The left value is used until you choose.")}</small>}
    </div>
  );
}

/** A row's fields in a stricter-wins merge: both values and what the result holds. Values both sides set
 * differently come first; the rest on request. */
function StrictFields({ row, fields, picks, onPick, schema }: { row: StrictRow; fields: StrictField[]; picks: Picks; onPick: (path: string, s: Side) => void; schema?: SettingType["schema"] }) {
  const [all, setAll] = useState(false);
  const whole = fields.find((f) => f.path === "");
  const rank = (f: StrictField) => (f.from === "ask" ? 0 : f.from !== "same" && f.left !== undefined && f.right !== undefined ? 1 : 2);
  const contested = fields.filter((f) => rank(f) < 2);
  const shown = (all ? [...fields] : contested).sort((a, b) => rank(a) - rank(b));
  if (whole) {
    const picked = picks[pickKey(row.key, "")];
    return (
      <>
        <div className="merge-whole">
          <span>{t("These can't be mixed value by value, so one side is used as a whole.")}</span>
          <StrictResult field={whole} picked={picked} onPick={(s) => onPick("", s)} />
        </div>
        <FieldTable row={row} choice={picked ?? "left"} schema={schema} />
      </>
    );
  }
  return (
    <div className="merge-fields">
      {shown.length > 0 && (
        <table className="merge-strict">
          <thead>
            <tr>
              <th>{t("Field")}</th>
              <th>{t("Left")}</th>
              <th>{t("Right")}</th>
              <th>{t("Result")}</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((f) => (
              <tr key={f.path} className={rank(f) < 2 ? "merge-changed" : ""}>
                <td>
                  <span className="mono">{f.path.replace(/^value\.?/, "")}</span>
                  {fieldSchema(schema, f.path)?.title && <small className="merge-field-title">{fieldSchema(schema, f.path)?.title}</small>}
                </td>
                <td className="merge-cell">{f.left ?? NOT_SET()}</td>
                <td className="merge-cell">{f.right ?? NOT_SET()}</td>
                <td className={`merge-cell${f.from === "ask" && !picks[pickKey(row.key, f.path)] ? "" : " merge-picked"}`}>
                  <StrictResult field={f} picked={picks[pickKey(row.key, f.path)]} onPick={(s) => onPick(f.path, s)} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {contested.length < fields.length && (
        <button className="link small-text" onClick={() => setAll(!all)}>
          {all ? t("Show only the fields that differ") : tn(fields.length - contested.length, "Also show the one field that is the same or set on one side only", "Also show the {n} fields that are the same or set on one side only")}
        </button>
      )}
    </div>
  );
}

/** One setting: its status, the choice and its fields side by side. */
function MergeRow({ row, choice, onChoice, schema, strict, picks, onPick }: { row: StrictRow; choice: Choice; onChoice: (c: Choice) => void; schema?: SettingType["schema"]; strict?: StrictField[]; picks: Picks; onPick: (path: string, s: Side) => void }) {
  const asks = choice === "strict" ? (strict ?? []).filter((f) => f.from === "ask" && !picks[pickKey(row.key, f.path)]).length : 0;
  const [open, setOpen] = useState(row.status === "different");
  const I = STATUS_ICON[row.status];
  const changed = row.fields.filter((f) => !f.same);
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
            {row.rightId && ` + ${row.rightId}`}
          </span>
        </div>
        <span className={`merge-status merge-status-${row.status}`}>
          <I size={14} aria-hidden="true" /> {statusLabel(row.status)}
          {row.status === "different" && (asks ? <> · {tn(asks, "one value to choose", "{n} values to choose")}</> : choice !== "strict" && <> · {tn(changed.length, "{n} field", "{n} fields")}</>)}
        </span>
        <ChoiceSwitch row={row} value={choice} strict={!!strict} onChange={onChoice} />
      </div>
      {open && (choice === "strict" && strict ? <StrictFields row={row} fields={strict} picks={picks} onPick={onPick} schema={schema} /> : <FieldTable row={row} choice={choice} schema={schema} />)}
    </div>
  );
}

/** Both sides' fields, the chosen side marked. */
function FieldTable({ row, choice, schema }: { row: DiffRow; choice: Choice; schema?: SettingType["schema"] }) {
  const [all, setAll] = useState(false);
  const changed = row.fields.filter((f) => !f.same);
  const fields = all || row.status !== "different" ? row.fields : changed;
  const LIMIT = 200;
  return (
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
  );
}

const PRESETS: { p: Preset; label: () => string; hint: () => string }[] = [
  { p: "strict", label: () => t("Everything, stricter wins"), hint: () => t("Every setting from both sides; where both have it, the stricter of each value, also when the setting IDs differ.") },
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

  const [choices, setChoices] = useState<Record<string, Choice>>({});
  const [preset, setPreset] = useState<Preset>("union_left");
  const [picks, setPicks] = useState<Picks>({});
  const isStrict = preset === "strict" && !!types;
  const rows = useMemo<StrictRow[]>(
    () => (!l || !r ? [] : isStrict ? strictRows(l.settings, r.settings, (x) => types?.items.find((i) => i.type === x)?.schema) : diffSettings(l.settings, r.settings)),
    [l, r, isStrict, types],
  );
  const checks = useMemo(() => checksOf(l?.settings ?? [], r?.settings ?? []), [l, r]);
  const [showSame, setShowSame] = useKeptFlag("compare.same");
  useEffect(() => {
    setChoices(defaultChoices(rows, preset));
    setPicks({});
  }, [rows]); // eslint-disable-line react-hooks/exhaustive-deps

  const setRoute = (a: SourceRef | null, b: SourceRef | null) => go(`policy-merge/${formatRef(a)}/${formatRef(b)}`);
  const strict = useMemo(
    () => new Map(isStrict ? rows.filter((x) => x.status === "different").map((x) => [x.key, strictMerge(x, schemaFor(x.type), checks, picks)]) : []),
    [rows, isStrict, checks, picks], // eslint-disable-line react-hooks/exhaustive-deps
  );
  const plain = mergeSettings(rows, choices, (x) => strict.get(x.key)?.setting ?? x.left!);
  const merged = isStrict ? uniqueIds(plain) : plain;
  const open = rows.filter((x) => choices[x.key] === "strict").flatMap((x) => (strict.get(x.key)?.fields ?? []).filter((f) => f.from === "ask" && !picks[pickKey(x.key, f.path)])).length;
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
          {t("Pick two policies, policy versions or templates. Settings are matched by type and setting ID. For each one that differs, take the left value, the right value or leave it out, then save the result as a new policy or as the next version of an existing one.")} {t("Everything, stricter wins compares value by value and also matches settings whose IDs differ.")}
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
            {open > 0 && <Note>{tn(open, "For one value neither side is clearly stricter. The left one is used until you choose.", "For {n} values neither side is clearly stricter. The left ones are used until you choose.")}</Note>}
            {rows.length === 0 && <Empty icon={SquareDashed}>{t("Neither side has any settings.")}</Empty>}
            {rows.length > 0 && shown.length === 0 && <Note tone="ok">{t("Both sides have the same settings.")}</Note>}
            {shown.map((row) => (
              <MergeRow key={row.key} row={row} schema={schemaFor(row.type)} choice={effectiveChoice(row, choices[row.key])} onChoice={(c) => setChoices({ ...choices, [row.key]: c })} strict={strict.get(row.key)?.fields} picks={picks} onPick={(path, s) => setPicks({ ...picks, [pickKey(row.key, path)]: s })} />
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
  const platforms = platformsOf(merged, schemaFor);

  const save = async () => {
    setBusy(true);
    setMsg(null);
    try {
      let id = target;
      if (mode === "new") {
        const p = await api.post<Policy>("/policies", { name, description: description || undefined });
        id = p.id;
      }
      if (!(await publishWithConfirm(id, merged))) return;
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
