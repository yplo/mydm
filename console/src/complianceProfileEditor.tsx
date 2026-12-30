// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The compliance profile editor (x-editor "compliance_profile" on desktop.compliance_profile@1's and android.compliance_profile@1's
// `profile`): the profile's rules as a searchable, filterable table where an admin turns a rule off
// or changes its expected value, each with a reason (tailoring). Rules come from a template or an
// import; the JSON stays one click away for anything else.

import { useState } from "react";
import { FileUp, RotateCcw, ShieldCheck } from "lucide-react";
import {
  asProfile,
  describeCheck,
  effectiveExpect,
  expectText,
  filterRules,
  frameworks,
  isEnabled,
  retypedExpect,
  setTailoring,
  tailoringOf,
  tailoringProblems,
  TAILORABLE,
  type Expect,
  type Profile,
  type Rule,
  type RuleFilter,
} from "./complianceProfile";
import { Paged } from "./readable";
import { Note } from "./ui";
import { t, tn } from "./i18n";
import { useKeptFilters } from "./place";

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

const SEVERITIES = ["high", "medium", "low", "info"];

function RuleRow({ p, r, onChange }: { p: Profile; r: Rule; onChange: (p: Profile) => void }) {
  const tl = tailoringOf(p, r.id);
  const on = isEnabled(p, r.id);
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState(expectText(effectiveExpect(p, r)));
  const [reason, setReason] = useState(tl?.reason ?? "");
  const own = r.check.expect as Expect | undefined;
  const canChange = TAILORABLE.includes(r.check.type) && own && typeof own === "object" && "op" in own;
  const save = () => {
    const e = retypedExpect(own, value);
    onChange(setTailoring(p, r.id, { expect: e ?? undefined, reason: reason.trim() }));
    setEditing(false);
  };
  return (
    <>
      <tr className={on ? "" : "muted"}>
        <td>
          <input
            type="checkbox"
            checked={on}
            aria-label={t("Rule on")}
            onChange={(e) => {
              if (e.target.checked) onChange(setTailoring(p, r.id, { enabled: true }));
              else {
                const why = window.prompt(t("Why is {rule} turned off? The reason is kept with the profile.", { rule: r.title }), tl?.reason ?? "");
                if (why && why.trim()) onChange(setTailoring(p, r.id, { enabled: false, reason: why.trim() }));
              }
            }}
          />
        </td>
        <td>
          <div>{r.title}</div>
          <div className="small-text muted mono">
            {r.id}
            {r.reference ? ` · ${r.reference}` : ""}
            {r.level ? ` · L${r.level}` : ""}
          </div>
          {tl?.reason && <div className="small-text">{t("Deviation: {reason}", { reason: tl.reason })}</div>}
        </td>
        <td>{r.severity ?? "medium"}</td>
        <td className="small-text mono">
          {describeCheck(tl?.expect ? { ...r.check, expect: tl.expect } : r.check)}
          {tl?.expect && <div className="muted">{t("Benchmark: {check}", { check: describeCheck(r.check) })}</div>}
        </td>
        <td>
          {canChange && (
            <button
              onClick={() => {
                setValue(expectText(effectiveExpect(p, r)));
                setReason(tl?.reason ?? "");
                setEditing(!editing);
              }}
            >
              {t("Change value")}
            </button>
          )}
          {tl && (
            <button title={t("Back to the benchmark")} onClick={() => onChange(setTailoring(p, r.id, null))}>
              <RotateCcw size={14} aria-hidden="true" />
            </button>
          )}
        </td>
      </tr>
      {editing && (
        <tr>
          <td />
          <td colSpan={4}>
            <div className="row">
              <label className="field">
                <span className="label">{t("Expected value")}</span>
                <input value={value} onChange={(e) => setValue(e.target.value)} />
              </label>
              <label className="field">
                <span className="label">{t("Reason")}</span>
                <input value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} />
              </label>
              <button className="primary" disabled={!reason.trim() || !retypedExpect(own, value)} onClick={save}>
                {t("Save")}
              </button>
              <button onClick={() => setEditing(false)}>{t("Cancel")}</button>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

/** x-editor "compliance_profile": the profile's rules with tailoring; JSON on request. */
export function ComplianceProfileEditor({ value, onChange }: { value: Json | undefined; onChange: (v: Json | undefined) => void }) {
  const p = asProfile(value);
  const [json, setJson] = useState(!p);
  const [filter, setFilter] = useKeptFilters<RuleFilter & Record<string, string>>("profileRules", { q: "", severity: "", framework: "", state: "" });
  const set = (np: Profile) => onChange(np as unknown as Json);
  const load = async (f?: File) => {
    if (!f) return;
    try {
      const v = JSON.parse(await f.text());
      // A whole setting value or just its profile.
      const prof = asProfile(v) ?? asProfile(v?.profile);
      if (prof) {
        onChange(prof as unknown as Json);
        setJson(false);
      } else window.alert(t("The file has no compliance profile (a JSON object with rules)."));
    } catch {
      window.alert(t("The file isn't JSON."));
    }
  };
  if (json || !p)
    return (
      <div className="field">
        <span className="label">{t("Profile")} {t("(JSON)")}</span>
        <textarea
          rows={12}
          defaultValue={value === undefined ? "" : JSON.stringify(value, null, 2)}
          onBlur={(e) => {
            if (e.target.value.trim() === "") return onChange(undefined);
            try {
              onChange(JSON.parse(e.target.value));
              e.target.classList.remove("bad");
            } catch {
              e.target.classList.add("bad");
            }
          }}
        />
        <div className="row">
          {asProfile(value) && <button onClick={() => setJson(false)}>{t("Show the rules")}</button>}
          <label className="button">
            <FileUp size={16} aria-hidden="true" /> {t("Load from a file")}
            <input type="file" accept=".json,application/json" hidden onChange={(e) => load(e.target.files?.[0])} />
          </label>
        </div>
      </div>
    );
  const rules = filterRules(p, filter);
  const off = p.rules.filter((r) => !isEnabled(p, r.id)).length;
  const changed = (p.tailoring ?? []).length;
  const problems = tailoringProblems(p);
  return (
    <fieldset className="profile-editor">
      <legend>
        <ShieldCheck size={16} aria-hidden="true" /> {p.name}
      </legend>
      <p className="hint">
        {tn(p.rules.length, "{n} rule", "{n} rules")} · {t("profile {id} version {version}", { id: p.id, version: p.version })}
        {changed > 0 && <> · {tn(changed, "{n} deviation from the benchmark", "{n} deviations from the benchmark")}</>}
        {off > 0 && <> · {tn(off, "{n} rule turned off", "{n} rules turned off")}</>}
      </p>
      {problems.length > 0 && <Note tone="bad">{t("Every deviation needs a reason, and only rules of this profile can be changed: {rules}", { rules: problems.join(", ") })}</Note>}
      <div className="row filters">
        <input className="search" placeholder={t("Search rules, checks and references")} value={filter.q} onChange={(e) => setFilter({ ...filter, q: e.target.value })} />
        <select value={filter.severity} onChange={(e) => setFilter({ ...filter, severity: e.target.value })} aria-label={t("Severity")}>
          <option value="">{t("Any severity")}</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        {frameworks(p).length > 0 && (
          <select value={filter.framework} onChange={(e) => setFilter({ ...filter, framework: e.target.value })} aria-label={t("Framework")}>
            <option value="">{t("Any framework")}</option>
            {frameworks(p).map(([f, n]) => (
              <option key={f} value={f}>
                {f} ({n})
              </option>
            ))}
          </select>
        )}
        <select value={filter.state} onChange={(e) => setFilter({ ...filter, state: e.target.value as RuleFilter["state"] })} aria-label={t("State")}>
          <option value="">{t("All rules")}</option>
          <option value="on">{t("Turned on")}</option>
          <option value="off">{t("Turned off")}</option>
          <option value="changed">{t("Changed from the benchmark")}</option>
        </select>
      </div>
      <Paged rows={rules} list="complianceProfileRules">
        {(page) => (
          <table>
            <thead>
              <tr>
                <th>{t("On")}</th>
                <th>{t("Rule")}</th>
                <th>{t("Severity")}</th>
                <th>{t("Check")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {page.map((r) => (
                <RuleRow key={r.id} p={p} r={r} onChange={set} />
              ))}
            </tbody>
          </table>
        )}
      </Paged>
      {rules.length === 0 && <p className="muted">{t("No rule matches.")}</p>}
      <div className="row">
        <button onClick={() => setJson(true)}>{t("Edit as JSON")}</button>
        <label className="button">
          <FileUp size={16} aria-hidden="true" /> {t("Load from a file")}
          <input type="file" accept=".json,application/json" hidden onChange={(e) => load(e.target.files?.[0])} />
        </label>
      </div>
    </fieldset>
  );
}
