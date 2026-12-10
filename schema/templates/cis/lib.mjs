// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Shared pieces of the CIS template builder: control definitions and how a control list becomes a
// policy template (template_format 1, the same shape as every file in schema/templates).

/** Reference to a CIS recommendation: `[number, level]` per benchmark target. */
export const ref = (id, level) => [id, level];

/**
 * A control: one CIS recommendation as MyDM tests and (where it can) enforces it.
 *
 * - `id`: stable rule id (a slug; never renumbered when CIS renumbers).
 * - `refs`: `{target: [cisNumber, level]}` for every benchmark the control belongs to.
 * - `check`: the compliance check (`desktop.compliance_profile@1` rule check), or `null` for a
 *   setting that is enforced without a check the agent can run (e.g. per-user policies).
 * - `fix`: `{type, value, setting?}`: the part of a setting that enforces it; `setting` is the
 *   setting id inside the template when one type needs two settings (e.g. machine and user group
 *   policy). Without a fix the control is report-only.
 */
export function control(id, refs, title, check, fix = null, severity = "medium") {
  return { id, refs, title, check, fix, severity };
}

/** Deep merge for setting values: objects merge, arrays append, equal scalars are fine. */
function merge(a, b, path) {
  if (Array.isArray(a) && Array.isArray(b)) return [...a, ...b];
  if (a && b && typeof a === "object" && typeof b === "object") {
    const out = { ...a };
    for (const [k, v] of Object.entries(b)) out[k] = k in out ? merge(out[k], v, `${path}.${k}`) : v;
    return out;
  }
  if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(`conflicting values at ${path}: ${JSON.stringify(a)} vs ${JSON.stringify(b)}`);
  return a;
}

/**
 * Builds one template from a control list.
 *
 * `target` picks the benchmark column of `refs`, `level` the highest CIS level included (Level 2
 * includes Level 1). `settingIds` names the template's setting per type (default `cis`).
 */
export function assemble({ id, name, intro, platform, category = "Security", benchmark, target, level, controls, settingIds = {}, extra = [] }) {
  const rules = [];
  const fixes = new Map(); // "type#id" -> {type, id, value}
  let enforced = 0;
  let reportOnly = 0;
  let enforcedOnly = 0;
  const seen = new Set();
  for (const c of controls) {
    const r = c.refs[target];
    if (!r || r[1] > level) continue;
    if (seen.has(c.id)) throw new Error(`${id}: duplicate control ${c.id}`);
    seen.add(c.id);
    const [cis, lvl] = r;
    if (c.fix) {
      const sid = c.fix.setting ?? settingIds[c.fix.type] ?? "cis";
      const key = `${c.fix.type}#${sid}`;
      const prev = fixes.get(key);
      fixes.set(key, { type: c.fix.type, id: sid, value: prev ? merge(prev.value, c.fix.value, `${id}:${key}`) : c.fix.value });
    }
    if (!c.check) {
      enforcedOnly++;
      continue;
    }
    if (c.fix) enforced++;
    else reportOnly++;
    const rule = {
      id: c.id,
      title: c.title,
      reference: cis,
      level: lvl,
      severity: c.severity,
      check: c.check,
    };
    // A fix that lives in a second setting of the same type (e.g. user-scope group policy) can't
    // be a remediation: remediations are keyed by setting type.
    if (c.fix && !c.fix.setting) rule.remediation = { setting_type: c.fix.type, value: c.fix.value };
    rule.references = [{ framework: "cis", id: cis }];
    rules.push(rule);
  }
  // A type that also works on other platforms (desktop.*) is limited to the template's own, or the
  // policy made from it would be sent to, and shown for, platforms its checks aren't written for.
  const only = (type) => (type.startsWith(`${platform}.`) ? {} : { platforms: [platform] });
  const settings = [...extra];
  for (const f of fixes.values()) settings.push({ type: f.type, id: f.id, ...only(f.type), value: f.value });
  if (rules.length) {
    settings.push({
      type: "desktop.compliance_profile@1",
      id: "cis",
      ...only("desktop.compliance_profile@1"),
      value: {
        mode: "audit",
        check_interval_hours: 24,
        profile: { id, version: 1, name, benchmark, rules },
      },
    });
  }
  const counts = rules.length
    ? ` ${rules.length} recommendations are tested and reported on the Compliance page: ${enforced} enforced by the settings of this policy, ${reportOnly} report-only (no MyDM setting changes them; fix them by hand or with your own tools).` +
      (enforcedOnly ? ` ${enforcedOnly} more are enforced without a test (per-user policies).` : "")
    : "";
  return {
    template_format: 1,
    id,
    name,
    description:
      intro +
      counts +
      ` Based on the ${benchmark.title} ${benchmark.version}, ${benchmark.profile}; rule titles and checks are MyDM's own, each names its CIS recommendation number so you can look it up in your copy of the benchmark. Not produced, certified or endorsed by CIS. Hardening can lock people or services out: assign it to a test group first, and turn rules off with tailoring where your site needs them.`,
    category,
    platforms: [platform],
    settings,
  };
}
