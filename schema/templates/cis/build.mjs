#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Builds the CIS hardening templates (schema/templates/cis-*.json) from the control lists in this
// folder (PLAN.md, "CIS hardening templates").
//
//   node schema/templates/cis/build.mjs           write the templates
//   node schema/templates/cis/build.mjs --check   fail if a written template is out of date (CI)
//
// One definition per control holds both the check (what the compliance profile tests) and the fix
// (the setting value that enforces it), so the enforced settings and the checks can't drift apart.
// Controls without a fix are report-only: the profile tests and reports them, nothing changes them.
//
// The titles are MyDM's own short wording. CIS Benchmark text is copyrighted and is not copied
// here: each rule only names the recommendation number of the benchmark version given in the
// template, so an admin can look it up in their own copy.

import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { windowsTemplates } from "./windows.mjs";
import { linuxTemplates } from "./linux.mjs";
import { freebsdTemplates } from "./freebsd.mjs";
import { androidTemplates } from "./android.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, "..");

const templates = [...windowsTemplates(), ...linuxTemplates(), ...freebsdTemplates(), ...androidTemplates()];

const check = process.argv.includes("--check");
let stale = [];
for (const t of templates) {
  const file = join(out, `${t.id}.json`);
  const text = JSON.stringify(t, null, 2) + "\n";
  if (check) {
    if (!existsSync(file) || readFileSync(file, "utf8").replace(/\r\n/g, "\n") !== text) stale.push(file);
  } else {
    writeFileSync(file, text);
  }
}
if (check && stale.length) {
  console.error(`Out of date (run node schema/templates/cis/build.mjs):\n  ${stale.join("\n  ")}`);
  process.exit(1);
}
if (!check) {
  for (const t of templates) {
    const rules = t.settings.find((s) => s.type.endsWith(".compliance_profile@1"))?.value.profile.rules ?? [];
    console.log(`${t.id}: ${rules.length} rules, ${t.settings.length} settings`);
  }
}
