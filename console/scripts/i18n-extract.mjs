// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Collects every translatable string from the console's sources: the first literal argument of t() and
// tj(), and both literal arguments of tn(n, one, other). Used by i18n.test.ts (every key must be in
// every catalog) and, with --write, to add missing keys to src/locales/*.json as "" for a translator and
// drop keys no source uses any more. A plural key holds the target language's forms as an array.
// Usage: node scripts/i18n-extract.mjs [--write]
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { parseAst } from "rolldown/parseAst";
import { sourceFiles } from "./i18n-rules.mjs";

/** Map of key -> { plural: boolean, other?: string, where: "file:line" }. */
export function extractKeys(files = sourceFiles()) {
  const keys = new Map();
  for (const file of files) {
    const src = readFileSync(file, "utf8");
    const lineOf = (pos) => src.slice(0, pos).split("\n").length;
    const ast = parseAst(src, { lang: file.endsWith(".ts") ? "ts" : "tsx" }, file);
    const str = (n) => (n?.type === "Literal" && typeof n.value === "string" ? n.value : null);
    const walk = (node) => {
      if (!node || typeof node.type !== "string") return;
      if (node.type === "CallExpression" && node.callee?.type === "Identifier") {
        const name = node.callee.name;
        const where = `${file}:${lineOf(node.start)}`;
        if (name === "t" || name === "tj") {
          const k = str(node.arguments[0]);
          if (k !== null && !keys.has(k)) keys.set(k, { plural: false, where });
        } else if (name === "tn") {
          const one = str(node.arguments[1]);
          const other = str(node.arguments[2]);
          if (one !== null) keys.set(one, { plural: true, other, where });
        }
      }
      for (const key of Object.keys(node)) {
        const v = node[key];
        if (Array.isArray(v)) v.forEach((c) => c && typeof c === "object" && walk(c));
        else if (v && typeof v === "object" && typeof v.type === "string") walk(v);
      }
    };
    walk(ast);
  }
  return keys;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const keys = extractKeys();
  const write = process.argv.includes("--write");
  const dir = join("src", "locales");
  for (const f of readdirSync(dir).filter((f) => f.endsWith(".json"))) {
    const path = join(dir, f);
    const cat = JSON.parse(readFileSync(path, "utf8"));
    const out = {};
    let missing = 0;
    // English variants (en-GB, en-SG) are overlays: only the strings that differ, nothing added.
    const overlay = /^en-/.test(f);
    const forms = new Intl.PluralRules(f.replace(/\.json$/, "")).resolvedOptions().pluralCategories.length;
    for (const [k, info] of [...keys].sort((a, b) => a[0].localeCompare(b[0], "en"))) {
      if (overlay && !(k in cat)) continue;
      const have = cat[k];
      const ok = info.plural ? Array.isArray(have) && have.every((x) => x) : typeof have === "string" && have;
      if (!ok && !overlay) missing++;
      out[k] = have ?? (info.plural ? Array(forms).fill("") : "");
    }
    const unused = Object.keys(cat).filter((k) => !keys.has(k)).length;
    console.log(`${f}: ${keys.size} keys, ${missing} missing, ${unused} unused`);
    if (write) writeFileSync(path, JSON.stringify(out, null, 2) + "\n");
  }
}
