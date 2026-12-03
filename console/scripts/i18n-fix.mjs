// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Wraps the English text i18n-check.mjs finds in t(): JSX text -> {t("…")}, attributes -> attr={t("…")},
// string literals -> t("…"), template literals -> t("… {name} …", { name: expr }).
// Usage: node scripts/i18n-fix.mjs [files...]   (default: every source file in src/). Rewrites files in
// place; review the diff afterwards: a sentence split by inline elements comes out in pieces, so join it
// with tj("… {link} …", { link: <a …/> }) by hand.
import { readFileSync, writeFileSync } from "node:fs";
import { parseAst } from "rolldown/parseAst";
import { isCodeToken, shouldSkipLiteral, sourceFiles } from "./i18n-rules.mjs";

const files = process.argv.slice(2).length ? process.argv.slice(2) : sourceFiles();
const ATTRS = new Set(["title", "placeholder", "label", "aria-label", "alt", "subtitle", "caption"]);
const looksLikeText = (s) => /[A-Za-z]{2}/.test(s) && /^[A-Z]/.test(s.trim()) && !/^[A-Z_]+$/.test(s);
const q = (s) => JSON.stringify(s);

for (const file of files) {
  const src = readFileSync(file, "utf8");
  const lines = src.split("\n");
  const lineOf = (pos) => src.slice(0, pos).split("\n").length;
  const ignored = (node) => lines[lineOf(node.start) - 1]?.includes("i18n-ignore");
  const edits = [];
  const ast = parseAst(src, { lang: file.endsWith(".ts") ? "ts" : "tsx" }, file);
  const walk = (node, parent) => {
    if (!node || typeof node.type !== "string") return;
    let descend = true;
    switch (node.type) {
      case "JSXText": {
        const raw = src.slice(node.start, node.end);
        const m = raw.match(/^(\s*)([\s\S]*?)(\s*)$/);
        const text = m[2].replace(/\s*\n\s*/g, " ");
        if (/[A-Za-z]{2}/.test(text) && !isCodeToken(text) && !ignored(node)) edits.push([node.start, node.end, `${m[1]}{t(${q(text)})}${m[3]}`]);
        break;
      }
      case "JSXAttribute": {
        const name = node.name?.name;
        const v = node.value;
        if (ATTRS.has(name) && v?.type === "Literal" && /[A-Za-z]{2}/.test(v.value) && !isCodeToken(v.value) && !ignored(node)) edits.push([v.start, v.end, `{t(${q(v.value)})}`]);
        if (v?.type === "Literal") descend = false;
        break;
      }
      case "Literal":
        if (typeof node.value === "string" && looksLikeText(node.value) && !shouldSkipLiteral(parent, node) && !isCodeToken(node.value) && !ignored(node)) edits.push([node.start, node.end, `t(${q(node.value)})`]);
        break;
      case "TemplateLiteral": {
        if (shouldSkipLiteral(parent, true) || ignored(node)) break;
        const text = node.quasis.map((x) => x.value.cooked).join("…");
        if (!looksLikeText(text)) break;
        const used = new Set();
        const names = node.expressions.map((e, i) => {
          let n = e.type === "Identifier" ? e.name : e.type === "MemberExpression" && e.property?.type === "Identifier" ? e.property.name : `v${i + 1}`;
          while (used.has(n)) n += "2";
          used.add(n);
          return n;
        });
        let s = "";
        node.quasis.forEach((x, i) => {
          s += x.value.cooked;
          if (i < names.length) s += `{${names[i]}}`;
        });
        const vars = node.expressions.map((e, i) => (e.type === "Identifier" && e.name === names[i] ? names[i] : `${names[i]}: ${src.slice(e.start, e.end)}`));
        edits.push([node.start, node.end, `t(${q(s)}, { ${vars.join(", ")} })`]);
        descend = false;
        break;
      }
    }
    if (!descend) return;
    for (const key of Object.keys(node)) {
      const v = node[key];
      if (Array.isArray(v)) v.forEach((c) => c && typeof c === "object" && walk(c, node));
      else if (v && typeof v === "object" && typeof v.type === "string") walk(v, node);
    }
  };
  walk(ast, null);
  edits.sort((a, b) => b[0] - a[0]);
  let out = src;
  for (const [s, e, r] of edits) out = out.slice(0, s) + r + out.slice(e);
  // A file wrapped for the first time gets the import after its last import line.
  if (edits.length && !/from "\.\/i18n"/.test(out)) {
    const imports = [...out.matchAll(/^import .*;$/gm)];
    const at = imports.length ? imports[imports.length - 1].index + imports[imports.length - 1][0].length + 1 : 0;
    out = out.slice(0, at) + 'import { t } from "./i18n";\n' + out.slice(at);
  }
  if (edits.length) {
    writeFileSync(file, out);
    console.log(`${file}: ${edits.length} wrapped`);
  }
}
