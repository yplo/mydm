// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Lists English text in the console's sources that isn't wrapped in t()/tn() yet: JSX text, string
// attributes people read (title, placeholder, label, aria-label, alt) and sentence-like string literals.
// Usage: node scripts/i18n-check.mjs [files...]   (default: every source file in src/). Exit code 1 if it
// finds any; `npm test` runs it. A line can opt out with the comment `i18n-ignore` (product names, codes).
import { readFileSync } from "node:fs";
import { parseAst } from "rolldown/parseAst";
import { CODE_CALLS, isCodeToken, shouldSkipLiteral, sourceFiles } from "./i18n-rules.mjs";

const files = process.argv.slice(2).length ? process.argv.slice(2) : sourceFiles();
const ATTRS = new Set(["title", "placeholder", "label", "aria-label", "alt", "subtitle", "caption"]);
const TRANSLATE = new Set(["t", "tn", "tj"]);
let found = 0;

const looksLikeText = (s) => /[A-Za-z]{2}/.test(s) && /^[A-Z]/.test(s.trim()) && !/^[A-Z_]+$/.test(s);

for (const file of files) {
  const src = readFileSync(file, "utf8");
  const lines = src.split("\n");
  const lineOf = (pos) => src.slice(0, pos).split("\n").length;
  const report = (node, what, text) => {
    const n = lineOf(node.start);
    if (lines[n - 1]?.includes("i18n-ignore")) return;
    found++;
    console.log(`${file}:${n}: ${what}: ${JSON.stringify(text.trim().slice(0, 100))}`);
  };
  const ast = parseAst(src, { lang: file.endsWith(".ts") ? "ts" : "tsx" }, file);
  const walk = (node, parent, grand) => {
    if (!node || typeof node.type !== "string") return;
    switch (node.type) {
      case "JSXText":
        if (/[A-Za-z]{2}/.test(node.value) && !isCodeToken(node.value)) report(node, "JSX text", node.value);
        break;
      case "JSXAttribute": {
        const name = node.name?.name;
        if (ATTRS.has(name) && node.value?.type === "Literal" && /[A-Za-z]{2}/.test(node.value.value) && !isCodeToken(node.value.value)) report(node, `attribute ${name}`, node.value.value);
        break;
      }
      case "Literal":
        if (typeof node.value === "string" && looksLikeText(node.value)) {
          const skip = shouldSkipLiteral(parent, node) || isCodeToken(node.value);
          if (!skip) report(node, "string", node.value);
        }
        break;
      case "TemplateLiteral": {
        const callee = parent?.type === "CallExpression" ? parent.callee : null;
        const cname = callee?.type === "Identifier" ? callee.name : callee?.type === "MemberExpression" ? callee.property?.name : null;
        const text = node.quasis.map((q) => q.value.cooked).join("…");
        if (!CODE_CALLS.has(cname) && looksLikeText(text)) report(node, "template", text);
        break;
      }
    }
    for (const key of Object.keys(node)) {
      if (key === "parent") continue;
      const v = node[key];
      if (Array.isArray(v)) v.forEach((c) => c && typeof c === "object" && walk(c, node, parent));
      else if (v && typeof v === "object" && typeof v.type === "string") walk(v, node, parent);
    }
  };
  walk(ast, null, null);
}
if (found) {
  console.log(`${found} untranslated strings`);
  process.exit(1);
}
