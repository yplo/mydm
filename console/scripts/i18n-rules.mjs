// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Shared rules for i18n-check.mjs and i18n-fix.mjs: which files to scan, what counts as code rather than text.
import { readdirSync } from "node:fs";
import { join } from "node:path";

/** Every console source file people's text can be in (not tests, not the translation module itself). */
export function sourceFiles() {
  return readdirSync("src")
    .filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f) && f !== "i18n.ts")
    .map((f) => join("src", f));
}

// Calls whose string arguments are code, not text.
export const CODE_CALLS = new Set(["get", "post", "put", "patch", "del", "upload", "split", "join", "startsWith", "endsWith", "includes", "replace", "getItem", "setItem", "removeItem", "querySelector", "getElementById", "createElement", "addEventListener", "removeEventListener", "matchMedia", "useLoad", "encodeURIComponent", "fetch", "setAttribute", "toLocaleString", "slice", "indexOf", "test", "match", "has", "set", "find", "filter", "some", "t", "tn", "tj"]);

// Product names, setting types, file names, commands and identifiers stay as they are.
const KEEP = new Set(["MyDM", "Android", "Windows", "Linux", "kid", "aarch64", "x86_64", "SHA-256"]);
export function isCodeToken(s) {
  const v = s.trim();
  if (KEEP.has(v)) return true;
  if (/^[\w.]+@\d+$/.test(v)) return true; // setting type
  if (/^\.?[\w-]*[./][\w./-]*$/.test(v) && !/\s/.test(v)) return true; // file, path, extension
  if (/^mdm-[\w-]+( [\w-]+)*$/.test(v)) return true; // our command-line tools
  if (/^(GET|POST|PUT|PATCH|DELETE) \/\S+$/.test(v)) return true; // API call
  return false;
}

function calleeName(parent) {
  const callee = parent?.type === "CallExpression" || parent?.type === "NewExpression" ? parent.callee : null;
  return callee?.type === "Identifier" ? callee.name : callee?.type === "MemberExpression" ? callee.property?.name : null;
}

/** True when a string or template literal under `parent` is code, not text. */
export function shouldSkipLiteral(parent, node) {
  if (node && parent?.type === "Property" && parent.key === node) return true; // object key such as a header name
  const c = calleeName(parent);
  if (c && CODE_CALLS.has(c)) return true;
  if (c === "Error" && parent?.type === "NewExpression") return false;
  return ["ImportDeclaration", "TSLiteralType", "JSXAttribute", "ExportNamedDeclaration", "ExportAllDeclaration"].includes(parent?.type);
}
