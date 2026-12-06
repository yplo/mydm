// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

// A merge once dropped the closing brace of an @media block, so every rule after it (network boot,
// server sizing) applied only to narrow windows. CSS nesting makes that valid CSS, so the build
// doesn't catch it: check the braces here.
describe("style.css", () => {
  it("closes every block at the top level", () => {
    const css = readFileSync(new URL("./style.css", import.meta.url), "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g, "");
    let depth = 0;
    let line = 1;
    let mediaOpenedAt = 0;
    for (const ch of css) {
      if (ch === "\n") line++;
      if (ch === "{") depth++;
      if (ch === "}") depth--;
      expect(depth, `unbalanced "}" near line ${line}`).toBeGreaterThanOrEqual(0);
      if (depth === 0) mediaOpenedAt = 0;
      else if (depth === 1 && !mediaOpenedAt) mediaOpenedAt = line;
    }
    expect(depth, `a block opened near line ${mediaOpenedAt} is never closed`).toBe(0);
  });

  it("nests no plain rule inside another (the console's CSS doesn't use nesting)", () => {
    const css = readFileSync(new URL("./style.css", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
    // Inside a plain rule (not an at-rule), a nested "{" means a brace went missing.
    const stack: boolean[] = [];
    let selector = "";
    for (const ch of css) {
      if (ch === "{") {
        const at = selector.trim().startsWith("@");
        if (stack.length && !stack[stack.length - 1]) throw new Error(`rule nested inside a rule: ${selector.trim().slice(0, 60)}`);
        stack.push(at);
        selector = "";
      } else if (ch === "}") {
        stack.pop();
        selector = "";
      } else if (ch === ";") selector = "";
      else selector += ch;
    }
    expect(stack.length).toBe(0);
  });
});
