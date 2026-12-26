// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { readFileSync } from "node:fs";
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { inline, noteHref, noteItems, NoteList } from "./noteText";

const html = (md: string) => renderToString(<NoteList items={noteItems(md)} />).replaceAll("<!-- -->", "");
const line = (md: string) => renderToString(<>{inline(md)}</>).replaceAll("<!-- -->", "");

describe("upgrade notes", () => {
  it("nest their lists and join continued lines", () => {
    expect(noteItems("- **A** one\n  - b\n    - c\n  - d\n    goes on\n")).toEqual([
      { text: "**A** one", items: [{ text: "b", items: [{ text: "c", items: [] }] }, { text: "d goes on", items: [] }] },
    ]);
  });

  it("show bold, emphasis, code and links", () => {
    expect(line("**Set `a*b` now** and *by hand* `x_y`")).toBe("<strong>Set <code>a*b</code> now</strong> and <em>by hand</em> <code>x_y</code>");
    expect(line("**A → B** ([guide](WEB-ADMIN.md#apps)).")).toBe(
      '<strong>A → B</strong> (<a href="https://github.com/yplo/mydm/blob/main/docs/WEB-ADMIN.md#apps" target="_blank" rel="noreferrer">guide</a>).',
    );
    expect(line("2 * 3 * 4")).toBe("2 * 3 * 4");
  });

  it("never let HTML or a script address through", () => {
    expect(html("- a <img src=x onerror=alert(1)> <group> **<b>x</b>**")).not.toMatch(/<(img|group|b)\b/);
    expect(noteHref("javascript:alert(1)")).toBeNull();
    expect(noteHref("//evil.example/x")).toBeNull();
    expect(line("[x](javascript:void)")).toBe("<span>x</span>");
  });

  it("leave no Markdown behind in docs/UPGRADING.md", () => {
    const md = readFileSync("../docs/UPGRADING.md", "utf8");
    const notes = md.slice(md.indexOf("<!-- toc:end -->")).split("\n").filter((l) => /^ *- /.test(l)).join("\n");
    const text = html(notes).replace(/<code>.*?<\/code>/g, "").replace(/<[^>]+>/g, "");
    expect(text).not.toMatch(/\*\*|`|\]\(/);
  });
});
