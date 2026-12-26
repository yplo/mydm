// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Apps → Catalog: many policies or long names must not push an app's buttons out of the table.
import { readFileSync } from "node:fs";
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { PolicyLinks } from "./apps";

const list = ["Apps: Office (open source) (Windows devices)", "Apps: Development tools", "Apps: Everyday tools", "Kiosks"].map((name, i) => ({ id: String(i), name, version: 1 }));
const html = (most?: number) => renderToString(<PolicyLinks list={list} go={() => {}} most={most} />).replaceAll("<!-- -->", "");

describe("the policies of an app", () => {
  it("show the first ones in the catalog and count the rest, which the tooltip names", () => {
    const h = html(2);
    expect(h.match(/class="chip"/g)).toHaveLength(2);
    expect(h).toContain('title="Apps: Office (open source) (Windows devices)"');
    expect(h).toContain('title="Apps: Everyday tools\nKiosks">2 more<');
  });

  it("are all shown on the app's page, and where they fit", () => {
    expect(html().match(/class="chip"/g)).toHaveLength(4);
    expect(html(4)).not.toContain("more<");
  });

  it("leave the buttons in view when the table scrolls sideways", () => {
    const css = readFileSync("src/style.css", "utf8");
    const wide = css.slice(css.indexOf(".app-catalog .chip-text"));
    expect(wide).toMatch(/\.app-catalog :is\(th, td\):last-child:not\(\[colspan\]\) \{\s*position: sticky;\s*right: 0;/);
    expect(wide).toMatch(/-webkit-line-clamp: \d/);
  });
});
