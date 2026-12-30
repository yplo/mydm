// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { Copyable } from "./copyField";
import { KeyValues } from "./readable";
// @ts-expect-error plain JS script without types
import { sourceFiles } from "../scripts/i18n-rules.mjs";

const html = renderToStaticMarkup;

describe("copy buttons beside values", () => {
  it("names the button by the field and never repeats a hidden value", () => {
    const h = html(
      <Copyable value="s3cret-value" what="Password">
        ••••
      </Copyable>,
    );
    expect(h).toContain('aria-label="Copy: Password"');
    expect(h).toContain('type="button"');
    expect(h).not.toContain("s3cret-value");
  });

  it("offers nothing to copy where there is no value", () => {
    expect(html(<Copyable value={null} what="Serial number" />)).toBe("—");
    expect(html(<Copyable value="" what="Serial number">none</Copyable>)).toBe("none");
  });

  it("shows the value itself without other content, and stays quiet in lists", () => {
    expect(html(<Copyable value="PF3X" what="Serial number" />)).toMatch(/^<span class="copyable">PF3X<button/);
    expect(html(<Copyable value="PF3X" what="Serial number" quiet />)).toContain('class="copyable quiet"');
    expect(html(<Copyable value="PF3X" what="Serial number" quiet="touch" />)).toContain('class="copyable quiet on-touch"');
  });

  it("is beside identifiers of the inventory only", () => {
    const h = html(<KeyValues value={{ serial: "PF3X", hostname: "pc-anna", model: "T14", memory_bytes: 1024, imeis: ["1", "2"] }} />);
    expect(h.match(/aria-label="Copy: [^"]+"/g)).toEqual([
      'aria-label="Copy: Serial number"',
      'aria-label="Copy: Host name"',
      'aria-label="Copy: IMEI"',
      'aria-label="Copy: IMEI"',
    ]);
  });

  it("is the only way the console writes to the clipboard", () => {
    const direct = sourceFiles().filter((f: string) => !/[\\/]copy\.tsx?$/.test(f) && /clipboard\s*\??\.\s*writeText|navigator\.clipboard/.test(readFileSync(f, "utf8")));
    expect(direct).toEqual([]);
  });
});
