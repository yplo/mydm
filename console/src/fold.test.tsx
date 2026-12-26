// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Sections that open and close (Section with fold in ui.tsx).
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { foldOpen, Section } from "./ui";

describe("a section that folds", () => {
  it("is as the person left it, else open unless it is closed at first and needs nobody", () => {
    expect(foldOpen({ id: "a" }, {})).toBe(true);
    expect(foldOpen({ id: "a", closed: true }, {})).toBe(false);
    expect(foldOpen({ id: "a", closed: true, attention: true }, {})).toBe(true);
    expect(foldOpen({ id: "a", closed: true, attention: true }, { a: false })).toBe(false);
    expect(foldOpen({ id: "a", closed: true }, { a: true })).toBe(true);
  });
  it("keeps what is in it when closed, and shows the summary instead of its buttons", () => {
    const show = (closed: boolean) =>
      renderToString(
        <Section title="Files" actions={<i>act</i>} fold={{ id: "files", closed, summary: "3 files" }}>
          <input />
        </Section>,
      );
    const shut = show(true);
    expect(shut).toContain('aria-expanded="false"');
    expect(shut).toContain("3 files");
    expect(shut).toMatch(/hidden=""[^>]*><input/);
    expect(shut).not.toContain("act</i>");
    const open = show(false);
    expect(open).toContain('aria-expanded="true"');
    expect(open).toContain("act</i>");
    expect(open).not.toContain("3 files");
  });
});
