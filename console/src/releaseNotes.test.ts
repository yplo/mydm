// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { isValidElement, type ReactNode } from "react";
import { describe, expect, it } from "vitest";
import { linked, told } from "./releaseNotes";

const shown = (parts: ReactNode[]) => parts.map((p) => (isValidElement<{ href: string }>(p) ? [p.props.href] : p)).filter((p) => p !== "");

describe("linked", () => {
  it("makes web addresses links, without the punctuation around them", () => {
    expect(shown(linked("Fixes (see https://example.org/a?b=1). More: https://example.org/c, too"))).toEqual(["Fixes (see ", ["https://example.org/a?b=1"], "). More: ", ["https://example.org/c"], ", too"]);
  });
  it("leaves everything else as text", () => {
    expect(shown(linked("<b>x</b> javascript:alert(1) ftp://example.org"))).toEqual(["<b>x</b> javascript:alert(1) ftp://example.org"]);
  });
});

describe("told", () => {
  it("counts notes and links, not versions alone", () => {
    expect(told([{ version: "1" }])).toBe(false);
    expect(told([{ version: "2" }, { version: "1", url: "https://example.org" }])).toBe(true);
  });
});
