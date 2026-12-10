// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Tests of narrow.tsx: how a table row's cells show as a card.
import { expect, test } from "vitest";
import { cellRoles } from "./narrow";

const heads = ["", "Device", "Group", "Checks", ""].map((text) => ({ text, span: 1 }));
const text = { span: 1, text: true, blank: false };
const control = { span: 1, text: false, blank: false };
const empty = { span: 1, text: false, blank: true };

test("the tick box leads, the first text names the card, values carry their column, empty cells go", () => {
  expect(cellRoles(heads, [control, text, text, empty, control])).toEqual([
    { role: "lead", label: "" },
    { role: "title", label: "" },
    { role: "value", label: "Group" },
    { role: "blank", label: "" },
    { role: "value", label: "" },
  ]);
});

test("a cell over several columns has no name and the ones after it keep theirs", () => {
  const r = cellRoles(heads, [text, { ...text, span: 2 }, text]);
  expect(r.map((x) => x.label)).toEqual(["", "", "Checks"]);
});

test("a heading over several columns names each of them", () => {
  const r = cellRoles([{ text: "Name", span: 1 }, { text: "Size", span: 2 }], [text, text, text]);
  expect(r.map((x) => x.label)).toEqual(["", "Size", "Size"]);
});
