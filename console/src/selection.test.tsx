// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Tests of selection.tsx: ticked rows survive a page change, and the bar says how many are elsewhere.
import { expect, test } from "vitest";
import { renderToString } from "react-dom/server";
import { forgetPicks, pickRows, SelectionBar, useKeptPicks, type Picked } from "./selection";

const row = (id: string) => ({ id });
const key = (r: { id: string }) => r.id;
const none: Picked<{ id: string }> = new Map();

test("rows ticked on one page stay when another page is ticked or unticked", () => {
  const first = pickRows(none, [row("a"), row("b")], key, true);
  const both = pickRows(first, [row("c"), row("d")], key, true);
  expect([...both.values()].map(key)).toEqual(["a", "b", "c", "d"]);
  expect([...pickRows(both, [row("c"), row("d")], key, false).keys()]).toEqual(["a", "b"]);
  expect(first.size).toBe(2);
});

test("the bar counts the selection and what is on other pages", () => {
  const html = (count: number, onPage: number) => renderToString(<SelectionBar count={count} onPage={onPage} onClear={() => {}} />);
  expect(html(12, 3)).toContain("12 selected");
  expect(html(12, 3)).toContain("(9 on other pages)");
  expect(html(3, 3)).not.toContain("other pages");
  expect(html(0, 0)).toBe("");
});

test("a fully ticked page offers every matching row, until they are all ticked", () => {
  const html = (count: number, matching?: number) => renderToString(<SelectionBar count={count} onPage={25} onClear={() => {}} matching={matching} onAll={() => {}} />);
  expect(html(25, 340)).toContain("Select all 340 matching");
  expect(html(340, 340)).not.toContain("matching");
  expect(html(25)).not.toContain("matching");
});

test("a list's ticks are kept while its page is closed, until they are forgotten", () => {
  let pick: ReturnType<typeof useKeptPicks<{ id: string }>>;
  const List = ({ name, add }: { name: string; add?: string }) => {
    pick = useKeptPicks(name);
    if (add && !pick[0].has(add)) pick[1]((before) => pickRows(before, [row(add)], key, true));
    return <>{[...pick[0].keys()].join()}</>;
  };
  expect(renderToString(<List name="apps" add="a" />)).toBe("a");
  expect(renderToString(<List name="apps" />)).toBe("a");
  expect(renderToString(<List name="other" />)).toBe("");
  forgetPicks();
  expect(renderToString(<List name="apps" />)).toBe("");
});
