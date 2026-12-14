// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Tests of pager.tsx: which page numbers show, on wide and narrow screens, and lists without a total.
import { expect, test } from "vitest";
import { renderToString } from "react-dom/server";
import { pageLinks, Pager, type PageLink } from "./pager";

const show = (l: PageLink[]) => l.map((x) => (x === "gap" ? "…" : x.page)).join(" ");
/** What a phone shows: without the pages marked `edge`. */
const narrow = (l: PageLink[]) => show(l.filter((x) => x === "gap" || !x.edge));

test("first, last and the current page with its neighbours", () => {
  expect(show(pageLinks(1, 20))).toBe("1 2 3 … 19 20");
  expect(show(pageLinks(10, 20))).toBe("1 2 … 9 10 11 … 19 20");
  expect(show(pageLinks(20, 20))).toBe("1 2 … 18 19 20");
});

test("short lists show every page, and a gap never hides a single one", () => {
  expect(show(pageLinks(1, 1))).toBe("1");
  expect(show(pageLinks(2, 3))).toBe("1 2 3");
  expect(show(pageLinks(1, 6))).toBe("1 2 3 4 5 6");
  expect(show(pageLinks(5, 20))).toBe("1 2 3 4 5 6 … 19 20");
  for (let count = 1; count <= 30; count++) {
    for (let current = 1; current <= count; current++) {
      const l = pageLinks(current, count);
      expect(l.length).toBeLessThanOrEqual(9);
      const pages = l.filter((x) => x !== "gap").map((x) => x.page);
      expect(pages).toContain(current);
      expect(new Set(pages).size).toBe(pages.length);
      l.forEach((x, i) => {
        if (x !== "gap") return;
        const [a, b] = [l[i - 1], l[i + 1]] as { page: number }[];
        expect(b.page - a.page).toBeGreaterThan(2);
      });
    }
  }
});

test("a phone leaves out the second and the last but one page only beside a gap", () => {
  expect(narrow(pageLinks(1, 20))).toBe("1 2 3 … 20");
  expect(narrow(pageLinks(10, 20))).toBe("1 … 9 10 11 … 20");
  expect(narrow(pageLinks(19, 20))).toBe("1 … 18 19 20");
  expect(narrow(pageLinks(3, 5))).toBe("1 2 3 4 5");
});

test("without a total the pages end in a gap while there are more", () => {
  expect(show(pageLinks(1, 2, true))).toBe("1 2 …");
  const html = renderToString(<Pager offset={60} limit={30} shown={30} hasNext onOffset={() => {}} />);
  expect(html).toContain('aria-current="page"');
  expect(html).toContain("Page 4");
  expect(html).not.toContain(" of ");
});

test("nothing while the list fits on the smallest page", () => {
  expect(renderToString(<Pager offset={0} limit={50} total={25} onOffset={() => {}} onLimit={() => {}} />)).toBe("");
  expect(renderToString(<Pager offset={0} limit={100} total={100} onOffset={() => {}} />)).toBe("");
  expect(renderToString(<Pager offset={0} limit={30} shown={12} onOffset={() => {}} />)).toBe("");
});
