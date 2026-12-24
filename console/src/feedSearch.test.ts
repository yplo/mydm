// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Tests of feedSearch.tsx: how often a search is looked at, and its line of progress.
import { expect, test } from "vitest";
import { nextLook, searchLine, typingPause, type FeedState } from "./feedSearch";

const feed = (state: FeedState["state"], found?: number): FeedState => ({ feed_id: state, feed_name: state, state, found });

test("a search is looked at soon, then less often", () => {
  expect(nextLook(0)).toBe(250);
  expect(nextLook(1)).toBeGreaterThan(nextLook(0));
  expect(nextLook(50)).toBe(1500);
});

test("a letter or two waits longer, a short name in another script doesn't", () => {
  for (const q of ["z", "zi", " zi "]) expect(typingPause(q, 200)).toBe(1000);
  for (const q of ["", "zip", "微信"]) expect(typingPause(q, 200)).toBe(200);
});

test("the line counts feeds that are over, however they ended", () => {
  const feeds = [feed("done", 3), feed("timed_out"), feed("failed"), feed("searching"), feed("waiting")];
  expect(searchLine(feeds, true)).toBe("Searched 3 of 5 feeds, 3 packages found so far");
  expect(searchLine([feed("done", 1)], false)).toBe("Searched 1 feed, 1 package found");
});
