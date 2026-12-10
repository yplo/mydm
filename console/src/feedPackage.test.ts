// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Tests of feedPackage.tsx: the feed's name shows, never its ID.
import { expect, test } from "vitest";
import { feedPackage, packageText } from "./feedPackage";

const ID = "01a24dbb-a23f-77a9-97d5-ec0f6dbf7e85";
const sources = [
  { feed_id: "01a24dbb-0000-77a9-97d5-ec0f6dbf7e85", feed_name: "Chocolatey", package_id: "7zip.install" },
  { feed_id: ID, feed_name: "winget community", package_id: "7zip.7zip" },
];

test("an app tracked from a feed shows its package and that feed's name", () => {
  const a = { identifier: `feed:${ID}:7zip.7zip`, sources };
  expect(feedPackage(a)).toEqual({ pkg: "7zip.7zip", feed: "winget community" });
  expect(packageText(a)).toBe("7zip.7zip winget community");
});

test("a feed that is no longer tracked leaves the package, not the ID", () => {
  const a = { identifier: `feed:${ID}:a:b`, sources: [] };
  expect(feedPackage(a)).toEqual({ pkg: "a:b", feed: null });
  expect(packageText(a)).not.toContain(ID);
});

test("other identifiers stay as they are", () => {
  expect(feedPackage({ identifier: "org.example.app" })).toEqual({ pkg: "org.example.app" });
});
