// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { pickKey, togglePick, type Pick } from "./packagePicks";

const a: Pick = {
  feed_id: "f1",
  feed_name: "Chocolatey",
  package_id: "7zip.install",
  name: "7-Zip",
};
const b: Pick = {
  feed_id: "f2",
  feed_name: "Ubuntu",
  package_id: "htop",
  name: "htop",
};

describe("package picks", () => {
  it("adds once, case-insensitively, in the order picked", () => {
    let p = togglePick([], a, true);
    p = togglePick(p, b, true);
    p = togglePick(p, { ...a, package_id: "7ZIP.INSTALL" }, true);
    expect(p.map(pickKey)).toEqual(["f1:7zip.install", "f2:htop"]);
    expect(p[0].package_id).toBe("7zip.install");
  });
  it("removes", () => {
    expect(togglePick([a, b], { ...a, package_id: "7Zip.Install" }, false)).toEqual([b]);
  });
  it("keeps the same package on two feeds apart", () => {
    expect(pickKey(a)).not.toBe(pickKey({ ...a, feed_id: "f2" }));
  });
});
