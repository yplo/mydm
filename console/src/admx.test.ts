// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { buildTree, decodeTemplate, groupTemplates, pathTo } from "./admx";

describe("admx import helpers", () => {
  it("pairs each .admx with its .adml per chosen language", () => {
    const files = [
      { path: "PolicyDefinitions/Camera.admx", name: "Camera.admx" },
      { path: "PolicyDefinitions/en-US/Camera.adml", name: "Camera.adml" },
      { path: "PolicyDefinitions/de-DE/Camera.adml", name: "Camera.adml" },
      { path: "PolicyDefinitions/readme.txt", name: "readme.txt" },
      { path: "PolicyDefinitions/en-US/Orphan.adml", name: "Orphan.adml" },
    ];
    const g = groupTemplates(files, ["en-us"]);
    expect(g.get("camera")).toEqual({ admx: 0, adml: { "en-US": 1 } });
    expect(g.get("orphan")?.admx).toBeUndefined();
    expect(g.has("readme.txt")).toBe(false);
  });

  it("decodes UTF-8 and UTF-16 template files", () => {
    const text = '<?xml version="1.0"?><a>é</a>';
    expect(decodeTemplate(new TextEncoder().encode(text))).toBe(text);
    const u16 = new Uint8Array(2 + text.length * 2);
    u16.set([0xff, 0xfe]);
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      u16[2 + i * 2] = c & 0xff;
      u16[3 + i * 2] = c >> 8;
    }
    expect(decodeTemplate(u16)).toBe(text);
  });
});

describe("admx folder tree", () => {
  const cats = [
    { id: "windows:WindowsComponents", title: "Windows Components", machine: 0, user: 0 },
    { id: "Camera:L_Camera", title: "Camera", parent: "windows:windowscomponents", machine: 2, user: 0 },
    { id: "Edge:Edge", title: "Microsoft Edge", parent: "Missing:Parent", machine: 3, user: 3 },
    { id: "Edge:Startup", title: "Startup", parent: "Edge:Edge", machine: 0, user: 1 },
    { id: "Empty:E", title: "Empty", machine: 0, user: 0 },
  ];
  it("nests by parent case-insensitively, puts unknown parents at the top and drops empty folders", () => {
    const m = buildTree(cats, "machine");
    expect(m.map((n) => n.title)).toEqual(["Microsoft Edge", "Windows Components"]);
    expect(m[1]).toMatchObject({ direct: 0, total: 2, children: [{ title: "Camera", total: 2 }] });
    expect(m[0].children).toEqual([]);
    const u = buildTree(cats, "user");
    expect(u.map((n) => n.title)).toEqual(["Microsoft Edge"]);
    expect(u[0]).toMatchObject({ direct: 3, total: 4, children: [{ title: "Startup" }] });
  });
  it("keeps every folder when an older server sends no counts, and survives parent loops", () => {
    const t = buildTree(
      [
        { id: "a", title: "A", parent: "b" },
        { id: "b", title: "B", parent: "a" },
        { id: "c", title: "C" },
      ],
      "machine",
    );
    expect(t.map((n) => n.title)).toEqual(["C"]);
    expect(pathTo(buildTree(cats, "user"), "edge:startup").map((n) => n.title)).toEqual(["Microsoft Edge", "Startup"]);
  });
});
