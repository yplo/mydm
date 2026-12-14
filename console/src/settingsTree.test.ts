// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { pickNode, pickPart, searchTree, settingsRedirect, TREE, visibleTree } from "./settingsTree";

const cats = [
  { id: "sign_in", title: "Sign-in and sessions" },
  { id: "branding", title: "Branding" },
  { id: "brand_new", title: "Something newer" },
];

describe("settings tree", () => {
  it("gives every section and every part an address of its own", () => {
    const nodes = TREE.flatMap((g) => g.nodes);
    for (const ids of [nodes.map((n) => n.id), nodes.flatMap((n) => n.parts.map((p) => p.id))]) expect(new Set(ids).size).toBe(ids.length);
    // A section may share an address only with a part of its own: older links must not open another one.
    for (const n of nodes) for (const other of nodes) if (other !== n) expect(other.parts.map((p) => p.id)).not.toContain(n.id);
  });

  it("shows the server's categories, pages the caller may see, and unknown categories under Other", () => {
    const tree = visibleTree(cats, (p) => p === "app.view");
    const ids = tree.flatMap((g) => g.nodes.flatMap((n) => n.parts.map((p) => p.id)));
    expect(ids).toContain("sign_in");
    expect(ids).toContain("app-feeds");
    expect(ids).not.toContain("signing-keys"); // needs key.view
    expect(ids).not.toContain("vault"); // the server has no such category here
    expect(tree[tree.length - 1].id).toBe("other");
    expect(tree[tree.length - 1].nodes.map((n) => n.id)).toEqual(["brand_new"]);
    expect(tree.every((g) => g.nodes.length > 0)).toBe(true);
  });

  it("offers signing in as another account to Admins, who can't manage accounts", () => {
    const ids = visibleTree(cats, (p) => p === "user.impersonate").flatMap((g) => g.nodes.map((n) => n.id));
    expect(ids).toContain("sign-in-as");
    expect(ids).not.toContain("accounts");
  });

  it("opens the named section, or the first", () => {
    const tree = visibleTree(cats, () => true);
    expect(pickNode(tree, "organization")?.id).toBe("organization");
    expect(pickNode(tree, "branding")?.id).toBe("organization"); // the address of a part
    expect(pickNode(tree, "sign_in")?.id).toBe("sign-in");
    expect(pickNode(tree, "nope")?.id).toBe(tree[0].nodes[0].id);
    expect(pickNode(tree, undefined)?.id).toBe(tree[0].nodes[0].id);
  });

  it("marks every part of every section at its own address, the first one too", () => {
    const tree = visibleTree(TREE.flatMap((g) => g.nodes.flatMap((n) => n.parts.filter((p) => !p.page).map((p) => ({ id: p.id, title: p.label })))), () => true);
    for (const n of tree.flatMap((g) => g.nodes)) {
      for (const p of n.parts) expect([pickNode(tree, p.id)?.id, pickPart(pickNode(tree, p.id), p.id)?.id]).toEqual([n.id, p.id]);
      expect(pickPart(n, n.id)).toBe(n.parts[0]); // the section's own address is at its first part
    }
    expect(pickPart(undefined, "branding")).toBeUndefined();
  });

  it("finds sections by their name or by a setting in them", () => {
    const tree = visibleTree(cats, () => true);
    const settings = [{ key: "branding.product_name", title: "Product name", category: "branding" }];
    expect(searchTree(tree, "product", settings).flatMap((g) => g.nodes.map((n) => n.id))).toEqual(["organization"]);
    expect(searchTree(tree, "SIGN-IN", settings).flatMap((g) => g.nodes.map((n) => n.id))).toContain("sign-in");
    expect(searchTree(tree, "", settings)).toBe(tree);
  });

  it("sends old addresses of pages that moved into Settings there", () => {
    expect(settingsRedirect("access")).toBe("settings/accounts");
    expect(settingsRedirect("keys")).toBe("settings/signing-keys");
    expect(settingsRedirect("updates")).toBe("settings/agent-server-updates");
    expect(settingsRedirect("sites")).toBe("settings/sites");
    expect(settingsRedirect("apps/updates")).toBeNull();
    expect(settingsRedirect("devices")).toBeNull();
  });
});
