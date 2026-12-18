// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Links to pages only where the caller may go (navTree.ts `mayOpen`, feature/console-links).
import { afterAll, describe, expect, it } from "vitest";
import { mayOpen, objectHref, setLinkPermissions } from "./navTree";

afterAll(() => setLinkPermissions(null));

describe("mayOpen", () => {
  it("links nothing before the account's permissions are known", () => {
    setLinkPermissions(null);
    expect(mayOpen("#/devices")).toBe(false);
  });

  it("follows the permission of every node on the page's path", () => {
    setLinkPermissions(["device.view"]);
    expect(mayOpen("#/devices?seen=never")).toBe(true);
    expect(mayOpen(objectHref("device", "d1"))).toBe(true);
    expect(mayOpen(objectHref("group", "g1"))).toBe(false);
    expect(mayOpen(objectHref("app", "a1"))).toBe(false);
    expect(mayOpen("#/compliance/services")).toBe(true);
    setLinkPermissions(["group.view", "policy.view", "app.view"]);
    expect(mayOpen(objectHref("group", "g1"))).toBe(true);
    expect(mayOpen(objectHref("policy", "p1"))).toBe(true);
    expect(mayOpen("#/apps/updates")).toBe(true);
    expect(mayOpen("#/devices")).toBe(false);
  });

  it("checks a Settings part's own permission", () => {
    setLinkPermissions(["setting.view"]);
    expect(mayOpen("#/settings/branding")).toBe(true);
    expect(mayOpen("#/settings/roles")).toBe(false);
    setLinkPermissions(["setting.view", "role.manage"]);
    expect(mayOpen("#/settings/roles")).toBe(true);
  });

  it("refuses an address no page has", () => {
    setLinkPermissions(["*"]);
    expect(mayOpen("#/nowhere")).toBe(false);
    expect(mayOpen("#/settings")).toBe(true);
  });
});
