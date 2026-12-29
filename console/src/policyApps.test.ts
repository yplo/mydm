// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A policy's apps: which wait to go in and what they wait for, and what a mode change does to a setting.
import { describe, expect, it } from "vitest";
import type { CatalogApp } from "./apps";
import type { Setting } from "./api";
import { APP_CASES, modeOf, modesFor, outcome, withLeave, withMode } from "./policyAppRow";
import { mayLeave } from "./bulkDialogs";
import { isPublished, removedApps, waitingApps, waitingCounts, waitingState } from "./policyApps";

type Waiting = NonNullable<CatalogApp["waiting_policies"]>[number];
const app = (id: string, waiting?: Waiting[], source: object = {}): CatalogApp => ({
  id,
  name: id,
  identifier: `ArtCraft.${id}`,
  platform: "windows",
  waiting_policies: waiting,
  sources: [{ approval: "manual", ...source } as never],
});
const at = (policy_id: string, mode: string, status = "waiting", more: Partial<Waiting> = {}): Waiting => ({ source_id: "s", policy_id, policy_name: policy_id, mode, status, ...more });
const setting = (type: string, value: object): Setting => ({ type, id: "app-x", platforms: ["windows"], value }) as Setting;

describe("waitingApps", () => {
  it("lists every app that waits for the policy, whatever feed it comes from", () => {
    const apps = [app("DeckCraft", [at("office", "install")], { feed_kind: "winget_github" }), app("notepadplusplus", [at("office", "store")], { feed_kind: "nuget_v2" }), app("htop", [at("office", "install")], { feed_kind: "apt" })];
    expect(waitingApps("office", apps).map((w) => [w.app.name, w.add.mode])).toEqual([["DeckCraft", "install"], ["notepadplusplus", "store"], ["htop", "install"]]);
  });
  it("keeps a failed add, and leaves out other policies, finished adds and apps already in", () => {
    const x = "01a2a8c5-aa2f-74aa-9ad2-5a798cc1e4ac";
    const list = waitingApps(
      "office",
      [app("a", [at("other", "install"), at("office", "store")]), app("b", [at("other", "install")]), app("c", [at("office", "install", "failed")]), app("d"), app("e", [at("office", "install", "added")]), app(x, [at("office", "install", "failed")])],
      [setting("desktop.applications@1", { mdm: { app_id: x } })],
    );
    expect(list.map((w) => w.app.id)).toEqual(["a", "c"]);
  });
});

describe("removedApps", () => {
  it("lists what the published version still has and the editor took out", () => {
    const [a, b] = ["01a2a8c5-aa2f-74aa-9ad2-5a798cc1e4ac", "01a2a8e2-3918-7280-955f-7137804312ee"];
    const of = (id: string) => setting("desktop.store_app@1", { mdm: { app_id: id } });
    const catalog = [app(a), app(b)];
    expect(removedApps([of(a)], [of(a), of(b)], catalog).map((x) => x.id)).toEqual([b]);
    // Changed from the store to installing it: still there.
    expect(removedApps([of(a), setting("desktop.applications@1", { mdm: { app_id: b } })], [of(a), of(b)], catalog)).toEqual([]);
    expect(removedApps([of(a)], null, catalog)).toEqual([]);
  });
});

describe("waitingCounts", () => {
  it("counts per policy what the policy's page lists as pending, not finished adds", () => {
    const n = waitingCounts([app("a", [at("office", "store"), at("lab", "install")]), app("b", [at("office", "install", "failed")]), app("c", [at("office", "install", "added")]), app("d")]);
    expect([...n]).toEqual([["office", 2], ["lab", 1]]);
  });
});

describe("waitingState", () => {
  const state = (more: Partial<Waiting>, source: object = {}) => waitingState(app("a", [], source), at("office", "install", "waiting", more));
  it("says when the quarantine ends and whether an approval is still needed", () => {
    const held = { version: "1.0", version_status: "quarantined", ready_at: "2026-12-25T16:10:00Z" };
    expect(state(held).until).toContain(new Date(held.ready_at).toLocaleString());
    expect(state(held).next).toContain("Then approve it");
    expect(state(held, { approval: "automatic" }).next).toContain("is approved and goes into a new version of the policy by itself");
    // Not certain to be approved by itself: don't promise it.
    expect(state(held, { approval: "after_history" }).next).toContain("Then approve it");
  });
  it("shows a pause, a version to review and why adding failed", () => {
    expect(state({ version_status: "ready" }, { halted_reason: "pulled", approval: "automatic" }).label).toBe("Paused");
    expect(state({ version_status: "needs_review" }).label).toBe("Needs review");
    expect(state({}).label).toBe("Waiting for its first version");
    expect(waitingState(app("a"), at("office", "vm", "failed", { error: "no hypervisor" })).next).toBe("no hypervisor");
  });
});

describe("isPublished", () => {
  const v = (action: string) => setting("desktop.applications@1", { action, mdm: { app_id: "a" } });
  it("tells the published version from the next one", () => {
    expect(isPublished(v("install"), [v("install")])).toBe(true);
    expect(isPublished(v("remove"), [v("install")])).toBe(false);
    expect(isPublished(v("install"), [])).toBe(false);
    expect(isPublished(v("install"), null)).toBe(false);
  });
});

describe("the table that compares the modes", () => {
  // Kept in step with the agent: plugins/applications.rs, Applications::apply and AppUpgrade::apply.
  it("says what the agent does with each mode", () => {
    const column = (m: "upgrade" | "install" | "store") => APP_CASES.map((c) => outcome(m, c));
    expect(column("upgrade")).toEqual(["Nothing happens", "Updated automatically", "Left alone", "Stays uninstalled"]);
    expect(column("install")).toEqual(["Installed automatically", "Updated automatically", "Back to the policy's version", "Installed again"]);
    expect(column("store")).toEqual(["People install it", "People update it", "Left alone", "Stays uninstalled"]);
  });
});

describe("the mode of an app", () => {
  const pkg = { format: "msi", name: "7-Zip", version: "26.06", product_code: "{X}", mdm: { app_id: "a", sha256: "f" } };
  const install = setting("desktop.applications@1", { ...pkg, action: "install" });
  it("changes the setting type and keeps the package", () => {
    const store = withMode(install, "store");
    expect(store).toEqual({ ...install, type: "desktop.store_app@1", value: pkg });
    const upgrade = withMode(store, "upgrade");
    expect(upgrade).toEqual({ ...install, type: "desktop.app_upgrade@1", value: { ...pkg, detect: { display_names: ["7-Zip"], match: "prefix" } } });
    expect(withMode(upgrade, "install")).toEqual(install);
    const remove = withMode(install, "remove");
    expect(remove.value).toMatchObject({ action: "remove" });
    for (const s of [install, store, upgrade, remove]) expect(withMode(s, modeOf(s)!)).toEqual(s);
  });
  it("keeps copies installed by hand only where the mode would change them", () => {
    const left = withLeave(install, true);
    expect(left.value).toEqual({ ...(install.value as object), leave_manual_copies: true });
    expect(withMode(left, "upgrade").value).toMatchObject({ leave_manual_copies: true });
    expect(withMode(left, "store").value).not.toHaveProperty("leave_manual_copies");
    expect(withMode(left, "remove").value).not.toHaveProperty("leave_manual_copies");
    expect(withLeave(left, false)).toEqual(install);
  });
  it("offers Remove only where the agent can do it", () => {
    expect(modesFor(install)).toContain("remove");
    expect(modesFor(setting("desktop.applications@1", { ...pkg, format: "exe", action: "install" }))).not.toContain("remove");
    expect(modesFor(setting("linux.apk_package@1", {}))).toEqual(["install", "remove"]);
  });
  it("has no choice for settings it doesn't know", () => {
    expect(modeOf(setting("windows.vm_guest_app@1", pkg))).toBeNull();
    expect(modesFor(setting("desktop.runtime@1", pkg))).toEqual([]);
    expect(modeOf(setting("android.applications@1", { installType: "KIOSK" }))).toBeNull();
    expect(withMode(setting("android.applications@1", { installType: "FORCE_INSTALLED" }), "store").value).toEqual({ installType: "AVAILABLE" });
  });
});

describe("copies installed by hand, for several apps", () => {
  const app = (platform: string, feed_kind: string) => ({ id: "a", name: "A", platform, sources: [{ feed_kind }] }) as unknown as Parameters<typeof mayLeave>[0];
  it("is a choice for Windows and Linux packages that are installed or upgraded", () => {
    expect(mayLeave(app("windows", "winget_github"), "upgrade")).toBe(true);
    expect(mayLeave(app("linux", "apt"), "install")).toBe(true);
    expect(mayLeave(app("windows", "winget_github"), "store")).toBe(false);
    expect(mayLeave(app("freebsd", "freebsd"), "upgrade")).toBe(false);
    expect(mayLeave(app("android", "fdroid"), "install")).toBe(false);
  });
});
