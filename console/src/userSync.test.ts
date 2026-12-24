// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { listedPeople, parseMb, type SyncSummary, usedOf } from "./userSync";

describe("settings sync limits", () => {
  it("reads a limit in MB the way the API takes it", () => {
    expect(parseMb("")).toBeNull();
    expect(parseMb("  ")).toBeNull();
    expect(parseMb("10")).toBe(10);
    expect(parseMb("0")).toBe(0);
    expect(parseMb("1024")).toBe(1024);
    expect(parseMb("1025")).toBeUndefined();
    expect(parseMb("-1")).toBeUndefined();
    expect(parseMb("1.5")).toBeUndefined();
    expect(parseMb("ten")).toBeUndefined();
  });
  it("shows the limit only when there is one", () => {
    expect(usedOf(0, 0)).not.toContain("of");
    expect(usedOf(1024, 10 * 1024 * 1024)).toContain("of");
  });
});

describe("the people listed", () => {
  const person = (username: string, has_vault: boolean): SyncSummary => ({ end_user_id: username, username, display_name: "", has_vault, header_version: 0, bytes: 0, items: 0, devices: 1 });
  const items = [person("mei", true), person("alex", false)];
  it("are everyone, or only those the number People syncing counts", () => {
    expect(listedPeople(items).people).toHaveLength(2);
    expect(listedPeople(items, "syncing=1")).toEqual({ syncing: true, people: [items[0]] });
    expect(listedPeople(items, "syncing=other").syncing).toBe(false);
  });
});
