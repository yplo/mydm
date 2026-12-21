// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Tests of changes.ts and saveBar.tsx: what the list of unsaved changes says, and when the bar shows.
import { expect, test } from "vitest";
import { renderToString } from "react-dom/server";
import type { JsonSchema, Setting } from "./api";
import { formChanges, policyChanges } from "./changes";
import { planChanges } from "./complianceActions";
import { SaveBar } from "./saveBar";
import { settingChanges, type Setting as ServerSetting } from "./settings";

const schema: JsonSchema = {
  title: "Screen lock",
  type: "object",
  properties: {
    timeout: { title: "Lock after", type: "integer", "x-unit": "minutes" },
    mode: { title: "Mode", type: "string", "x-enum-descriptions": { a: "Always", n: "Never" } },
    Passphrase: { title: "Wi-Fi password", type: "string" },
    passwordMinimumLength: { title: "Shortest password", type: "integer" },
    stamped: { title: "Stamped", type: "string", readOnly: true },
    nets: { title: "Networks", type: "array", items: { type: "object", properties: { name: { title: "Name", type: "string" }, on: { title: "On", type: "boolean" } } } },
    allow: { title: "Allowed", type: "array", items: { type: "string" } },
  },
};
const s = (value: unknown, more: Partial<Setting> = {}): Setting => ({ type: "x.lock@1", id: "default", value, ...more }) as Setting;
const diff = (a: Setting[], b: Setting[]) => policyChanges(a, b, () => schema);

test("a policy's change reads with the schema's words", () => {
  expect(diff([s({ timeout: 5, mode: "a" })], [s({ timeout: 120, mode: "n" })])).toEqual([
    { group: "Screen lock", label: "Lock after", from: "5 minutes", to: "2 hours" },
    { group: "Screen lock", label: "Mode", from: "Always", to: "Never" },
  ]);
  expect(diff([s({ allow: ["a"] })], [s({ allow: ["a", "b"] })])).toEqual([{ group: "Screen lock", label: "Allowed", from: "a", to: "a, b" }]);
  expect(diff([s({ timeout: 5 })], [s({ timeout: 5, mode: "" })])).toEqual([]);
});

test("secrets never show, numbers about passwords do", () => {
  const out = diff([s({ Passphrase: "old-one", passwordMinimumLength: 8 })], [s({ Passphrase: "new-one", passwordMinimumLength: 12 })]);
  expect(JSON.stringify(out)).not.toMatch(/old-one|new-one/);
  expect(out.map((c) => c.label)).toEqual(["Wi-Fi password", "Shortest password"]);
  expect(out[1]).toMatchObject({ from: "8", to: "12" });
});

test("what the server fills in at publish is not a change", () => {
  expect(diff([s({ stamped: "1" })], [s({ stamped: "2" })])).toEqual([]);
});

test("an entry taken out of a list is one change", () => {
  const nets = [1, 2, 3].map((n) => ({ name: `net${n}`, on: true }));
  expect(diff([s({ nets })], [s({ nets: [nets[0], nets[2]] })])).toEqual([{ group: "Screen lock", label: "Networks › net2", from: "In the list", to: "Removed" }]);
  expect(diff([s({ nets })], [s({ nets: [nets[0], { name: "net2", on: false }, nets[2]] })])).toEqual([{ group: "Screen lock", label: "Networks › net2 › On", from: "Yes", to: "No" }]);
});

test("settings added, removed and sent to other platforms", () => {
  expect(diff([s({ timeout: 5 })], [])).toEqual([{ group: "Screen lock", label: "Setting", from: "In the policy", to: "Removed" }]);
  expect(diff([], [s({ timeout: 5 }, { id: "two" })])).toEqual([
    { group: "Screen lock (two)", label: "Setting", to: "In the policy" },
    { group: "Screen lock (two)", label: "Lock after", to: "5 minutes" },
  ]);
  expect(diff([s({}, { platforms: ["windows"] })], [s({}, { platforms: ["windows", "linux"] })])).toEqual([{ group: "Screen lock", label: "Platforms", from: "Windows", to: "Linux, Windows" }]);
});

test("a form lists only the fields it names, a secret without its value", () => {
  const before = { name: "a", secret: "", other: 1 };
  expect(formChanges(before, { name: "b", secret: "hunter2", other: 2 }, { name: "Name", secret: { label: "Client secret", secret: true } })).toEqual([
    { label: "Name", from: "a", to: "b" },
    { label: "Client secret", from: undefined, to: "••••••" },
  ]);
});

test("server settings: units, choices and cleared secrets", () => {
  const base = { category: "c", description: "", default: 1, source: "default", version: 0, can_edit: true, edit_permission: "", public: false, status: "live" };
  const list = [
    { ...base, key: "a", title: "Idle", kind: { type: "integer", unit: "min" }, value: 30, secret: false },
    { ...base, key: "b", title: "Mode", kind: { type: "choice", options: [{ value: "x", label: "Ex" }, { value: "y", label: "Why" }] }, value: "x", secret: false },
    { ...base, key: "c", title: "Key", kind: { type: "secret" }, value: null, secret: true, set: true },
  ] as ServerSetting[];
  expect(settingChanges(list, { a: 15, b: "y", c: null }, ["a", "b", "c"])).toEqual([
    { label: "Idle", from: "30 min", to: "15 min" },
    { label: "Mode", from: "Ex", to: "Why" },
    { label: "Key", from: "••••••", to: undefined },
  ]);
  expect(JSON.stringify(settingChanges(list, { c: "typed" }, ["c"]))).not.toContain("typed");
});

test("compliance steps compare step by step", () => {
  const notify = { after_hours: 0, action: "notify" as const };
  expect(planChanges({ enabled: true, steps: [notify] }, { enabled: false, steps: [notify, { after_hours: 72, action: "lock" }] }).map((c) => c.label)).toEqual(["On", "Step 2"]);
  expect(planChanges({ enabled: true, steps: [notify] }, { enabled: true, steps: [{ ...notify, message: " " }] })).toEqual([]);
});

const bar = (open: boolean, msg: string | { error: string } | null = null) =>
  renderToString(
    <SaveBar title="Sign-in" open={open} changes={[{ label: "Idle", from: "30", to: "15" }]} onDiscard={() => {}} msg={msg}>
      <button>Save it</button>
    </SaveBar>,
  ).replace(/<!-- -->/g, "");

test("the bar shows while there is something to save, and its result after", () => {
  expect(bar(false)).toBe("");
  expect(bar(true)).toContain("1 unsaved change");
  expect(bar(true)).toContain("Show changes");
  expect(bar(true)).toContain("Save it");
  expect(bar(false, "Saved.")).toContain("Saved.");
  expect(bar(false, "Saved.")).not.toContain("Save it");
  expect(bar(true, { error: "Refused" })).toContain("note-bad");
});
