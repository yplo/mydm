// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The process diagrams against the server: every step's calls exist and need exactly the permissions the
// diagram names (schema/openapi/api-v1.json is generated from `rbac::required`), and what an account
// sees follows its permissions and device groups.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { NAV, type NavNode } from "./navTree";
import { access, escapeLabel, mermaidSource, missing, processFor, PROCESSES, rolesFor, shortList, type Caller, type Needs, type RoleRights } from "./processes";

const api = JSON.parse(readFileSync(new URL("../../schema/openapi/api-v1.json", import.meta.url), "utf8")) as { paths: Record<string, Record<string, Record<string, string>>> };

/** The permission of one call, from the document's words ("app.view (GET), app.feed.manage (others)"). */
function permissionOf(call: string): string | undefined {
  const [method, path] = call.split(" ");
  const words = api.paths[`/api/v1${path}`]?.[method.toLowerCase()]?.["x-mydm-permission"];
  if (!words) return undefined;
  const parts = words.split(/[,;] /);
  if (parts.length === 1) return words;
  const get = method === "GET";
  const match = parts.find((p) => (get ? p.includes("(GET)") : p.includes("(others)") || p.includes("(not GET)")));
  return (match ?? parts.find((p) => !p.includes("("))!).replace(/ \(.*\)$/, "");
}

const steps = PROCESSES.flatMap((p) => p.stages.flatMap((s) => s.steps.map((x) => ({ p, x }))));
const admin = steps.filter(({ x }) => typeof x.who !== "string").map(({ p, x }) => ({ name: `${p.id}/${x.id}`, who: x.who as Needs }));

const owner: Caller = { permissions: ["*"], device_groups: null };
const manager: Caller = { permissions: ["app.view", "app.upload", "app.update.approve"], device_groups: null };
const roles: RoleRights[] = [
  { key: "owner", name: "Owner", permissions: ["*"] },
  { key: "admin", name: "Admin", permissions: ["app.feed.manage", "app.update.approve", "policy.publish"] },
  { key: "custom:x", name: 'Store "crew"', permissions: ["app.feed.manage"] },
];

describe("process diagrams", () => {
  it.each(admin)("$name names the permissions the server asks for", ({ who }) => {
    const want = who.calls.map((c) => permissionOf(c) ?? `no such call: ${c}`);
    expect([...new Set(want)].sort()).toEqual([...who.perms].sort());
  });

  it("draws only arrows between boxes that exist, and leaves no box out", () => {
    for (const p of PROCESSES) {
      const ids = p.stages.flatMap((s) => [...s.steps.map((x) => x.id), ...(s.forks ?? []).map((f) => f.id)]);
      expect(new Set(ids).size, p.id).toBe(ids.length);
      const used = new Set(p.arrows.flatMap(([a, b]) => [a, b]));
      expect([...used].filter((x) => !ids.includes(x)), p.id).toEqual([]);
      expect(ids.filter((x) => !used.has(x)), p.id).toEqual([]);
    }
  });

  it("gives every chart the same look: one kind of box for steps, the stages one under the other", () => {
    for (const p of PROCESSES) {
      const lines = mermaidSource(p, manager, roles).split("\n");
      const boxes = lines.filter((l) => /:::(can|cannot|auto)$/.test(l));
      expect(boxes.length, p.id).toBe(p.stages.flatMap((s) => s.steps).length);
      expect(boxes.filter((l) => !/^n_[^[({]+\["/.test(l)), p.id).toEqual([]);
      expect(lines.filter((l) => l.includes("~~~")), p.id).toEqual(p.stages.slice(1).map((_, i) => `stage${i} ~~~ stage${i + 1}`));
    }
  });

  it("opens the page's own process, the most specific one", () => {
    expect(processFor("apps")?.id).toBe("apps");
    expect(processFor("apps/waiting")?.id).toBe("apps");
    expect(processFor("apps/control/requests?open=1")?.id).toBe("app-control");
    expect(processFor("settings/roles")?.id).toBe("accounts");
    expect(processFor("settings/backup")?.id).toBe("settings");
    expect(processFor("audit")).toBeNull();
  });

  it("covers every page but those that only show things", () => {
    const leaves = (list: NavNode[]): string[] => list.flatMap((n) => (n.children ? leaves(n.children) : [n.route]));
    expect(leaves(NAV).filter((r) => !processFor(r))).toEqual(["dashboard", "security-tools", "audit"]);
  });

  it("tells what an account can, can't and needn't do", () => {
    const early: Needs = { calls: [], perms: ["app.update.approve"], also: ["policy.publish"] };
    expect(access(early, owner)).toBe("can");
    expect(access(early, manager)).toBe("cannot");
    expect(missing(early, manager)).toEqual(["policy.publish"]);
    expect(rolesFor(early, roles)).toEqual(["Owner", "Admin"]);
    expect(access("server", manager)).toBe("auto");
    const all: Needs = { calls: [], perms: ["app.update.approve"], everyGroup: true };
    expect(access(all, manager)).toBe("can");
    expect(access(all, { ...manager, device_groups: ["g"] })).toBe("cannot");
  });

  it("keeps names people typed from acting as Mermaid or HTML", () => {
    expect(escapeLabel('a "b" <i>#1;')).toBe("a #34;b#34; #60;i#62;#35;1#59;");
    const src = mermaidSource(PROCESSES[0], manager, roles);
    expect(src).toContain("Store #34;crew#34;");
    // `end` and other words Mermaid reads as its own never stand alone as an id.
    for (const x of PROCESSES) expect(mermaidSource(x, owner, []), x.id).not.toMatch(/^(?!n_|subgraph stage\d|stage\d ~~~ stage\d$|end$|flowchart TB$)/m);
    expect(src).not.toContain('Store "crew"');
    expect(shortList(["a", "b", "c", "d", "e"])).toBe("a, b, c +2");
  });
});
