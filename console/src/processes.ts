// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// How the parts of the console work, step by step (docs/design/process-diagrams.md): each process is a
// list of steps with the permissions the server asks for (`mdm-api/src/rbac.rs` `required()` and the
// checks its handlers add), drawn as a Mermaid flowchart that shows what the signed-in person can and
// can't do. Logic only; the button and the dialog are in processView.tsx.
import { t } from "./i18n";
import { APPS, APP_CONTROL, UPDATES, MYDM_UPDATES, WEB_APPS } from "./processesApps";
import { ENROLL, LIFECYCLE, LOST, NETBOOT, SCRIPTS } from "./processesDevices";
import { ACCOUNTS, ADMIN_RIGHTS, PEOPLE, POLICIES, SETTINGS_SYNC } from "./processesPeople";
import { COMPLIANCE, KEYS, PASSWORDS, PORTS, RANSOMWARE, SETTINGS, USB } from "./processesSecurity";

/** What an admin needs to do a step. */
export interface Needs {
  /** The API calls behind the step, as in schema/openapi/api-v1.json; processes.test.ts checks `perms` against them. */
  calls: string[];
  /** The permissions those calls need, all of them. */
  perms: string[];
  /** Permissions the handler asks for on top (`rbac::grants` in mdm-api). */
  also?: string[];
  /** Refused to an account limited to some device groups: it affects every group. */
  everyGroup?: boolean;
}

/** Who carries a step out: an admin, or nobody in the console. */
export type Who = Needs | "server" | "device" | "user";

export interface Step {
  id: string;
  /** A few words: the box in the diagram. */
  label: string;
  /** A sentence for the list under the diagram. */
  detail: string;
  who: Who;
  /** The page it is done on, without `#/`. */
  route?: string;
}

/** A point between steps: a question decided by what happened, or a state several steps lead to. */
export interface Fork {
  id: string;
  question: string;
}

export interface Stage {
  title: string;
  steps: Step[];
  forks?: Fork[];
}

export interface Process {
  id: string;
  title: string;
  intro: string;
  /** Pages whose info icon opens it: the longest matching address wins. */
  routes: string[];
  stages: Stage[];
  /** From, to, and the words on the arrow. */
  arrows: [string, string, string?][];
}

export const PROCESSES: Process[] = [APPS, APP_CONTROL, WEB_APPS, UPDATES, MYDM_UPDATES, ENROLL, NETBOOT, LIFECYCLE, LOST, SCRIPTS, POLICIES, PEOPLE, ADMIN_RIGHTS, SETTINGS_SYNC, COMPLIANCE, USB, PORTS, RANSOMWARE, PASSWORDS, ACCOUNTS, KEYS, SETTINGS];

/** The process a page's info icon opens. */
export function processFor(route: string): Process | null {
  const parts = route.split("?")[0].split("/");
  let best: Process | null = null;
  let score = 0;
  for (const p of PROCESSES)
    for (const r of p.routes) {
      const own = r.split("/");
      if (own.length > score && own.every((x, i) => parts[i] === x)) {
        best = p;
        score = own.length;
      }
    }
  return best;
}

/** What the signed-in account may do (`GET /me`). */
export interface Caller {
  permissions: string[];
  device_groups: string[] | null;
}

/** A role and what it grants (`GET /me/roles`). */
export interface RoleRights {
  key: string;
  name: string;
  permissions: string[];
}

const holds = (permissions: string[], perms: string[]) => permissions.includes("*") || perms.every((p) => permissions.includes(p));

/** Every permission a step needs. */
export const needed = (who: Needs): string[] => [...who.perms, ...(who.also ?? [])];

export type Access = "can" | "cannot" | "auto";

export function access(who: Who, me: Caller): Access {
  if (typeof who === "string") return "auto";
  if (who.everyGroup && me.device_groups) return "cannot";
  return holds(me.permissions, needed(who)) ? "can" : "cannot";
}

/** The permissions a step needs that the caller lacks. */
export function missing(who: Who, me: Caller): string[] {
  return typeof who === "string" ? [] : needed(who).filter((p) => !holds(me.permissions, [p]));
}

/** The names of the roles that may do a step. */
export function rolesFor(who: Who, roles: RoleRights[]): string[] {
  return typeof who === "string" ? [] : roles.filter((r) => holds(r.permissions, needed(who))).map((r) => r.name);
}

/** Who carries out a step no admin does. */
export function autoLabel(who: Who): string {
  if (who === "device") return t("The device");
  if (who === "user") return t("The person using the device");
  return t("By itself");
}

/** Text inside a Mermaid label: its own syntax and HTML mean nothing there. */
export function escapeLabel(s: string): string {
  return s.replace(/[&#;"<>`\\]/g, (c) => `#${c.charCodeAt(0)};`).replace(/\n/g, " ");
}

/** "Owner, Admin, Helpdesk +2": role names short enough for a box. */
export function shortList(names: string[], most = 3): string {
  return names.length <= most ? names.join(", ") : `${names.slice(0, most).join(", ")} +${names.length - most}`;
}

/** The Mermaid source of a process as one person sees it. Its ids get a prefix: `end` alone is a keyword there. */
export function mermaidSource(p: Process, me: Caller, roles: RoleRights[]): string {
  const out = ["flowchart TB"];
  p.stages.forEach((s, i) => {
    out.push(`subgraph stage${i}["${escapeLabel(`${i + 1}. ${s.title}`)}"]`);
    for (const x of s.steps) {
      const a = access(x.who, me);
      const who =
        a === "auto"
          ? autoLabel(x.who)
          : a === "can"
            ? `✓ ${t("You can do this")}`
            : missing(x.who, me).length === 0
              ? t("Not for accounts limited to some groups")
              : t("Only {roles}", { roles: shortList(rolesFor(x.who, roles)) });
      const text = `"<b>${escapeLabel(x.label)}</b><br/>${escapeLabel(who)}"`;
      out.push(`n_${x.id}[${text}]:::${a}`);
    }
    for (const f of s.forks ?? []) out.push(`n_${f.id}{{"${escapeLabel(f.question)}"}}:::fork`);
    out.push("end");
  });
  // One stage under the other, also where no arrow leads from one to the next: an invisible link keeps their order.
  for (let i = 1; i < p.stages.length; i++) out.push(`stage${i - 1} ~~~ stage${i}`);
  for (const [from, to, words] of p.arrows) out.push(`n_${from} -->${words ? `|"${escapeLabel(words)}"|` : ""} n_${to}`);
  return out.join("\n");
}
