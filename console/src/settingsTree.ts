// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The Settings tree (owner, 6 Dec 2026; docs/WEB-ADMIN.md "Settings"): every configuration item of
// the console in one place, grouped, each section at its own address `#/settings/<id>`. A section holds
// one or more parts that belong together (owner, 7 Dec 2026). A part is either a category of server
// settings (the registry in mdm_db::settings; its id is the category id) or a configuration page that
// used to have its own place in the navigation (accounts, signing keys, updates, sites, app feeds). A
// part's id is an address too and opens its section at that part, so older links keep working.
// Categories a newer server adds that the tree doesn't name yet appear under "Other", so nothing is
// ever hidden.
import { t } from "./i18n";

/** A configuration page shown as a Settings section. */
export type SettingsPageId = "accounts" | "sign-in-as" | "roles" | "api-tokens" | "sso" | "sso-apps" | "signing-keys" | "key-setup" | "cert-authorities" | "upgrade" | "company-admin" | "app-feeds" | "agent-server-updates" | "sites" | "export" | "server-config" | "history";

export interface TreePart {
  id: string;
  label: string;
  /** A configuration page (otherwise the id is a server settings category). */
  page?: SettingsPageId;
  /** Permission needed to see a page (categories: every role may view settings). */
  perm?: string;
}

export interface TreeNode {
  id: string;
  label: string;
  parts: TreePart[];
}

export interface TreeGroup {
  id: string;
  label: string;
  nodes: TreeNode[];
}

const cat = (id: string, label: string): TreePart => ({ id, label });
const page = (id: SettingsPageId, label: string, perm?: string): TreePart => ({ id, label, page: id, perm });
const one = (p: TreePart): TreeNode => ({ id: p.id, label: p.label, parts: [p] });
const all = (id: string, label: string, ...parts: TreePart[]): TreeNode => ({ id, label, parts });

/** The tree as it is shown, before permissions and the server's categories are applied. */
export const TREE: TreeGroup[] = [
  {
    id: "organization",
    label: t("Organization"),
    nodes: [all("organization", t("Name, helpdesk and language"), cat("branding", t("Branding")), cat("helpdesk", t("Helpdesk")), cat("language", t("Language")))],
  },
  {
    id: "access",
    label: t("Console and access"),
    nodes: [
      one(page("accounts", t("Console accounts"), "token.manage")),
      one(page("sign-in-as", t("Sign in as another account"), "user.impersonate")),
      one(page("roles", t("Roles"), "role.manage")),
      one(page("api-tokens", t("API tokens"), "token.manage")),
      one(page("sso", t("Single sign-on"), "token.manage")),
      all("web-sso", t("Single sign-on for web apps"), page("sso-apps", t("SSO apps"), "sso.apps.view"), cat("web_sso", t("Single sign-on for web apps"))),
      all("sign-in", t("Sign-in and protection"), cat("sign_in", t("Sign-in and sessions")), cat("protection", t("Unrecognised traffic and bans"))),
    ],
  },
  {
    id: "keys",
    label: t("Keys and secrets"),
    nodes: [all("keys", t("Signing keys and certificates"), page("key-setup", t("Key setup"), "key.view"), page("signing-keys", t("Signing keys"), "key.view"), page("cert-authorities", t("Certificate authorities"), "key.view"), cat("signing", t("Signing and certificates")), cat("code_signing", t("Code signing"))), one(cat("vault", t("Credential vault")))],
  },
  {
    id: "devices",
    label: t("Devices"),
    nodes: [
      all("devices", t("Enrollment and check-in"), cat("enrollment", t("Enrollment and devices")), cat("android_groups", t("Android groups by mode")), cat("agent_timing", t("Agent timing"))),
      all("people", t("Device users"), cat("user_signin", t("Device user sign-in")), cat("user_groups", t("User groups")), cat("user_sync", t("Settings sync"))),
      all("elevated", t("Admin rights and scripts"), cat("admin_access", t("Temporary admin rights")), cat("scripts", t("Scripts"))),
      one(cat("ports", t("Listening ports"))),
      one(page("company-admin", t("Company administrator and sign-in"), "policy.view")),
      one(page("sites", t("Sites"), "site.view")),
    ],
  },
  {
    id: "apps",
    label: t("Apps and updates"),
    nodes: [
      one(page("app-feeds", t("App feeds"), "app.view")),
      all("app-updates", t("App updates"), cat("updates", t("App updates")), cat("app_rollout", t("App deployment"))),
      all("app-rules", t("App checks and rules"), cat("scan", t("Malware scan")), cat("app_control", t("App control")), cat("web_apps", t("Web apps"))),
      all("windows-updates", t("Windows and driver updates"), cat("windows_update", t("Windows Update server")), cat("os_catalog", t("Windows update catalog")), cat("os_update_rollout", t("Windows update deployment")), cat("drivers", t("Driver updates"))),
      all("mydm-updates", t("MyDM updates"), page("upgrade", t("After the upgrade"), "setting.view"), page("agent-server-updates", t("Agent and server updates"), "app.view"), cat("agent_source", t("Agent packages")), cat("agent_updates", t("Agent updates")), cat("server_updates", t("Server updates"))),
    ],
  },
  {
    id: "server",
    label: t("Server"),
    nodes: [
      one(cat("network", t("Internet access"))),
      all("storage-cleanup", t("Storage and cleanup"), cat("storage", t("Storage budget")), cat("content", t("Content storage")), cat("cleanup", t("Cleanup"))),
      one(cat("backup", t("Backups"))),
      one(cat("syslog", t("Log forwarding"))),
      all("server", t("Server sizing and environment"), cat("sizing", t("Server sizing")), page("server-config", t("Server environment"))),
      all("changes", t("Changes, export and import"), cat("approvals", t("Changes and approvals")), page("history", t("Recent changes")), page("export", t("Export and import"))),
    ],
  },
];

/** The tree for this caller: pages they may see, categories the server has, and any category the
 * tree doesn't name under "Other". A section with one part left takes its name; empty groups are left out. */
export function visibleTree(categories: { id: string; title: string }[], can: (perm: string) => boolean): TreeGroup[] {
  const known = new Set(TREE.flatMap((g) => g.nodes.flatMap((n) => n.parts.filter((p) => !p.page).map((p) => p.id))));
  const has = new Set(categories.map((c) => c.id));
  const groups = TREE.map((g) => ({
    ...g,
    nodes: g.nodes.flatMap((n) => {
      const parts = n.parts.filter((p) => (p.page ? !p.perm || can(p.perm) : has.has(p.id)));
      return parts.length ? [{ ...n, label: parts.length === 1 ? parts[0].label : n.label, parts }] : [];
    }),
  }));
  const other = categories.filter((c) => !known.has(c.id)).map((c) => one(cat(c.id, c.title)));
  if (other.length) groups.push({ id: "other", label: t("Other"), nodes: other });
  return groups.filter((g) => g.nodes.length > 0);
}

/** The section an address names, itself or by one of its parts, or the first one. */
export function pickNode(tree: TreeGroup[], id: string | undefined): TreeNode | undefined {
  const nodes = tree.flatMap((g) => g.nodes);
  return nodes.find((n) => n.id === id) ?? nodes.find((n) => n.parts.some((p) => p.id === id)) ?? nodes[0];
}

/** The part of an open section an address is at: the one it names, otherwise the first. */
export function pickPart(node: TreeNode | undefined, id: string | undefined): TreePart | undefined {
  return node?.parts.find((p) => p.id === id) ?? node?.parts[0];
}

/** Sections whose name, or whose parts' names or settings' titles and keys, match a search. Unless the
 * section's own name matches, only the parts that do are left in it. */
export function searchTree(tree: TreeGroup[], q: string, settings: { key: string; title: string; category: string }[]): TreeGroup[] {
  const s = q.trim().toLowerCase();
  if (!s) return tree;
  const hit = new Set(settings.filter((x) => x.title.toLowerCase().includes(s) || x.key.toLowerCase().includes(s)).map((x) => x.category));
  return tree
    .map((g) => ({
      ...g,
      nodes: g.nodes.flatMap((n) => {
        const parts = n.parts.filter((p) => p.label.toLowerCase().includes(s) || hit.has(p.id));
        if (parts.length) return [{ ...n, parts }];
        return n.label.toLowerCase().includes(s) ? [n] : [];
      }),
    }))
    .filter((g) => g.nodes.length > 0);
}

/** Pages that moved into Settings, and where they are now (`null`: not an old address). */
export function settingsRedirect(route: string): string | null {
  const [page] = route.split("/");
  switch (page) {
    case "access":
      return "settings/accounts";
    case "keys":
      return "settings/signing-keys";
    case "updates":
      return "settings/agent-server-updates";
    case "sites":
      return "settings/sites";
    default:
      return null;
  }
}
