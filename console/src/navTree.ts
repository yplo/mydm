// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The navigation tree (owner, 7 Dec 2026; docs/WEB-ADMIN.md "Pages"): a few areas in the sidebar, each
// opening to its pages, and pages that used to have tabs opening to their parts. Every node is an
// address. A new page gets a node in the area it belongs to, never an area of its own.
import { Usb, AppWindow, Boxes, LayoutDashboard, ListX, ClipboardCheck, CloudCog, Cog, Contact, Cpu, Disc3, Eye, FileCheck, FileSliders, FileUp, FileWarning, Gamepad2, Globe, GraduationCap, HardDrive, Hourglass, Inbox, KeyRound, LayoutTemplate, Library, MapPinned, ListChecks, MonitorSmartphone, Network, Package, PackageCheck, PackageSearch, QrCode, Radar, ScrollText, Settings as SettingsIcon, ShieldBan, ShieldCheck, ShieldOff, SquareTerminal, Tag, UserCog, Users, VolumeX, type LucideIcon, TrendingUp } from "lucide-react";
import { t } from "./i18n";
import { TREE } from "./settingsTree";

export interface NavNode {
  /** Its address, without `#/`. The first child of a node shares its parent's. */
  route: string;
  label: string;
  icon: LucideIcon;
  /** Permission needed to see it (none: its parent's). */
  perm?: string;
  /** The line under the page's title (none: its parent's). */
  subtitle?: string;
  /** First address parts of detail pages that belong to it (`device` for `#/device/<id>`). */
  details?: string[];
  /** Items waiting for an admin: the list to load and which of its rows count. */
  waiting?: { path: string; status?: string };
  children?: NavNode[];
}

const part = (route: string, label: string, icon: LucideIcon): NavNode => ({ route, label, icon });

export const NAV: NavNode[] = [
  {
    route: "devices",
    label: t("Devices"),
    icon: MonitorSmartphone,
    children: [
      { route: "dashboard", label: t("Overview"), icon: LayoutDashboard, perm: "device.view", subtitle: t("The fleet at a glance: devices by platform and compliance, devices not seen for a while, and compliance profile results.") },
      { route: "devices", label: t("All devices"), icon: MonitorSmartphone, perm: "device.view", details: ["device"], subtitle: t("Every enrolled phone, tablet and computer, their state and the commands sent to them.") },
      { route: "groups", label: t("Groups"), icon: Boxes, perm: "group.view", subtitle: t("Devices are managed in groups. Each group gets a signed set of policies.") },
      { route: "enroll", label: t("Enrollment"), icon: QrCode, perm: "enrollment.create", subtitle: t("Add Android devices with a QR code, Windows and Linux with one command.") },
      { route: "removal-requests", label: t("Removal requests"), icon: Inbox, perm: "device.view", waiting: { path: "/removal-requests?state=pending&limit=1" }, subtitle: t("People who ask to take their device out of management: approve or decline.") },
      { route: "waiting-devices", label: t("Waiting devices"), icon: Hourglass, perm: "enrollment.view", subtitle: t("Devices prepared before they are handed out, each with a one-time pairing code.") },
      { route: "naming", label: t("Device naming"), icon: Tag, perm: "group.view", subtitle: t("Templates that name devices by themselves, such as user and model.") },
      {
        route: "netboot",
        label: t("Network boot"),
        icon: Network,
        perm: "boot.view",
        subtitle: t("Install Windows and Linux from the network, approve new machines and reinstall known ones."),
        children: [
          { ...part("netboot", t("Machines"), Hourglass), waiting: { path: "/boot/pairings", status: "waiting" } },
          part("netboot/hardware", t("Hardware"), HardDrive),
          part("netboot/codes", t("Enrollment codes"), KeyRound),
          part("netboot/profiles", t("Boot profiles"), Cpu),
          part("netboot/images", t("Boot images"), Disc3),
        ],
      },
      { route: "failed-commands", label: t("Failed commands"), icon: SquareTerminal, perm: "device.view", subtitle: t("Commands devices ran or refused recently that failed, newest first.") },
      { route: "credential-requests", label: t("Password views to approve"), icon: KeyRound, perm: "secret.view_admin_password", subtitle: t("Requests to view a device's admin password waiting for a second admin.") },
      { route: "locations", label: t("Locations"), icon: MapPinned, perm: "device.locate", subtitle: t("Where devices last reported they were, and the sites reports are matched to by Wi-Fi or subnet. Every view is audited.") },
      { route: "scripts", label: t("Scripts"), icon: SquareTerminal, perm: "script.view", details: ["script"], subtitle: t("Scripts and commands for Windows, Linux and FreeBSD: a library with approval, runs on demand or through policies, and what each run printed.") },
    ],
  },
  {
    route: "end-users",
    label: t("People"),
    icon: Users,
    children: [
      { route: "end-users", label: t("Device users"), icon: Contact, perm: "user.view", details: ["end-user"], subtitle: t("The people who use your devices. Devices enroll without a user; create users here or import them, then assign their devices.") },
      { route: "user-groups", label: t("User groups"), icon: Users, perm: "user.view", subtitle: t("Policies that follow people to all their devices. Fill a group by hand or from the identity provider's groups.") },
      { route: "admin-rights", label: t("Admin rights"), icon: UserCog, perm: "device.view", subtitle: t("Users' requests for temporary local administrator rights on Windows and Linux: approve, deny or end them early.") },
      { route: "user-sync", label: t("Settings sync"), icon: CloudCog, perm: "user_sync.view", subtitle: t("People's settings synced end-to-end encrypted between their devices: storage, limits, linked accounts and the apps whose settings can sync.") },
    ],
  },
  {
    route: "policies",
    label: t("Policies"),
    icon: FileSliders,
    children: [
      { route: "policies", label: t("All policies"), icon: FileSliders, perm: "policy.view", details: ["policy", "policy-merge"], subtitle: t("Settings for devices, published as signed versions.") },
      { route: "templates", label: t("Admin Templates"), icon: LayoutTemplate, perm: "policy.view", subtitle: t("Windows Administrative Templates (ADMX): import them, then set any of their policies in a policy.") },
    ],
  },
  {
    route: "apps",
    label: t("Apps"),
    icon: Package,
    perm: "app.view",
    subtitle: t("The app catalog: add apps from your feeds, keep them up to date and add them to policies. Also what devices have installed, web apps, app control and the MyDM agent packages."),
    children: [
      { ...part("apps", t("Catalog"), AppWindow), details: ["app", "app-update"], waiting: { path: "/app-updates/versions?status=ready,needs_review&limit=1" } },
      part("apps/add", t("Feeds"), PackageSearch),
      { ...part("apps/games", t("Games"), Gamepad2), perm: "device.view" },
      part("apps/web", t("Web apps"), Globe),
      {
        ...part("apps/control", t("App control"), ShieldBan),
        subtitle: t("Which apps may run on your devices: allow and block lists, training, what was blocked and what people ask for."),
        children: [
          part("apps/control", t("Lists"), ListChecks),
          part("apps/control/files", t("Approved files"), FileCheck),
          part("apps/control/training", t("Training"), GraduationCap),
          part("apps/control/events", t("Events"), Eye),
          { ...part("apps/control/requests", t("Requests"), Inbox), waiting: { path: "/app-control/requests?open=true&limit=200" } },
          part("apps/control/quiet", t("Quiet reporting"), VolumeX),
        ],
      },
      part("apps/agent", t("Agent packages"), PackageCheck),
      {
        route: "drivers",
        label: t("Driver updates"),
        icon: Cpu,
        subtitle: t("Driver updates for the hardware your devices report, kept per platform: Windows drivers from the Microsoft Update Catalog, Linux and FreeBSD driver packages from your feeds. Approved drivers are kept by the MDM."),
        children: [part("drivers", t("Windows"), MonitorSmartphone), part("drivers/linux", t("Linux"), SquareTerminal), part("drivers/freebsd", t("FreeBSD"), SquareTerminal)],
      },
    ],
  },
  {
    route: "compliance",
    label: t("Security"),
    icon: ShieldCheck,
    children: [
      {
        route: "compliance",
        label: t("Compliance"),
        icon: ClipboardCheck,
        perm: "device.view",
        subtitle: t("Compliance profiles (CIS, PCI DSS, NIST and other benchmarks): how many devices pass, the rules failing most, and benchmark import."),
        children: [
          part("compliance", t("Profiles"), ListChecks),
          part("compliance/failing-rules", t("Failing rules"), ListX),
          part("compliance/trend", t("Over time"), TrendingUp),
          part("compliance/frameworks", t("By framework"), Library),
          part("compliance/services", t("Services"), Cog),
          part("compliance/evidence", t("Evidence"), FileCheck),
          part("compliance/actions", t("Actions"), ShieldOff),
          part("compliance/import", t("Import"), FileUp),
        ],
      },
      { route: "usb", label: t("USB devices"), icon: Usb, perm: "usb.view", subtitle: t("USB devices plugged into Windows and Linux PCs, blocks, and people's requests to use a blocked device.") },
      { route: "ports", label: t("Listening ports"), icon: Radar, perm: "device.view", subtitle: t("Ports on which programs wait for other machines, what training recorded about them, and closing the ones nobody needs.") },
      { route: "ransomware", label: t("Ransomware"), icon: FileWarning, perm: "ransomware.view", subtitle: t("Programs that devices stopped or reported because they destroyed many files.") },
      { route: "security-tools", label: t("Security tools"), icon: ShieldCheck, perm: "device.view", subtitle: t("Anti-malware, EDR, SIEM, vulnerability and network access agents on your devices, and how fresh their signatures are.") },
      { route: "audit", label: t("Audit log"), icon: ScrollText, perm: "audit.view", subtitle: t("Every change, who made it and when, in a hash chain that shows tampering.") },
    ],
  },
  { route: "settings", label: t("Settings"), icon: SettingsIcon, perm: "setting.view", details: ["api-docs"], subtitle: t("Everything you configure, in one tree: console accounts and sign-in, keys, devices, app feeds and updates, MyDM updates, sites and the server itself.") },
];

/** The nodes a caller may see. A node with children shows when one of them does, and opens at the first. */
export function visibleNav(nodes: NavNode[], can: (perm: string) => boolean): NavNode[] {
  return nodes.flatMap((n) => {
    if (n.perm && !can(n.perm)) return [];
    if (!n.children) return [n];
    const children = visibleNav(n.children, can);
    return children.length ? [{ ...n, children, route: children[0].route }] : [];
  });
}

/** The nodes from an area down to the one an address is in (empty: none, such as `about`). The longest
 * matching address wins, and the deepest node among equals. */
export function navPath(nodes: NavNode[], route: string): NavNode[] {
  let best: NavNode[] = [];
  let score = 0;
  const parts = route.split("?")[0].split("/");
  const walk = (list: NavNode[], above: NavNode[]) => {
    for (const n of list) {
      const path = [...above, n];
      const own = n.route.split("/");
      const hit = own.every((x, i) => parts[i] === x) ? own.length : n.details?.includes(parts[0]) ? 1 : 0;
      if (hit && hit >= score && (hit > score || path[path.length - 2] === best[best.length - 1])) {
        best = path;
        score = hit;
      }
      if (n.children) walk(n.children, path);
    }
  };
  walk(nodes, []);
  return best;
}

/** Title, icon and subtitle of the page at the end of a path, with the names above it. */
export function pageInfo(path: NavNode[]): { title: string; icon: LucideIcon; subtitle?: string; trail: string[] } | null {
  const last = path[path.length - 1];
  if (!last) return null;
  const subtitle = [...path].reverse().find((n) => n.subtitle)?.subtitle;
  return { title: last.label, icon: last.icon, subtitle, trail: path.slice(0, -1).map((n) => n.label) };
}

/** What a page is kept alive by: pages with a tree of their own (a device, Settings, Groups, User groups) stay
 * mounted while their section changes, so nothing is loaded again and a search stays. */
export function pageKey(route: string): string {
  const [page, id] = route.split("/");
  if (page === "settings" || page === "groups" || page === "user-groups") return page;
  return page === "device" ? `${page}/${id}` : route;
}

// ---- links to pages (feature/console-links) ----
// A figure or a name links to a page only when the caller may open it: the permission of every node on
// the page's path in NAV (and of its Settings part), from the signed-in account's permissions. Until
// they are known nothing links, so a link never leads to a page that refuses.

let perms: string[] | null = null;

/** The signed-in account's permissions (main.tsx sets them when `/me` answers; null when signed out). */
export function setLinkPermissions(p: string[] | null): void {
  perms = p;
}

const granted = (perm: string): boolean => !!perms && (perms.includes("*") || perms.includes(perm));

/** Whether the caller may open an address (`#/device/<id>`, `#/devices?seen=never`, `settings/roles`). */
export function mayOpen(href: string): boolean {
  if (!perms) return false;
  const route = href.replace(/^#?\/?/, "");
  const path = navPath(NAV, route);
  if (path.length === 0) return false;
  if (!path.every((n) => !n.perm || granted(n.perm))) return false;
  const [page, part] = route.split("?")[0].split("/");
  if (page === "settings" && part) {
    for (const g of TREE) for (const n of g.nodes) for (const p of n.parts) if ((p.id === part || n.id === part) && p.perm && !granted(p.perm)) return false;
  }
  return true;
}

/** The kinds of things a name can open, and the address of one. */
export type Openable = "device" | "group" | "user-group" | "policy" | "app" | "end-user" | "script";

export function objectHref(kind: Openable, id: string): string {
  return kind === "group" || kind === "user-group" ? `#/${kind}s/${id}` : `#/${kind}/${id}`;
}
