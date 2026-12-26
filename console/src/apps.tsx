// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Apps: the catalog and everything about apps in one place (docs/design/app-lifecycle-and-internal-app-store.md,
// "Console flow"): Catalog (every app with its versions, approval rule and policies, and the views of what
// waits for a person: versions to approve, groups behind, paused rollouts, App Store requests), Add apps (what
// the feeds offer, the former Package browser), Installed, Web apps, App control and the agent packages.
// Each app has its own page (#/app/<id>) with its uploaded versions, the feeds it is kept up to date from
// (versions, approval, rollout) and the policies that use it.
import { GamesPage } from "./games";
import { ForceInstall } from "./forceInstall";
import { Fragment, useEffect, useState } from "react";
import { AppWindow, ChevronDown, ChevronRight, CircleSlash, CloudDownload, ExternalLink, FileMinus, FileSliders, Info, Link2, ListChecks, Pencil, Plus, RefreshCw, Save, Send, ShieldBan, ShieldCheck, Split, X, Zap } from "lucide-react";
import { api } from "./api";
import { AppIcon, InstalledIcon } from "./appIcon";
import { ModeChoice } from "./policyAppRow";
import { AgentPackagesPage } from "./agentPackages";
import { ApkUpload, DesktopPackages, fail, InstalledApps, LinkPanel, Msg, useLoad, type Flash, type InstalledApp } from "./pages";
import { Empty, Note, PlatformIcon, platformLabel, Section, Status } from "./ui";
import { mayOpen } from "./navTree";
import { fmtDateTime, t, tj, tn } from "./i18n";
import { appCategoryKey, appCategoryLabel, categoryCounts } from "./packageCategories";
import { usePaged } from "./readable";
import { ArchiveUpload } from "./archiveUpload";
import { AppUpdateDetail, ImportList, installOnlyKind, PausedRollouts, WaitingVersions, type Feed, type Source } from "./appUpdates";
import { ruleOf } from "./approvalFollow";
import { BulkAddDialog, BulkRemoveDialog, BulkRuleDialog, BulkUrgentDialog } from "./bulkDialogs";
import { daysLeft, isWorkload, tickedEntries, versionNews, type OpenVersion } from "./bulkApps";
import { movable, reach, type OutdatedApp } from "./outdated";
import { OutdatedApps } from "./outdatedApps";
import { pickRows, SelectionBar, useKeptPicks } from "./selection";
import { fmtNumber } from "./i18n";
import { StoreRequests } from "./storeRequests";
import { AppTemplates } from "./appTemplates";
import { PackageBrowser } from "./packageBrowser";
import { WebAppsPage } from "./webApps";
import { AppControlPage } from "./appControl";
import { AppApprovalSection, type AppApproval, type Install } from "./appApproval";
import { ConflictsOf } from "./appDependencies";
import { AppFileTree } from "./appFileTree";
import { AppProvenanceSection, UsualOriginSection } from "./appProvenance";
import { feedPackage, PackageName, packageText } from "./feedPackage";
import { catalogEntries, type Entry, type Family } from "./appFamilies";
import { RowMenu, type MenuItem } from "./rowMenu";
import { OtherPlatforms, PackageChoiceDialog, UntrackDialog } from "./trackedApps";
import { isGuestTools } from "./virtualMachines";
import { RemoveAppButton } from "./removeApp";
import { WaitingPackages } from "./packageJobs";

type Go = (r: string) => void;

/** A policy whose newest version uses the app. */
export interface PolicyRef {
  id: string;
  name: string;
  version: number;
  /** Its draft takes the app out: devices keep it until the draft is published. */
  removed_in_draft?: boolean;
}

export interface CatalogApp {
  id: string;
  name: string;
  identifier: string;
  platform: string;
  description?: string | null;
  category?: string | null;
  publisher?: string | null;
  details_edited_by?: string | null;
  details_edited_at?: string | null;
  latest_version_code?: number | null;
  icon_sha256?: string | null;
  sources?: Source[];
  policies?: PolicyRef[];
  /** Policies it goes into once a version is approved. */
  waiting_policies?: {
    source_id: string;
    policy_id: string;
    policy_name: string;
    mode?: string;
    /** `waiting`, or `failed` with the reason in `error`. */
    status: string;
    error?: string | null;
    /** The newest version nobody decided on yet. */
    version?: string | null;
    version_status?: string | null;
    ready_at?: string | null;
  }[];
  blocked?: AppBlock[];
  /** The same app on other platforms and feeds has the same key. */
  family?: Family | null;
  /** Set when it came from a feed and is no longer tracked. */
  untracked_at?: string | null;
}

/** The parts of Apps that are not the catalog (navTree.ts lists them in the sidebar). */
const APP_PARTS = ["add", "installed", "games", "web", "control", "agent"];

/** The views of the catalog, at `#/apps/<view>`: what waits for a person. */
const VIEWS = ["waiting", "behind", "paused", "requests"] as const;
type View = "" | (typeof VIEWS)[number];

/** Old addresses of pages that moved under Apps, and where they go now (`null` = not an old one). */
export function appsRedirect(route: string): string | null {
  const [page, ...rest] = route.split("/");
  switch (page) {
    case "app-updates":
      return "apps/waiting";
    case "apps":
      // Updates was a page of its own.
      return rest[0] === "updates" ? "apps/waiting" : null;
    case "packages":
      return "apps/add";
    case "web-apps":
      return "apps/web";
    case "app-control":
      return ["apps", "control", ...rest].join("/");
    default:
      return null;
  }
}

/** Apps, at `#/apps/<part>/…`. */
export function AppsPage({ args, go, can }: { args: string[]; go: Go; can: (perm: string) => boolean }) {
  switch (APP_PARTS.find((x) => x === args[0])) {
    case "add":
      return <AddApps go={go} />;
    case "installed":
      return <InstalledApps go={go} />;
    case "games":
      return <GamesPage can={can} />;
    case "web":
      return <WebAppsPage />;
    case "control":
      // App control keeps its own addresses below apps/control.
      return <AppControlPage go={(r) => go(r.replace(/^app-control/, "apps/control"))} args={args.slice(1)} />;
    case "agent":
      return <AgentPackagesPage can={can} />;
    default:
      return <Catalog go={go} can={can} view={VIEWS.find((v) => v === args[0]) ?? ""} />;
  }
}

function waitingNames(apps: CatalogApp[]): string[] {
  return [...new Set(apps.flatMap((a) => a.waiting_policies ?? []).filter((w) => w.status === "waiting").map((w) => w.policy_name))];
}

/** An app's policies in the catalog: "No policy" only when it doesn't wait for one either. */
function PolicyCell({ apps, go }: { apps: CatalogApp[]; go: Go }) {
  const list = [...new Map(apps.flatMap((a) => a.policies ?? []).map((p) => [p.id, p])).values()];
  return (
    <>
      {(list.length > 0 || waitingNames(apps).length === 0) && <PolicyLinks list={list} go={go} most={2} />}
      <WaitingPolicies apps={apps} />
    </>
  );
}

/** The policies an app, or the packages shown as one app, go into once a version is approved. */
function WaitingPolicies({ apps }: { apps: CatalogApp[] }) {
  const names = waitingNames(apps);
  if (!names.length) return null;
  return <div className="muted small-text">{t("Waiting for an approved version: {policies}", { policies: names.join(", ") })}</div>;
}

/** Links to the policies that use an app. With more than `most`, the rest is a count naming them. */
export function PolicyLinks({ list, go, most = Infinity }: { list?: PolicyRef[]; go: Go; most?: number }) {
  if (!list?.length) return <span className="muted">{t("No policy")}</span>;
  const shown = list.length > most ? list.slice(0, most) : list;
  const rest = list.slice(shown.length).map((p) => p.name);
  const leaving = list.filter((p) => p.removed_in_draft).map((p) => p.name);
  return (
    <>
    <span className="chips">
      {shown.map((p) =>
        mayOpen(`#/policy/${p.id}`) ? (
          <a
            key={p.id}
            className="chip"
            href={`#/policy/${p.id}`}
            title={p.name}
            onClick={(e) => {
              e.preventDefault();
              e.stopPropagation();
              go(`policy/${p.id}`);
            }}
          >
            <FileSliders size={12} aria-hidden="true" /> <span className="chip-text">{p.name}</span>
          </a>
        ) : (
          <span key={p.id} className="chip" title={p.name}>
            <FileSliders size={12} aria-hidden="true" /> <span className="chip-text">{p.name}</span>
          </span>
        ),
      )}
      {rest.length > 0 && (
        <span className="muted small-text" title={rest.join("\n")}>
          {t("{n} more", { n: rest.length })}
        </span>
      )}
    </span>
    {leaving.length > 0 && <div className="muted small-text">{t("Removed in a draft that isn't published yet: {policies}", { policies: leaving.join(", ") })}</div>}
    </>
  );
}

/** A block list the app is on. */
export interface AppBlock {
  list_id: string;
  list_name: string;
  entry_id: string;
  published: boolean;
}

interface Moved {
  id: string;
  name: string;
  version: number;
  groups: number;
}

/** What a block or unblock did, in words. */
export function blockResult(name: string, list: string, published: boolean, moved: Moved[], blocked: boolean): string {
  if (!published) return t("{name} changed on the list {list}, which has other unpublished changes: publish it under App control to apply.", { name, list });
  if (moved.length === 0)
    return blocked
      ? t("{name} is on the block list {list}. No policy uses that list yet: add it to a policy's app control setting.", { name, list })
      : t("{name} is off the block list {list}.", { name, list });
  const policies = moved.map((m) => `${m.name} v${m.version}`).join(", ");
  return blocked ? t("{name} blocked through {list}; updated {policies}.", { name, list, policies }) : t("{name} unblocked; updated {policies}.", { name, list, policies });
}

/** The catalog's filters over its entries. An entry stays whole when one of its packages matches the
 * text, the category or Blocked; the platform takes its other packages out; "Not in a policy" means none of them is. */
export function filterEntries(entries: Entry<CatalogApp>[], f: { q: string; platform: string; show: string; category: string; policy?: string }): Entry<CatalogApp>[] {
  const q = f.q.trim().toLowerCase();
  return entries
    .map((e) => (f.platform ? { ...e, members: e.members.filter((a) => a.platform === f.platform) } : e))
    .filter(
      (e) =>
        e.members.length > 0 &&
        (f.show !== "blocked" || e.members.some((a) => a.blocked?.length)) &&
        (f.show !== "unused" || e.members.every((a) => !a.policies?.length)) &&
        (!f.policy || e.members.some((a) => a.policies?.some((p) => p.id === f.policy))) &&
        (!f.category || e.members.some((a) => (appCategoryKey(a.category) || "none") === f.category)) &&
        (!q || e.members.some((a) => `${e.name} ${a.name} ${packageText(a)}`.toLowerCase().includes(q))),
    );
}

/** How new versions of an app's packages are approved; "Different rules" when they don't agree. */
function ApprovalCell({ apps }: { apps: CatalogApp[] }) {
  const rules = [...new Map(apps.flatMap((a) => a.sources ?? []).map((s) => [`${ruleOf(s)} ${!!s.approval_follows}`, s])).values()];
  if (rules.length === 0) return <span className="muted">—</span>;
  if (rules.length > 1) return <span title={rules.map((s) => ruleOf(s)).join(" · ")}>{t("Different rules")}</span>;
  const [s] = rules;
  return s.approval_follows ? (
    <>
      {t("Server setting")}
      <div className="muted small-text">{ruleOf(s)}</div>
    </>
  ) : (
    <>{ruleOf(s)}</>
  );
}

/** The approved version, and what waits: for a decision, in quarantine, in a group, or because a rollout stands still. */
function VersionCell({ apps, open, outdated }: { apps: CatalogApp[]; open: OpenVersion[]; outdated: OutdatedApp[] }) {
  const news = versionNews(apps, open, outdated);
  const approved = [...new Set(apps.map((a) => a.sources?.[0]?.approved_version).filter((v) => v))];
  const tracked = apps.some((a) => a.sources?.length);
  const list = (v: OpenVersion[]) => [...new Set(v.map((x) => x.version))];
  const days = daysLeft(news.quarantined?.ready_at);
  const groups = new Set(news.behind.map((b) => b.group_id)).size;
  return (
    <div className="version-cell">
      {approved.length > 0 && (
        <div title={approved.length > 1 ? approved.join(", ") : undefined}>
          <span className="mono">{approved[0]}</span>
          {approved.length > 1 && <span className="muted small-text"> {t("and {n} more", { n: approved.length - 1 })}</span>}
        </div>
      )}
      {approved.length === 0 && tracked && <div className="muted">{t("No approved version yet")}</div>}
      {news.halted && (
        <div title={news.halted}>
          <Status value="failed" label={t("Rollout paused")} />
        </div>
      )}
      {news.review.length > 0 && <Status value="unsupported" label={t("{version} needs review", { version: list(news.review).slice(0, 2).join(", ") })} />}
      {news.ready.length > 0 && <Status value="pending" label={t("{version} ready for approval", { version: list(news.ready).slice(0, 2).join(", ") })} />}
      {news.quarantined && (
        <div className="muted small-text">
          {days === null
            ? t("{version} in quarantine", { version: news.quarantined.version })
            : tn(days, "{version} in quarantine, {n} day left", "{version} in quarantine, {n} days left", { version: news.quarantined.version })}
        </div>
      )}
      {groups > 0 && <div className="muted small-text">{tn(groups, "{n} group on an older version", "{n} groups on an older version")}</div>}
    </div>
  );
}

/** The catalog: every app once, with its versions, approval rule and policies, filters, and actions for one app
 * or all that are ticked. The buttons on top open the lists of what waits for a person. */
function Catalog({ go, can, view }: { go: Go; can: (perm: string) => boolean; view: View }) {
  const [apps, err, reloadApps] = useLoad<CatalogApp[]>("/apps");
  const [open, , reloadOpen] = useLoad<{ items: OpenVersion[] }>("/app-updates/versions?status=unapproved&limit=1000");
  const [outdated, , reloadOutdated] = useLoad<{ items: OutdatedApp[] }>("/app-updates/outdated");
  const [requests, , reloadRequests] = useLoad<unknown[]>("/store-requests?limit=200&state=pending");
  const reload = () => {
    reloadApps();
    reloadOpen();
    reloadOutdated();
  };
  // Another view may have changed what the others count.
  useEffect(() => {
    if (apps) reload();
    if (requests) reloadRequests();
  }, [view]);
  const [policy, setPolicy] = useState("");
  const [picked, setPicked] = useKeptPicks<CatalogApp>("catalog");
  const [bulk, setBulk] = useState<"add" | "remove" | "rule" | "urgent" | null>(null);
  const mayPublish = can("policy.publish");
  const mayRule = can("app.feed.manage");
  const mayUrgent = mayPublish && can("app.update.approve") && can("group.assign");
  const mayPick = mayPublish || mayRule;
  const [q, setQ] = useState("");
  const [platform, setPlatform] = useState("");
  const [show, setShow] = useState("");
  const [category, setCategory] = useState("");
  const [adding, setAdding] = useState<CatalogApp | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState<string[]>([]);
  const [choosing, setChoosing] = useState<{ name: string; apps: CatalogApp[] } | null>(null);
  const entries = catalogEntries(apps ?? []);
  const groups = filterEntries(entries, { q, platform, show, category, policy });
  const paged = usePaged(groups, "catalogApps");
  const ticked = tickedEntries(entries, picked);
  const pick = (list: CatalogApp[], on: boolean) => setPicked(pickRows(picked, list, (a) => a.id, on));
  const isPicked = (list: CatalogApp[]) => list.length > 0 && list.every((a) => picked.has(a.id));
  const closeBulk = () => {
    setBulk(null);
    // As they are now: an action may have changed them.
    setPicked((p) => new Map((apps ?? []).filter((a) => p.has(a.id)).map((a) => [a.id, a])));
  };
  const check = async () => {
    setMsg(null);
    try {
      const r = await api.post<Record<string, number>>("/app-updates/run");
      setMsg(t("Checked: {approved} approved, {rolled_out} rolled out, {withdrawn} withdrawn, {needs_review} need review.", { approved: r.approved, rolled_out: r.rolled_out, withdrawn: r.withdrawn, needs_review: r.needs_review }));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const approve = async (list: OpenVersion[]) => {
    try {
      await api.post("/app-updates/versions/decide", { decision: "approve", items: list.map((v) => ({ source_id: v.source_id, version: v.version })) });
      setMsg(tn(list.length, "{n} version approved.", "{n} versions approved."));
    } catch (e) {
      setMsg(fail(e));
    }
    reload();
  };
  const update = async (list: OutdatedApp[]) => {
    const { apps: n, groups: g } = reach(list);
    const ask = [
      tn(n, "Update {n} app to its newest approved version?", "Update {n} apps to their newest approved versions?"),
      tn(g, "The devices of {n} device group install it within their update schedule.", "The devices of {n} device groups install them within their update schedule."),
    ].join(" ");
    if (!confirm(ask)) return;
    try {
      const r = await api.post<{ moved: unknown[] }>("/app-updates/update", { items: list.map((x) => ({ source_id: x.source_id, group_id: x.group_id, version: x.newest_version })) });
      setMsg(tn(r.moved.length, "{n} update rolled out.", "{n} updates rolled out."));
    } catch (e) {
      setMsg(fail(e));
    }
    reload();
  };
  const [opened, setOpened] = useState<string[]>([]);
  const toggle = (k: string) => setOpened(opened.includes(k) ? opened.filter((x) => x !== k) : [...opened, k]);
  const [untrack, setUntrack] = useState<{ name: string; apps: CatalogApp[] } | null>(null);
  const platforms = [...new Set((apps ?? []).map((a) => a.platform))];
  const isBlocked = (a: CatalogApp) => (a.blocked?.length ?? 0) > 0;
  /** Block (`on`) or unblock an app: every package of it given, after one question. */
  const block = async (name: string, list: CatalogApp[], on: boolean) => {
    const platformNames = [...new Set(list.map((a) => platformLabel(a.platform)))].join(", ");
    const ask = on
      ? t("Block {name} on {platform} devices? It goes on a block list, and the policies that use the list get a new version.", { name, platform: platformNames })
      : t("Unblock {name}? It comes off its block list, and the policies that use the list get a new version.", { name });
    if (!confirm(ask)) return;
    setBusy(list.map((a) => a.id));
    const done: string[] = [];
    try {
      for (const a of list) {
        if (on) {
          const r = await api.post<{ list_name: string; published: boolean; policies: Moved[] }>(`/apps/${a.id}/block`, {});
          done.push(blockResult(a.name, r.list_name, r.published, r.policies, true));
        } else {
          const r = await api.del<{ lists: { list_name: string; published: boolean; policies: Moved[] }[] }>(`/apps/${a.id}/block`);
          done.push(...r.lists.map((l) => blockResult(a.name, l.list_name, l.published, l.policies, false)));
        }
      }
      setMsg([...new Set(done)].join(" "));
    } catch (e) {
      // What was done before it failed stays done: say both.
      setMsg({ error: [...new Set(done), (e as Error).message].join(" ") });
    } finally {
      setBusy([]);
      reload();
    }
  };
  const separate = async (a: CatalogApp) => {
    try {
      await api.put(`/apps/${a.id}/family`, { separate: true });
      setMsg(t("{name} from {feed} is now an entry of its own.", { name: a.name, feed: a.sources?.[0]?.feed_name ?? platformLabel(a.platform) }));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  /** Add to policy, and the rest behind one button: for one package, or for all of an entry. */
  const actions = (name: string, list: CatalogApp[], member = false) => {
    const addable = list.filter((a) => !a.untracked_at && !isWorkload(a));
    const free = list.filter((a) => !isBlocked(a));
    const blocked = list.filter(isBlocked);
    const news = versionNews(list, open?.items ?? [], outdated?.items ?? []);
    const late = movable(news.behind);
    const toPolicy = () => (addable.length === 1 ? setAdding(addable[0]) : setChoosing({ name, apps: addable }));
    // What waits for a person comes first; adding to a policy is then in the menu.
    const main =
      news.ready.length > 0 && can("app.update.approve")
        ? { icon: ShieldCheck, label: news.ready.length === 1 ? t("Approve {version}", { version: news.ready[0].version }) : tn(news.ready.length, "Approve {n} version", "Approve {n} versions"), run: () => void approve(news.ready) }
        : late.length > 0 && mayPublish && can("group.assign")
          ? { icon: Send, label: tn(new Set(late.map((x) => x.group_id)).size, "Update {n} group", "Update {n} groups"), run: () => void update(late) }
          : null;
    const items: MenuItem[] = [];
    if (main && addable.length) items.push({ label: t("Add to policy"), icon: Plus, run: toPolicy });
    if (list.length === 1) items.push({ label: t("Open"), icon: ExternalLink, run: () => go(`app/${list[0].id}`) });
    if (free.length) items.push({ label: t("Block"), icon: ShieldBan, title: t("Stop this app from running on devices"), run: () => void block(name, free, true) });
    if (blocked.length)
      items.push({
        label: t("Unblock"),
        icon: ShieldCheck,
        title: t("Blocked through {lists}", { lists: [...new Set(blocked.flatMap((a) => a.blocked!.map((b) => b.list_name)))].join(", ") }),
        run: () => void block(name, blocked, false),
      });
    if (member) items.push({ label: t("Show separately"), icon: Split, title: t("Give this package an entry of its own in the catalog"), run: () => void separate(list[0]) });
    if (list.some((a) => a.sources?.length))
      items.push({ label: t("Untrack"), icon: CircleSlash, title: t("Stop fetching and approving new versions of this app"), run: () => setUntrack({ name, apps: list }) });
    return (
      <div className="row-actions">
        {main ? (
          <button className="primary" onClick={main.run}>
            <main.icon size={16} aria-hidden="true" /> {main.label}
          </button>
        ) : (
          <button disabled={addable.length === 0} onClick={toPolicy}>
            <Plus size={16} aria-hidden="true" /> {t("Add to policy")}
          </button>
        )}
        <RowMenu label={t("More actions for {name}", { name: member ? feedPackage(list[0]).pkg : name })} items={items} disabled={list.some((a) => busy.includes(a.id))} />
      </div>
    );
  };
  /** A package of an entry that has several. */
  const packageRow = (a: CatalogApp, entry: Entry<CatalogApp>) => (
    <tr key={a.id} className="click app-member" onClick={() => go(`app/${a.id}`)}>
      {mayPick && (
        <td onClick={(e) => e.stopPropagation()}>
          <input type="checkbox" aria-label={t("Select {name}", { name: packageText(a) })} checked={isPicked([a])} onChange={(e) => pick([a], e.target.checked)} />
        </td>
      )}
      <td>
        <div className="device-cell">
          <a href={`#/app/${a.id}`} onClick={(e) => e.stopPropagation()}>
            <span className="mono" title={a.identifier}>
              {feedPackage(a).pkg}
            </span>
          </a>
          {isBlocked(a) && <Status value="failed" label={t("Blocked")} />}
          {a.untracked_at && <Status value="retired" label={t("No longer tracked")} />}
        </div>
        <div className="muted small-text">
          {[feedPackage(a).feed, a.name !== entry.name && a.name, entry.unsure && a.publisher].filter(Boolean).join(" · ")}
        </div>
      </td>
      <td>
        <span className="device-cell">
          <PlatformIcon platform={a.platform} size={16} /> {platformLabel(a.platform)}
        </span>
      </td>
      <td>
        <VersionCell apps={[a]} open={open?.items ?? []} outdated={outdated?.items ?? []} />
      </td>
      <td>
        <ApprovalCell apps={[a]} />
      </td>
      <td>
        <PolicyCell apps={[a]} go={go} />
      </td>
      <td onClick={(e) => e.stopPropagation()}>{actions(a.name, [a], true)}</td>
    </tr>
  );
  const entryRow = (g: Entry<CatalogApp>) => {
    const one = g.members.length === 1 ? g.members[0] : null;
    const shown = opened.includes(g.key);
    const feeds = [...new Set(g.members.map((m) => feedPackage(m).feed ?? feedPackage(m).pkg))];
    const icon = g.members.find((m) => m.icon_sha256) ?? g.members[0];
    const blocked = g.members.filter(isBlocked).length;
    return (
      <Fragment key={g.key}>
        <tr className="click" onClick={() => (one ? go(`app/${one.id}`) : toggle(g.key))}>
          {mayPick && (
            <td onClick={(e) => e.stopPropagation()}>
              <input
                type="checkbox"
                aria-label={t("Select {name}", { name: g.name })}
                ref={(el) => {
                  if (el) el.indeterminate = !isPicked(g.members) && g.members.some((m) => picked.has(m.id));
                }}
                checked={isPicked(g.members)}
                onChange={(e) => pick(g.members, e.target.checked)}
              />
            </td>
          )}
          <td>
            <div className="device-cell app-entry">
              {one ? (
                <span className="entry-toggle" />
              ) : (
                <button className="icon-only entry-toggle" aria-expanded={shown} aria-label={t("Show the packages of {name}", { name: g.name })} onClick={(e) => (e.stopPropagation(), toggle(g.key))}>
                  {shown ? <ChevronDown size={16} aria-hidden="true" /> : <ChevronRight size={16} aria-hidden="true" />}
                </button>
              )}
              <span className="row-icon">
                <AppIcon appId={icon.id} sha={icon.icon_sha256} size={20} />
              </span>
              <div>
                <div className="device-cell">
                  {one ? (
                    <a href={`#/app/${one.id}`} onClick={(e) => e.stopPropagation()}>
                      <strong>{g.name}</strong>
                    </a>
                  ) : (
                    <strong>{g.name}</strong>
                  )}
                  {blocked > 0 && <Status value="failed" label={blocked === g.members.length ? t("Blocked") : t("Partly blocked")} />}
                  {g.members.every((m) => m.untracked_at) && <Status value="retired" label={t("No longer tracked")} />}
                </div>
                <div className="muted small-text">
                  {one ? <PackageName app={one} /> : feeds.length > 4 ? `${feeds.slice(0, 3).join(" · ")} · ${t("{n} more", { n: feeds.length - 3 })}` : feeds.join(" · ")}
                </div>
              </div>
            </div>
          </td>
          <td>
            {[...new Set(g.members.map((m) => m.platform))].map((p) => (
              <span key={p} className="device-cell">
                <PlatformIcon platform={p} size={16} /> {platformLabel(p)}
              </span>
            ))}
          </td>
          <td>
            <VersionCell apps={g.members} open={open?.items ?? []} outdated={outdated?.items ?? []} />
          </td>
          <td>
            <ApprovalCell apps={g.members} />
          </td>
          <td>
            <PolicyCell apps={g.members} go={go} />
          </td>
          <td onClick={(e) => e.stopPropagation()}>{actions(g.name, g.members)}</td>
        </tr>
        {shown && !one && g.members.map((m) => packageRow(m, g))}
        {shown && !one && g.unsure && (
          <tr className="app-member">
            <td colSpan={mayPick ? 7 : 6} className="muted small-text">
              {t("These packages have the same name, but their feeds name different makers. If one is another app, choose Show separately in its menu.")}
            </td>
          </tr>
        )}
      </Fragment>
    );
  };
  const pageApps = paged.page.flatMap((g) => g.members);
  const policiesUsed = [...new Map((apps ?? []).flatMap((a) => a.policies ?? []).map((p) => [p.id, p.name])).entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const halted = (apps ?? []).flatMap((a) => a.sources ?? []).filter((s) => s.halted_reason).length;
  const count = {
    "": apps ? entries.length : undefined,
    waiting: open?.items.filter((v) => v.status === "ready" || v.status === "needs_review").length,
    behind: outdated?.items.length,
    paused: apps ? halted : undefined,
    requests: requests?.length,
  };
  const strip = (
    <div role="navigation" className="view-strip" aria-label={t("Show")}>
      {(
        [
          ["", t("All apps")],
          ["waiting", t("Waiting for approval")],
          ["behind", t("Behind in a group")],
          ["paused", t("Rollout paused")],
          ["requests", t("App Store requests")],
        ] as [View, string][]
      ).map(([id, label]) => (
        <a key={id} href={id ? `#/apps/${id}` : "#/apps"} className={id === view ? "sel" : ""} aria-current={id === view ? "page" : undefined}>
          {label} {count[id] !== undefined && <span className={id && count[id] ? "view-count some" : "view-count"}>{fmtNumber(count[id]!)}</span>}
        </a>
      ))}
    </div>
  );
  if (view)
    return (
      <>
        {strip}
        {view === "waiting" && <WaitingVersions onChanged={reload} />}
        {view === "behind" && (outdated?.items.length === 0 ? <Section title={t("Behind the approved version")} icon={Send}><Empty icon={ShieldCheck}>{t("Every device group has the newest approved versions.")}</Empty></Section> : <OutdatedApps stamp={null} onChanged={reload} />)}
        {view === "paused" && <PausedRollouts sources={apps?.flatMap((a) => a.sources ?? []) ?? null} />}
        {view === "requests" && <StoreRequests go={go} />}
      </>
    );
  return (
    <>
      {strip}
      <Section
        title={<>{t("Apps")} {apps && <span className="muted">({entries.length})</span>}</>}
        icon={AppWindow}
        actions={
          <>
            {can("app.update.approve") && (
              <button onClick={() => void check()}>
                <RefreshCw size={16} aria-hidden="true" /> {t("Check now")}
              </button>
            )}
            <button className="primary" onClick={() => go("apps/add")} title={t("Pick apps from your feeds to track, or upload a package")}>
              <Plus size={16} aria-hidden="true" /> {t("Add to tracked apps")}
            </button>
          </>
        }
      >
        <Err msg={err} />
        {apps && (apps.length > 0 || show === "seen") && (
          <div className="row filters">
            <input aria-label={t("Filter apps")} placeholder={t("Filter by name or package")} value={q} onChange={(e) => setQ(e.target.value)} />
            {(platforms.length > 1 || show === "seen") && (
              <select aria-label={t("Platform")} value={platform} onChange={(e) => setPlatform(e.target.value)}>
                <option value="">{t("All platforms")}</option>
                {(show === "seen" ? ALL_PLATFORMS : platforms).map((p) => (
                  <option key={p} value={p}>
                    {platformLabel(p)}
                  </option>
                ))}
              </select>
            )}
            {show !== "seen" && (apps ?? []).some((a) => appCategoryKey(a.category)) && (
              <select aria-label={t("Category")} value={category} onChange={(e) => setCategory(e.target.value)}>
                <option value="">{t("All categories")}</option>
                {categoryCounts(apps ?? [], (a) => appCategoryKey(a.category), appCategoryLabel(apps ?? [], (a) => a.category)).map((c) => (
                  <option key={c.category} value={c.category}>
                    {c.label} ({c.count})
                  </option>
                ))}
              </select>
            )}
            {show !== "seen" && policiesUsed.length > 0 && (
              <select aria-label={t("Policy")} value={policy} onChange={(e) => setPolicy(e.target.value)}>
                <option value="">{t("All policies")}</option>
                {policiesUsed.map(([id, name]) => (
                  <option key={id} value={id}>
                    {name}
                  </option>
                ))}
              </select>
            )}
            <select aria-label={t("Show")} value={show} onChange={(e) => setShow(e.target.value)}>
              <option value="">{t("All apps")}</option>
              <option value="blocked">{t("Blocked")}</option>
              <option value="unused">{t("Not in a policy")}</option>
              <option value="seen">{t("Seen on devices, not in the catalog")}</option>
            </select>
          </div>
        )}
        <Msg msg={msg} />
        {show === "seen" && <SeenOnDevices q={q} platform={platform} go={go} onAdded={reload} />}
        {show !== "seen" && (
          <SelectionBar
            count={ticked.length}
            onPage={ticked.filter((e) => paged.page.some((g) => g.key === e.key)).length}
            onClear={() => setPicked(new Map())}
            matching={groups.length}
            onAll={isPicked(pageApps) ? () => pick(groups.flatMap((g) => g.members), true) : undefined}
          >
            {mayPublish && (
              <>
                <button className="primary" onClick={() => setBulk("add")}>
                  <Plus size={16} aria-hidden="true" /> {t("Add to policy")}
                </button>
                <button onClick={() => setBulk("remove")}>
                  <FileMinus size={16} aria-hidden="true" /> {t("Remove from policy")}
                </button>
              </>
            )}
            {mayRule && (
              <button onClick={() => setBulk("rule")}>
                <ShieldCheck size={16} aria-hidden="true" /> {t("Approval rule")}
              </button>
            )}
            {mayUrgent && (
              <button className="danger" onClick={() => setBulk("urgent")}>
                <Zap size={16} aria-hidden="true" /> {t("Urgent deployment")}
              </button>
            )}
          </SelectionBar>
        )}
        {show !== "seen" && groups.length > 0 && (
          <div className="table-scroll">
            <table className="app-catalog">
              <thead>
                <tr>
                  {mayPick && (
                    <th>
                      <input type="checkbox" aria-label={t("Select all on this page")} checked={isPicked(pageApps)} onChange={(e) => pick(pageApps, e.target.checked)} />
                    </th>
                  )}
                  <th>{t("App")}</th>
                  <th>{t("Platform")}</th>
                  <th>{t("Versions")}</th>
                  <th>{t("Approval of new versions")}</th>
                  <th>{t("Policies")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {paged.page.map(entryRow)}
              </tbody>
            </table>
          </div>
        )}
        {show !== "seen" && paged.pager}
        {apps?.length === 0 && show !== "seen" && (
          <Empty icon={AppWindow}>
            {tj("No apps yet. {add} from your feeds or upload a package.", {
              add: (
                <a href="#/apps/add" onClick={(e) => (e.preventDefault(), go("apps/add"))}>
                  {t("Add apps")}
                </a>
              ),
            })}
          </Empty>
        )}
        {apps && apps.length > 0 && show !== "seen" && groups.length === 0 && <Empty icon={AppWindow}>{t("No apps match.")}</Empty>}
        {apps?.length === 0 && show !== "seen" && (
          <p className="hint">
            <button className="link" onClick={() => setShow("seen")}>
              {t("Show apps seen on devices")}
            </button>
          </p>
        )}
      </Section>
      <WaitingPackages can={can("app.upload")} onRead={reload} />
      {choosing && (
        <PackageChoiceDialog
          name={choosing.name}
          apps={choosing.apps}
          onClose={() => setChoosing(null)}
          onChoose={(a) => {
            setChoosing(null);
            setAdding(a);
          }}
        />
      )}
      {bulk === "add" && <BulkAddDialog ticked={ticked} catalog={apps ?? []} go={go} onClose={closeBulk} onDone={reload} />}
      {bulk === "remove" && <BulkRemoveDialog ticked={ticked} go={go} onClose={closeBulk} onDone={reload} />}
      {bulk === "rule" && <BulkRuleDialog ticked={ticked} onClose={closeBulk} onDone={reload} />}
      {bulk === "urgent" && <BulkUrgentDialog ticked={ticked} onClose={closeBulk} onDone={reload} />}
      {adding && <AddToPolicyDialog app={adding} go={go} onClose={() => setAdding(null)} onDone={reload} />}
      {untrack && (
        <UntrackDialog
          name={untrack.name}
          apps={untrack.apps}
          ticked={untrack.apps.map((a) => a.id)}
          onClose={() => setUntrack(null)}
          onDone={(m) => {
            setUntrack(null);
            setMsg(m);
            reload();
          }}
        />
      )}
    </>
  );
}

const ALL_PLATFORMS = ["windows", "linux", "android", "freebsd"];

/** The catalog's "Seen on devices" filter: apps devices report that no catalog app stands for and
 * no feed package is linked to (`GET /api/v1/installed-apps?not_in_catalog=true`). **Add to catalog**
 * files one without a feed (`POST /api/v1/installed-apps/catalog`), **Link to package** tracks it from a
 * feed, and **Block** adds it and puts it on its platform's block list. */
function SeenOnDevices({ q, platform, go, onAdded }: { q: string; platform: string; go: Go; onAdded: () => void }) {
  const [search, setSearch] = useState("");
  useEffect(() => {
    const id = setTimeout(() => setSearch(q.trim()), 300);
    return () => clearTimeout(id);
  }, [q]);
  const params = new URLSearchParams({ not_in_catalog: "true" });
  if (platform) params.set("platform", platform);
  if (search) params.set("q", search);
  const [rows, err, reload] = useLoad<InstalledApp[]>(`/installed-apps?${params}`);
  const paged = usePaged(rows, "seenApps");
  const [linking, setLinking] = useState<string | null>(null);
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  const key = (a: InstalledApp) => `${a.platform}/${a.app_key}`;
  const toCatalog = (a: InstalledApp) => api.post<{ app: CatalogApp }>("/installed-apps/catalog", { platform: a.platform, app_key: a.app_key });
  const add = async (a: InstalledApp) => {
    setBusy(key(a));
    try {
      const r = await toCatalog(a);
      onAdded();
      go(`app/${r.app.id}`);
    } catch (e) {
      setMsg(fail(e));
      setBusy("");
    }
  };
  const block = async (a: InstalledApp) => {
    if (!confirm(t("Block {name} on {platform} devices? It goes on a block list, and the policies that use the list get a new version.", { name: a.name, platform: platformLabel(a.platform) }))) return;
    setBusy(key(a));
    try {
      const { app } = await toCatalog(a);
      const r = await api.post<{ list_name: string; published: boolean; policies: Moved[] }>(`/apps/${app.id}/block`, {});
      setMsg(blockResult(app.name, r.list_name, r.published, r.policies, true));
      onAdded();
      reload();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy("");
    }
  };
  return (
    <>
      <p className="hint">{t("Apps devices report that the catalog doesn't hold yet. Add one to give it details, put it in a policy or block it; link it to a feed package to keep it up to date.")}</p>
      <Err msg={err} />
      <Msg msg={msg} />
      {rows && rows.length === 0 && <Empty icon={ListChecks}>{t("Every app devices report is in the catalog.")}</Empty>}
      {rows && rows.length > 0 && (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>{t("App")}</th>
                <th>{t("Platform")}</th>
                <th>{t("Devices")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {paged.page.map((a) => (
                <Fragment key={key(a)}>
                  <tr>
                    <td>
                      <span className="device-cell">
                        <InstalledIcon platform={a.platform} name={a.name} icon={a.icon} />
                        <strong>{a.name}</strong>
                      </span>
                      {a.publisher && <div className="muted small-text">{a.publisher}</div>}
                      <div className="mono small-text">{a.app_key}</div>
                    </td>
                    <td>
                      <span className="device-cell">
                        <PlatformIcon platform={a.platform} size={16} /> {platformLabel(a.platform)}
                      </span>
                    </td>
                    <td>
                      {a.devices}
                      {a.versions.length > 1 && <div className="muted small-text">{tn(a.versions.length, "{n} version", "{n} versions")}</div>}
                    </td>
                    <td>
                      <div className="row">
                        <button disabled={busy === key(a)} onClick={() => void add(a)}>
                          <Plus size={16} aria-hidden="true" /> {t("Add to catalog")}
                        </button>
                        {(a.platform === "windows" || a.platform === "linux") && (
                          <button onClick={() => setLinking(linking === key(a) ? null : key(a))}>
                            <Link2 size={16} aria-hidden="true" /> {t("Link to package")}
                          </button>
                        )}
                        <button disabled={busy === key(a)} onClick={() => void block(a)} title={t("Stop this app from running on devices")}>
                          <ShieldBan size={16} aria-hidden="true" /> {t("Block")}
                        </button>
                        <RemoveAppButton app={a} />
                      </div>
                    </td>
                  </tr>
                  {linking === key(a) && (
                    <tr>
                      <td colSpan={4}>
                        <LinkPanel
                          app={a}
                          onDone={() => {
                            setLinking(null);
                            onAdded();
                            reload();
                          }}
                        />
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {paged.pager}
    </>
  );
}

/** Add apps: from the feeds, from an application template, or by uploading a package. */
function AddApps({ go }: { go: Go }) {
  const [feeds] = useLoad<Feed[]>("/app-feeds");
  return (
    <>
      <PackageBrowser go={go} />
      <ImportList feeds={feeds} onDone={() => undefined} />
      <AppTemplates onApplied={() => undefined} />
      <ApkUpload onDone={() => undefined} />
      <DesktopPackages />
      <ArchiveUpload />
    </>
  );
}

function Err({ msg }: { msg: string | null }) {
  return msg ? <Note tone="bad">{msg}</Note> : null;
}

/** Add an app to a policy in one step: pick the policy (and how it lands on devices), done. Apps
 * tracked from a feed get their newest approved version; an uploaded app its newest upload. */
export function AddToPolicyDialog({ app, go, onClose, onDone }: { app: CatalogApp; go: Go; onClose: () => void; onDone: () => void }) {
  const [policies] = useLoad<{ id: string; name: string; managed_group_id?: string | null }[]>("/policies");
  const src = app.sources?.[0];
  const installOnly = installOnlyKind(src?.feed_kind) || app.platform === "android";
  const [policy, setPolicy] = useState("");
  const guest = !installOnly && isGuestTools(app.name, src?.package_id);
  const [mode, setMode] = useState(installOnly ? "install" : guest ? "vm" : "upgrade");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const [added, setAdded] = useState<{ id: string; name: string } | null>(null);
  // Tracked, but nothing approved yet: it goes into the policy once a version is approved.
  const waits = !!src && !src.approved_version;
  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose(); // i18n-ignore
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onClose]);
  const add = async () => {
    setBusy(true);
    try {
      const r = await api.post<{ version?: number; package_version?: string; waiting?: boolean }>(`/apps/${app.id}/add-to-policy`, { policy_id: policy, mode, when_approved: waits });
      const p = policies?.find((x) => x.id === policy)?.name ?? policy;
      setAdded({ id: policy, name: p });
      setMsg(
        r.waiting
          ? t("{name} goes into {policy} once a version is approved.", { name: app.name, policy: p })
          : t("{name} {version} added to {policy} as version {policy_version}.", { name: app.name, version: r.package_version ?? "", policy: p, policy_version: r.version ?? "" }),
      );
      onDone();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const used = new Set((app.policies ?? []).map((p) => p.id));
  const choices = (policies ?? []).filter((p) => !p.managed_group_id);
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={t("Add {name} to a policy", { name: app.name })} onClick={(e) => e.stopPropagation()}>
        <header className="row">
          <h2>{t("Add {name} to a policy", { name: app.name })}</h2>
          <button className="icon-only" aria-label={t("Close")} onClick={onClose}>
            <X size={16} aria-hidden="true" />
          </button>
        </header>
        {waits && <Note>{t("No version of this app is approved yet. It goes into the policy once one is approved: after the quarantine, or when you approve one on the app's page.")}</Note>}
        {src && <ConflictsOf id={src.id} name={app.name} />}
        <label className="field">
          <span className="label">{t("Policy")}</span>
          <select value={policy} onChange={(e) => setPolicy(e.target.value)} autoFocus>
            <option value="">{t("Choose a policy…")}</option>
            {choices.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
                {used.has(p.id) ? ` (${t("has it already")})` : ""}
              </option>
            ))}
          </select>
        </label>
        {!installOnly && (
          <ModeChoice modes={guest ? ["upgrade", "install", "store", "vm"] : ["upgrade", "install", "store"]} value={mode} onChange={setMode} />
        )}
        <div className="row">
          <button className="primary" disabled={!policy || busy} onClick={add}>
            <Plus size={16} aria-hidden="true" /> {t("Add to policy")}
          </button>
          {added && (
            <button onClick={() => go(`policy/${added.id}`)}>
              <Send size={16} aria-hidden="true" /> {t("Open {policy} to assign it to groups", { policy: added.name })}
            </button>
          )}
        </div>
        <Msg msg={msg} />
      </div>
    </div>
  );
}

/** One app's page: what it is, the policies using it, its uploaded versions, and for each feed it is
 * tracked from its versions, approval and rollout (the former App updates page of the app). */
export function AppPage({ id, go, can }: { id: string; go: Go; can: (perm: string) => boolean }) {
  const [d, err, reload] = useLoad<{ app: CatalogApp; versions: { version_code: number; version_name?: string | null; sha256: string; created_at: string }[]; sources: Source[]; policies: PolicyRef[]; approved?: AppApproval[]; approval_removed?: { list_id: string; list_name: string }[]; installs?: Install[] }>(`/apps/${id}`);
  const [adding, setAdding] = useState(false);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!d) return <p className="muted">{t("Loading…")}</p>;
  const a = { ...d.app, sources: d.sources, policies: d.policies };
  return (
    <>
      <p className="crumbs">
        <a href="#/apps" onClick={(e) => (e.preventDefault(), go("apps"))}>
          {t("Apps")}
        </a>{" "}
        / {a.name}
      </p>
      <header className="page-head">
        <span className="page-icon"><AppIcon appId={a.id} sha={a.icon_sha256} size={32} /></span>
        <div>
          <h1>{a.name}</h1>
          {a.description && <p>{a.description}</p>}
          <p>
            <PlatformIcon platform={a.platform} size={14} /> {platformLabel(a.platform)} · <PackageName app={a} />
            {" · "}
            {tj("App ID for policies: {app}", { app: <span className="mono">{a.id}</span> })}
          </p>
        </div>
      </header>
      {a.untracked_at && <Note>{t("This app is no longer tracked. Policies that have it keep the version they hold; track it again from its feed to get new versions.")}</Note>}
      <WaitingPackages app={a.id} can={can("app.upload")} onRead={reload} />
      {/* What an admin sets comes first; where the app is and came from, and app control, come last. */}
      <Section
        title={t("Policies using this app")}
        icon={FileSliders}
        fold={{ id: "app-policies", summary: a.policies.length ? a.policies.map((p) => p.name).join(", ") : t("No policy") }}
        actions={
          <button className="primary" disabled={!!a.untracked_at} onClick={() => setAdding(true)}>
            <Plus size={16} aria-hidden="true" /> {t("Add to policy")}
          </button>
        }
      >
        <PolicyLinks list={a.policies} go={go} />
        <p className="hint">{t("A policy installs the app on the device groups it is assigned to. Open a policy to assign it to groups.")}</p>
      </Section>
      {adding && <AddToPolicyDialog app={a} go={go} onClose={() => setAdding(false)} onDone={reload} />}
      <AppDetails app={a} onSaved={reload} />
      {a.platform === "android" && <ForceInstall appId={a.id} name={a.name} />}
      {d.versions.length > 0 && (
        <Section title={t("Uploaded versions")} icon={CloudDownload} fold={{ id: "app-uploaded", closed: d.sources.length > 0, summary: tn(d.versions.length, "{n} version", "{n} versions") }}>
          <table>
            <thead>
              <tr>
                <th>{t("Version")}</th>
                <th>{t("Version code")}</th>
                <th>SHA-256</th>
                <th>{t("Uploaded")}</th>
              </tr>
            </thead>
            <tbody>
              {d.versions.map((v) => (
                <tr key={v.version_code}>
                  <td>{v.version_name ?? "—"}</td>
                  <td>{v.version_code}</td>
                  <td className="mono small-text">{v.sha256.slice(0, 16)}</td>
                  <td>{fmtDateTime(v.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}
      {d.sources.map((s) => (
        <AppUpdateDetail key={s.id} id={s.id} embedded go={go} />
      ))}
      {d.sources.length === 0 && !a.untracked_at && a.platform !== "android" && (
        <Note>
          {tj("This app isn't kept up to date from a feed. {add} to track new versions with quarantine and approval.", {
            add: (
              <a href="#/apps/add" onClick={(e) => (e.preventDefault(), go("apps/add"))}>
                {t("Add it from a feed")}
              </a>
            ),
          })}
        </Note>
      )}
      <OtherPlatforms app={a} go={go} onChanged={reload} />
      <AppProvenanceSection appId={a.id} />
      <UsualOriginSection appId={a.id} />
      <AppFileTree appId={a.id} />
      <AppApprovalSection app={a} feeds={[...new Set(d.sources.map((s) => s.feed_name))]} installs={d.installs ?? []} approved={d.approved ?? []} removed={d.approval_removed ?? []} onChange={reload} />
    </>
  );
}

/** The details an admin edits on the app's page: they belong to the app, and every policy setting
 * that names the app takes them when it is published (docs/design/app-lifecycle-and-internal-app-store.md,
 * "App details"). */
function AppDetails({ app, onSaved }: { app: CatalogApp; onSaved: () => void }) {
  const [editing, setEditing] = useState(false);
  const [form, setForm] = useState({ name: "", category: "", publisher: "", description: "" });
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const start = () => {
    setForm({ name: app.name, category: app.category ?? "", publisher: app.publisher ?? "", description: app.description ?? "" });
    setErr(null);
    setEditing(true);
  };
  const save = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.patch(`/apps/${app.id}`, form);
      setEditing(false);
      onSaved();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const field = (key: keyof typeof form, label: string, max: number) => (
    <label className="field">
      <span className="label">{label}</span>
      {key === "description" ? (
        <textarea rows={3} maxLength={max} value={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.value })} />
      ) : (
        <input maxLength={max} value={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.value })} />
      )}
    </label>
  );
  return (
    <Section
      title={t("Details")}
      icon={Info}
      fold={{ id: "app-details", closed: true, summary: [app.category, app.publisher].filter(Boolean).join(" · ") || t("Name, category, publisher and description") }}
      actions={
        editing ? (
          <>
            <button onClick={() => setEditing(false)}>{t("Cancel")}</button>
            <button className="primary" disabled={busy || !form.name.trim()} onClick={save}>
              <Save size={16} aria-hidden="true" /> {t("Save")}
            </button>
          </>
        ) : (
          <button onClick={start}>
            <Pencil size={16} aria-hidden="true" /> {t("Edit details")}
          </button>
        )
      }
    >
      {editing ? (
        <>
          {field("name", t("Name"), 100)}
          {field("category", t("Category"), 60)}
          {field("publisher", t("Publisher"), 100)}
          {field("description", t("Description"), 500)}
          <Err msg={err} />
        </>
      ) : (
        <dl>
          <dt>{t("Name")}</dt>
          <dd>{app.name}</dd>
          <dt>{t("Category")}</dt>
          <dd>{app.category || "—"}</dd>
          <dt>{t("Publisher")}</dt>
          <dd>{app.publisher || "—"}</dd>
          <dt>{t("Description")}</dt>
          <dd>{app.description || "—"}</dd>
        </dl>
      )}
      <p className="hint">
        {t("Policies that use this app show these details in the store and on devices. They take a change when they are next published.")}
        {app.details_edited_at && " " + t("Edited by {v1} on {v2}; feed refreshes no longer change them.", { v1: app.details_edited_by ?? "", v2: fmtDateTime(app.details_edited_at) })}
      </p>
    </Section>
  );
}

/** `#/app-update/<source id>` (the old App updates detail): opens the app the source belongs to. */
export function AppUpdateRedirect({ id }: { id: string }) {
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    api
      .get<{ source: Source }>(`/app-updates/sources/${id}`)
      .then((r) => {
        // Replaces the old address in the history and, unlike history.replaceState, tells the router.
        window.location.replace(`#/app/${r.source.app_id}`);
      })
      .catch((e) => setErr(fail(e) as string));
  }, [id]);
  return err ? <Note tone="bad">{err}</Note> : <p className="muted">{t("Loading…")}</p>;
}

