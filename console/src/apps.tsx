// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Apps: the catalog and everything about apps in one place (docs/design/app-lifecycle-and-internal-app-store.md,
// "Console flow"): Catalog (every app, Add app), Add apps (what the feeds offer, the former Package browser),
// Updates (versions waiting, approval rules, blocklist), Installed, Web apps, App control and the agent packages.
// Each app has its own page (#/app/<id>) with its uploaded versions, the feeds it is kept up to date from
// (versions, approval, rollout) and the policies that use it.
import { GamesPage } from "./games";
import { ForceInstall } from "./forceInstall";
import { Fragment, useEffect, useState } from "react";
import { AppWindow, ChevronDown, ChevronRight, CircleSlash, CloudDownload, FileSliders, Info, Link2, ListChecks, Pencil, Plus, Save, Send, ShieldBan, ShieldCheck, X } from "lucide-react";
import { api } from "./api";
import { AppIcon, InstalledIcon } from "./appIcon";
import { ModeChoice } from "./policyAppRow";
import { AgentPackagesPage } from "./agentPackages";
import { ApkUpload, DesktopPackages, fail, InstalledApps, LinkPanel, Msg, useLoad, type Flash, type InstalledApp } from "./pages";
import { Empty, Note, PlatformIcon, platformLabel, Section, Status } from "./ui";
import { mayOpen } from "./navTree";
import { t, tj, tn } from "./i18n";
import { appCategoryKey, appCategoryLabel, categoryCounts } from "./packageCategories";
import { usePaged } from "./readable";
import { ArchiveUpload } from "./archiveUpload";
import { AppUpdateDetail, AppUpdatesTab, installOnlyKind, type Source } from "./appUpdates";
import { StoreRequests } from "./storeRequests";
import { AppTemplates } from "./appTemplates";
import { PackageBrowser } from "./packageBrowser";
import { WebAppsPage } from "./webApps";
import { AppControlPage } from "./appControl";
import { AppApprovalSection, type AppApproval, type Install } from "./appApproval";
import { ConflictsOf } from "./appDependencies";
import { AppFileTree } from "./appFileTree";
import { AppProvenanceSection, UsualOriginSection } from "./appProvenance";
import { PackageName, packageText } from "./feedPackage";
import { groupApps, type Family } from "./appFamilies";
import { OtherPlatforms, UntrackDialog } from "./trackedApps";
import { isGuestTools } from "./virtualMachines";
import { RemoveAppButton } from "./removeApp";

type Go = (r: string) => void;

/** A policy whose newest version uses the app. */
export interface PolicyRef {
  id: string;
  name: string;
  version: number;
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
const APP_PARTS = ["add", "updates", "installed", "games", "web", "control", "agent"];

/** Old addresses of pages that moved under Apps, and where they go now (`null` = not an old one). */
export function appsRedirect(route: string): string | null {
  const [page, ...rest] = route.split("/");
  switch (page) {
    case "app-updates":
      return "apps/updates";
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
    case "updates":
      return (
        <>
          <StoreRequests go={go} />
          <AppUpdatesTab />
        </>
      );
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
      return <Catalog go={go} />;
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
      {(list.length > 0 || waitingNames(apps).length === 0) && <PolicyLinks list={list} go={go} />}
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

/** Links to the policies that use an app. */
export function PolicyLinks({ list, go }: { list?: PolicyRef[]; go: Go }) {
  if (!list?.length) return <span className="muted">{t("No policy")}</span>;
  return (
    <span className="chips">
      {list.map((p) =>
        mayOpen(`#/policy/${p.id}`) ? (
          <a
            key={p.id}
            className="chip"
            href={`#/policy/${p.id}`}
            onClick={(e) => {
              e.preventDefault();
              e.stopPropagation();
              go(`policy/${p.id}`);
            }}
          >
            <FileSliders size={12} aria-hidden="true" /> {p.name}
          </a>
        ) : (
          <span key={p.id} className="chip">
            <FileSliders size={12} aria-hidden="true" /> {p.name}
          </span>
        ),
      )}
    </span>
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

/** The catalog: every app, with filters, Add app, its policies, Add to policy and Block. */
function Catalog({ go }: { go: Go }) {
  const [apps, err, reload] = useLoad<CatalogApp[]>("/apps");
  const [q, setQ] = useState("");
  const [platform, setPlatform] = useState("");
  const [show, setShow] = useState("");
  const [category, setCategory] = useState("");
  const [adding, setAdding] = useState<CatalogApp | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState("");
  const shown = (apps ?? []).filter(
    (a) =>
      (!platform || a.platform === platform) &&
      (show !== "blocked" || (a.blocked?.length ?? 0) > 0) &&
      (show !== "unused" || !a.policies?.length) &&
      (!category || (appCategoryKey(a.category) || "none") === category) &&
      (!q.trim() || `${a.name} ${packageText(a)}`.toLowerCase().includes(q.trim().toLowerCase())),
  );
  const groups = groupApps(shown);
  const paged = usePaged(groups, "catalogApps");
  const [opened, setOpened] = useState<string[]>([]);
  const toggle = (k: string) => setOpened(opened.includes(k) ? opened.filter((x) => x !== k) : [...opened, k]);
  const [untrack, setUntrack] = useState<{ name: string; apps: CatalogApp[] } | null>(null);
  const platforms = [...new Set((apps ?? []).map((a) => a.platform))];
  const block = async (a: CatalogApp) => {
    const on = (a.blocked?.length ?? 0) > 0;
    const ask = on
      ? t("Unblock {name}? It comes off its block list, and the policies that use the list get a new version.", { name: a.name })
      : t("Block {name} on {platform} devices? It goes on a block list, and the policies that use the list get a new version.", { name: a.name, platform: platformLabel(a.platform) });
    if (!confirm(ask)) return;
    setBusy(a.id);
    try {
      if (on) {
        const r = await api.del<{ lists: { list_name: string; published: boolean; policies: Moved[] }[] }>(`/apps/${a.id}/block`);
        setMsg(r.lists.map((l) => blockResult(a.name, l.list_name, l.published, l.policies, false)).join(" "));
      } else {
        const r = await api.post<{ list_name: string; published: boolean; policies: Moved[] }>(`/apps/${a.id}/block`, {});
        setMsg(blockResult(a.name, r.list_name, r.published, r.policies, true));
      }
      reload();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy("");
    }
  };
  const row = (a: CatalogApp, member = false) => {
    const blocked = (a.blocked?.length ?? 0) > 0;
    return (
      <tr key={a.id} className={member ? "click app-member" : "click"} onClick={() => go(`app/${a.id}`)}>
        <td>
          <div className="device-cell">
            <span className="row-icon">
              <AppIcon appId={a.id} sha={a.icon_sha256} size={20} />
            </span>
            <a href={`#/app/${a.id}`} onClick={(e) => e.stopPropagation()}>
              <strong>{a.name}</strong>
            </a>
            {blocked && <Status value="failed" label={t("Blocked")} />}
            {a.untracked_at && <Status value="retired" label={t("No longer tracked")} />}
          </div>
          <div className="small-text">
            <PackageName app={a} />
          </div>
        </td>
        <td>
          <span className="device-cell">
            <PlatformIcon platform={a.platform} size={16} /> {platformLabel(a.platform)}
          </span>
        </td>
        <td>
          <PolicyCell apps={[a]} go={go} />
        </td>
        <td onClick={(e) => e.stopPropagation()}>
          <div className="row">
            <button disabled={!!a.untracked_at} onClick={() => setAdding(a)}>
              <Plus size={16} aria-hidden="true" /> {t("Add to policy")}
            </button>
            <button disabled={busy === a.id} onClick={() => void block(a)} title={blocked ? t("Blocked through {lists}", { lists: a.blocked!.map((b) => b.list_name).join(", ") }) : t("Stop this app from running on devices")}>
              {blocked ? <ShieldCheck size={16} aria-hidden="true" /> : <ShieldBan size={16} aria-hidden="true" />} {blocked ? t("Unblock") : t("Block")}
            </button>
            {(a.sources?.length ?? 0) > 0 && (
              <button onClick={() => setUntrack({ name: a.name, apps: [a] })} title={t("Stop fetching and approving new versions of this app")}>
                <CircleSlash size={16} aria-hidden="true" /> {t("Untrack")}
              </button>
            )}
          </div>
        </td>
      </tr>
    );
  };
  return (
    <>
      <Section
        title={<>{t("Apps")} {apps && <span className="muted">({groupApps(apps).length})</span>}</>}
        icon={AppWindow}
        actions={
          <button className="primary" onClick={() => go("apps/add")} title={t("Pick apps from your feeds to track, or upload a package")}>
            <Plus size={16} aria-hidden="true" /> {t("Add to tracked apps")}
          </button>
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
        {show !== "seen" && shown.length > 0 && (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>{t("App")}</th>
                  <th>{t("Platform")}</th>
                  <th>{t("Policies")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {paged.page.map((g) =>
                  g.members.length === 1 ? (
                    row(g.members[0])
                  ) : (
                    <Fragment key={g.key}>
                      <tr className="click" onClick={() => toggle(g.key)}>
                        <td>
                          <div className="device-cell">
                            <button className="icon-only" aria-expanded={opened.includes(g.key)} aria-label={t("Show {name} on each platform", { name: g.name })} onClick={(e) => (e.stopPropagation(), toggle(g.key))}>
                              {opened.includes(g.key) ? <ChevronDown size={16} aria-hidden="true" /> : <ChevronRight size={16} aria-hidden="true" />}
                            </button>
                            <span className="row-icon">
                              <AppIcon appId={(g.members.find((m) => m.icon_sha256) ?? g.members[0]).id} sha={g.members.find((m) => m.icon_sha256)?.icon_sha256} size={20} />
                            </span>
                            <strong>{g.name}</strong>
                          </div>
                          <div className="muted small-text">{[...new Set(g.members.flatMap((m) => m.sources?.map((s) => s.feed_name) ?? []))].join(" · ")}</div>
                        </td>
                        <td>
                          {[...new Set(g.members.map((m) => m.platform))].map((p) => (
                            <span key={p} className="device-cell">
                              <PlatformIcon platform={p} size={16} /> {platformLabel(p)}
                            </span>
                          ))}
                        </td>
                        <td>
                          <PolicyCell apps={g.members} go={go} />
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <div className="row">
                            {g.members.some((m) => m.sources?.length) && (
                              <button onClick={() => setUntrack({ name: g.name, apps: g.members })}>
                                <CircleSlash size={16} aria-hidden="true" /> {t("Untrack")}
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                      {opened.includes(g.key) && g.members.map((m) => row(m, true))}
                    </Fragment>
                  ),
                )}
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
        {apps && apps.length > 0 && show !== "seen" && shown.length === 0 && <Empty icon={AppWindow}>{t("No apps match.")}</Empty>}
        {apps?.length === 0 && show !== "seen" && (
          <p className="hint">
            <button className="link" onClick={() => setShow("seen")}>
              {t("Show apps seen on devices")}
            </button>
          </p>
        )}
      </Section>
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
  return (
    <>
      <PackageBrowser go={go} />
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
export function AppPage({ id, go }: { id: string; go: Go }) {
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
      <AppDetails app={a} onSaved={reload} />
      <OtherPlatforms app={a} go={go} onChanged={reload} />
      <Section
        title={t("Policies using this app")}
        icon={FileSliders}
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
      <AppApprovalSection app={a} feeds={[...new Set(d.sources.map((s) => s.feed_name))]} installs={d.installs ?? []} approved={d.approved ?? []} removed={d.approval_removed ?? []} onChange={reload} />
      {a.platform === "android" && <ForceInstall appId={a.id} name={a.name} />}
      <AppFileTree appId={a.id} />
      <UsualOriginSection appId={a.id} />
      <AppProvenanceSection appId={a.id} />
      {d.versions.length > 0 && (
        <Section title={t("Uploaded versions")} icon={CloudDownload}>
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
                  <td>{new Date(v.created_at).toLocaleString()}</td>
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
        {app.details_edited_at && " " + t("Edited by {v1} on {v2}; feed refreshes no longer change them.", { v1: app.details_edited_by ?? "", v2: new Date(app.details_edited_at).toLocaleString() })}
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

