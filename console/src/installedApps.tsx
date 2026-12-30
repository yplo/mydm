// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Apps -> Catalog -> On devices: every app devices report, whether the catalog holds it, and what can
// be done with it from here: track or link it, add it to the catalog, block it, remove it with a policy.
import { Fragment, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { Eye, Link2, Package, Plus, ShieldBan, Trash2 } from "lucide-react";
import { api } from "./api";
import { InstalledIcon } from "./appIcon";
import { blockResult, type Moved } from "./apps";
import { typingPause } from "./feedSearch";
import { fmtNumber, t } from "./i18n";
import { DevicesLink } from "./onDevices";
import { appCategoryKey, appCategoryLabel, categoryCounts, ofCategory } from "./packageCategories";
import { Err, LinkPanel, Msg, useLoad, type InstalledApp } from "./pages";
import { usePaged } from "./readable";
import { RemoveAppDialog, removable } from "./removeApp";
import { RowMenu, type MenuItem } from "./rowMenu";
import { appRef, linkable, TrackedAs, useAppLinks, useTracking, type InstalledMatch } from "./trackedAs";
import { Empty, InnerLink, platformLabel, Platforms, Section } from "./ui";
import { Copyable } from "./copyField";
import { useKept, useKeptFlag, useKeptText } from "./place";

type Go = (r: string) => void;

export type InstalledAction = "link" | "track" | "add" | "package" | "block" | "remove";

/** What can be done with an app devices report: one button, and a menu with the rest. `known`: the matches
 * are there; `isNew`: the list holds only apps that aren't in the catalog. */
export function installedActions(
  a: InstalledApp,
  s: { match?: InstalledMatch; known: boolean; linked: boolean; links: boolean; isNew: boolean; can: (perm: string) => boolean },
): { main: InstalledAction | null; menu: InstalledAction[] } {
  const pkg = s.match?.package;
  const missing = !s.linked && !pkg?.source_id && (s.isNew || (s.known && !s.match?.catalog));
  const mayTrack = s.links && !s.linked && linkable(a) && s.can("app.feed.manage");
  const mayAdd = missing && s.can("app.upload");
  const main = mayTrack && pkg && !pkg.blocked ? (pkg.source_id ? "link" : "track") : mayAdd ? "add" : null;
  const menu: InstalledAction[] = [];
  if (mayAdd && main !== "add") menu.push("add");
  if (mayTrack) menu.push("package");
  if (mayAdd && s.can("policy.publish")) menu.push("block"); // adds it, then publishes the block list
  if (removable(a) && s.can("policy.publish")) menu.push("remove");
  return { main, menu };
}

/** Every app installed across the fleet, by platform (from device inventory), with the tracked app or
 * feed package each one is, so it can be tracked from here. */
export function InstalledApps({ go, can, start, onAdded }: { go: Go; can: (perm: string) => boolean; start?: string; onAdded: () => void }) {
  const [platform, setPlatform] = useKept("installedApps.platform", "");
  const [q, setQ] = useKeptText("installedApps");
  const [search, setSearch] = useState(q.trim());
  const [os, setOs] = useKeptFlag("installedApps.system");
  const [open, setOpen] = useState<string | null>(null);
  useEffect(() => {
    const t = setTimeout(() => setSearch(q.trim()), typingPause(q, 300));
    return () => clearTimeout(t);
  }, [q]);
  // Which of them: all, those the catalog doesn't hold (`#/apps/installed/new`), or those not tracked yet.
  const [showKept, setShowKept] = useKept("installedApps.show", start === "new" ? "new" : "all", ["all", "new", "untracked"]);
  const show = showKept === "all" ? "" : showKept;
  const setShow = (v: string) => setShowKept((v || "all") as typeof showKept);
  const params = new URLSearchParams();
  if (show === "new") params.set("not_in_catalog", "true");
  if (platform) params.set("platform", platform);
  if (search) params.set("q", search);
  if (os) params.set("include_os", "true");
  const [rows, err, reload] = useLoad<InstalledApp[]>(`/installed-apps?${params}`);
  // Links to tracked apps (PLAN.md, "Installed apps linked to feed packages"); not shown to
  // callers without app.view.
  const [links, reloadLinks] = useAppLinks();
  const [category, setCategory] = useKept("installedApps.category", "");
  const [linking, setLinking] = useState<InstalledApp | null>(null);
  const linkOf = (a: InstalledApp) => links?.find((l) => appRef(l) === appRef(a));
  // Category: the linked catalog app's (installed apps carry none of their own); unlinked = Other.
  const categoryOf = (a: InstalledApp) => appCategoryKey(linkOf(a)?.category);
  const categories = rows && links?.some((l) => appCategoryKey(l.category)) ? categoryCounts(rows, categoryOf, appCategoryLabel(links, (l) => l.category)) : [];
  const shown = ofCategory(rows?.filter((a) => show !== "untracked" || (linkable(a) && !linkOf(a))) ?? [], categories.length > 0 ? category : "", categoryOf);
  const [holders] = useLoad<{ device_id: string; hostname?: string; platform: string; version?: string }[]>(open ? `/installed-apps/devices?app_key=${encodeURIComponent(open)}` : null);
  const paged = usePaged(shown, "installedApps");
  const tracking = useTracking(paged.page, links, reloadLinks);
  const [removing, setRemoving] = useState<InstalledApp | null>(null);
  // Nothing to show: say so when devices did report packages, only none that counts as an app.
  const [system] = useLoad<InstalledApp[]>(rows?.length === 0 && !os && !search && !show ? `/installed-apps?include_os=true&limit=1${platform ? `&platform=${platform}` : ""}` : null);
  const toCatalog = (a: InstalledApp) => api.post<{ app: { id: string; name: string } }>("/installed-apps/catalog", { platform: a.platform, app_key: a.app_key });
  const add = (a: InstalledApp) =>
    tracking.work(a, async () => {
      const r = await toCatalog(a);
      onAdded();
      go(`app/${r.app.id}`);
      return null;
    });
  const block = async (a: InstalledApp) => {
    if (!confirm(t("Block {name} on {platform} devices? It goes on a block list, and the policies that use the list get a new version.", { name: a.name, platform: platformLabel(a.platform) }))) return;
    await tracking.work(a, async () => {
      const { app } = await toCatalog(a);
      const r = await api.post<{ list_name: string; published: boolean; policies: Moved[] }>(`/apps/${app.id}/block`, {});
      onAdded();
      reload();
      tracking.reload();
      return blockResult(app.name, r.list_name, r.published, r.policies, true);
    });
  };
  /** The button that fits the app best, and the rest in the menu. */
  const actions = (a: InstalledApp) => {
    const match = tracking.matches?.get(appRef(a));
    const pkg = match?.package;
    const { main, menu } = installedActions(a, { match, known: !!tracking.matches, linked: !!linkOf(a), links: !!links, isNew: show === "new", can });
    const all: Record<InstalledAction, MenuItem> = {
      link: { label: t("Link"), icon: Link2, run: () => void tracking.track(a, { source_id: pkg?.source_id }) },
      track: { label: t("Track"), icon: Eye, run: () => void tracking.track(a, { feed_id: pkg?.feed_id, package_id: pkg?.package_id }) },
      add: { label: t("Add to catalog"), icon: Plus, run: () => void add(a) },
      package: { label: pkg ? t("Other package") : t("Link to package"), icon: Link2, run: () => setLinking(linking && appRef(linking) === appRef(a) ? null : a) },
      block: { label: t("Block"), icon: ShieldBan, title: t("Stop this app from running on devices"), run: () => void block(a) },
      remove: { label: t("Remove via policy"), icon: Trash2, title: t("Uninstall {name} from the devices of a policy, and keep it uninstalled", { name: a.name }), run: () => setRemoving(a) },
    };
    const first = main && all[main];
    return (
      <div className="row-actions">
        {first && (
          <button className={main === "add" ? undefined : "primary"} disabled={tracking.busy === appRef(a)} onClick={first.run}>
            <first.icon size={16} aria-hidden="true" /> {first.label}
          </button>
        )}
        {menu.length > 0 && <RowMenu label={t("More actions for {name}", { name: a.name })} items={menu.map((k) => all[k])} disabled={tracking.busy === appRef(a)} />}
      </div>
    );
  };
  return (
    <Section title={t("Installed apps on devices")} icon={Package}>
      <div className="row filters">
        <input aria-label={t("Filter apps")} placeholder={t("Search app name, package or publisher")} value={q} onChange={(e) => setQ(e.target.value)} />
        <select aria-label={t("Platform")} value={platform} onChange={(e) => setPlatform(e.target.value)}>
          <option value="">{t("All platforms")}</option>
          {["windows", "linux", "android", "freebsd"].map((p) => (
            <option key={p} value={p}>
              {platformLabel(p)}
            </option>
          ))}
        </select>
        {categories.length > 0 && (
          <select aria-label={t("Category")} value={category} onChange={(e) => setCategory(e.target.value)} title={t("The category of the catalog app an installed app is linked to; apps not linked count as Other.")}>
            <option value="">{t("All categories")}</option>
            {categories.map((c) => (
              <option key={c.category} value={c.category}>
                {c.label} ({c.count})
              </option>
            ))}
          </select>
        )}
        <select aria-label={t("Show")} value={show} onChange={(e) => setShow(e.target.value)}>
          <option value="">{t("All apps")}</option>
          <option value="new">{t("Not in the catalog")}</option>
          {links && <option value="untracked">{t("Not tracked yet")}</option>}
        </select>
        <label className="check">
          <input type="checkbox" checked={os} onChange={(e) => setOs(e.target.checked)} /> {t("Include system packages")}
        </label>
      </div>
      {show === "new" && <p className="hint">{t("Apps devices report that the catalog doesn't hold yet. Add one to give it details, put it in a policy or block it; link it to a feed package to keep it up to date.")}</p>}
      <Err msg={err} />
      <Msg msg={tracking.msg} />
      <div className="table-scroll">
      <table className="app-catalog installed-apps">
        <thead>
          <tr>
            <th>{t("App")}</th>
            <th>{t("Devices")}</th>
            <th>{t("Versions")}</th>
            {links && <th>{t("In the catalog")}</th>}
            <th />
          </tr>
        </thead>
        <tbody>
          {paged.page.map((a) => (
            <Fragment key={a.platform + a.app_key}>
              <tr className="click" onClick={() => setOpen(open === a.app_key ? null : a.app_key)}>
                <td>
                  <span className="device-cell">
                    <InstalledIcon platform={a.platform} name={a.name} icon={a.icon} />
                    <strong>{a.name}</strong>
                  </span>
                  <div className="muted small-text">
                    {a.publisher}
                    {/* A Windows program's key is its name again. */}
                    {a.app_key.toLowerCase() !== `win:${a.name.toLowerCase()}` && (
                      <>
                        {a.publisher && " · "}
                        <span className="mono">
                          <Copyable quiet="touch" value={a.app_key} what={t("Identifier")} />
                        </span>
                      </>
                    )}
                  </div>
                  <Platforms list={[a.platform]} />
                </td>
                <td>
                  <DevicesLink filter={{ platform: a.platform, appKey: a.app_key }}>{fmtNumber(a.devices)}</DevicesLink>
                </td>
                <td>
                  {a.versions.slice(0, 4).map((v) => (
                    <DevicesLink key={v.version} tag filter={{ platform: a.platform, appKey: a.app_key, appVersion: v.version }} title={t("Show the devices with {version}", { version: v.version || t("unknown version") })}>
                      {v.version || t("unknown")} × {fmtNumber(v.devices)}
                    </DevicesLink>
                  ))}
                  {a.versions.length > 4 && <span className="muted">+{a.versions.length - 4} {t("more")}</span>}
                </td>
                {links && (
                  <td onClick={(e) => e.stopPropagation()}>
                    <TrackedAs
                      app={a}
                      tracking={tracking}
                      approved={(l) =>
                        l.newest_approved && (
                          <div className={l.behind ? "small-text bad-text" : "small-text"}>
                            {l.behind ? t("{n} behind {version}", { n: fmtNumber(l.behind), version: l.newest_approved }) : t("all on {version}", { version: l.newest_approved })}
                          </div>
                        )
                      }
                    />
                  </td>
                )}
                <td onClick={(e) => e.stopPropagation()}>
                  {actions(a)}
                </td>
              </tr>
              {linking && appRef(linking) === appRef(a) && (
                <tr>
                  <td colSpan={links ? 5 : 4}>
                    <LinkPanel
                      app={a}
                      onDone={() => {
                        setLinking(null);
                        tracking.reload();
                      }}
                    />
                  </td>
                </tr>
              )}
              {open === a.app_key && (
                <tr>
                  <td colSpan={links ? 5 : 4}>
                    {holders?.map((h) => (
                      <InnerLink key={h.device_id} className="tag" href={`#/device/${h.device_id}`}>
                        {h.hostname ?? h.device_id.slice(0, 8)} {h.version ? `(${h.version})` : ""}
                      </InnerLink>
                    ))}
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
      </div>
      {paged.pager}
      {rows?.length === 0 && (
        <Empty icon={Package}>
          {system?.length ? (
            <>
              {t("Devices report only system packages here.")} <button onClick={() => setOs(true)}>{t("Include system packages")}</button>
            </>
          ) : search ? (
            t("No apps match.")
          ) : show === "new" ? (
            t("Every app devices report is in the catalog.")
          ) : (
            t("No apps reported yet.")
          )}
        </Empty>
      )}
      {!!rows?.length && shown.length === 0 && <Empty icon={Package}>{t("No apps match.")}</Empty>}
      {removing && createPortal(<RemoveAppDialog app={removing} onClose={() => setRemoving(null)} />, document.body)}
    </Section>
  );
}
