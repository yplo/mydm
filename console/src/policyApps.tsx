// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The policy page's apps and groups (docs/design/app-lifecycle-and-internal-app-store.md, "Console flow"):
// which catalog apps the policy installs, with their rollout controls (open, remove, pause or resume
// automatic rollout, urgent release of the approved version), and which device groups have the policy,
// with Assign to a group, so a policy goes from apps to devices without leaving the page.
import { useEffect, useState } from "react";
import { AppWindow, Check, Hourglass, Plus, Trash2, Undo2, Users, Zap } from "lucide-react";
import { lockedPolicies, type OnEveryGroup } from "./allGroups";
import { api, type Group, type Setting } from "./api";
import { AppIcon } from "./appIcon";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, Empty, Note, ObjLink, Section, Status } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";
import type { CatalogApp } from "./apps";
import { ruleLine } from "./approvalFollow";
import { PackageName } from "./feedPackage";
import { modeLabel, modeOf } from "./policyAppRow";

/** How an app setting lands on devices, by setting type. */
export function appModeLabel(type: string): string {
  switch (type) {
    case "desktop.applications@1":
    case "desktop.runtime@1":
    case "linux.apk_package@1":
    case "freebsd.pkg_package@1":
    case "windows.archive_app@1":
    case "windows.msix_app@1":
      return t("Install everywhere");
    case "desktop.app_upgrade@1":
      return t("Upgrade where installed");
    case "desktop.store_app@1":
      return t("Offer in the app store");
    case "windows.vm_guest_app@1":
      return t("Virtual machines only");
    case "linux.helm_release@1":
      return t("Helm app: updated with its settings kept");
    case "android.applications@1":
      return t("Android app");
    default:
      return type;
  }
}

/** The same for one setting, so a policy that removes an app doesn't say it installs it. */
export function settingModeLabel(s: Setting): string {
  const m = modeOf(s);
  return m ? modeLabel(m) : appModeLabel(s.type);
}

/** The catalog app a setting installs, if any: `mdm.app_id`, or an uploaded Android app by package. */
export function appOfSetting(s: Setting, catalog: CatalogApp[]): CatalogApp | undefined {
  const v = (s.value ?? {}) as { mdm?: { app_id?: string }; packageName?: string };
  const id = v.mdm?.app_id?.toLowerCase();
  if (id) return catalog.find((a) => a.id.toLowerCase() === id);
  if (s.type === "android.applications@1" && v.packageName) return catalog.find((a) => a.platform === "android" && a.identifier === v.packageName);
  return undefined;
}

/** How an app that waits for its first approved version will land on devices (`app_policy_adds.mode`). */
function waitingModeLabel(mode?: string): string {
  switch (mode) {
    case "upgrade":
      return appModeLabel("desktop.app_upgrade@1");
    case "store":
      return appModeLabel("desktop.store_app@1");
    case "vm":
      return appModeLabel("windows.vm_guest_app@1");
    default:
      return appModeLabel("desktop.applications@1");
  }
}

type Waiting = NonNullable<CatalogApp["waiting_policies"]>[number];

/** The apps added to this policy that aren't in it yet: they wait for their first approved version,
 * or adding them failed. From any feed. They are in none of its settings, so without this list
 * adding them looks as if it had failed. */
export function waitingApps(policyId: string, catalog: CatalogApp[], settings: Setting[] = []): { app: CatalogApp; add: Waiting }[] {
  return catalog.flatMap((app) => {
    const add = app.waiting_policies?.find((p) => p.policy_id === policyId && (p.status === "waiting" || p.status === "failed"));
    return add && !settings.some((s) => appOfSetting(s, catalog)?.id === app.id) ? [{ app, add }] : [];
  });
}

/** How many apps wait to go into each policy, by policy id, for the list of policies. */
export function waitingCounts(catalog: CatalogApp[]): Map<string, number> {
  const n = new Map<string, number>();
  for (const w of catalog.flatMap((a) => a.waiting_policies ?? [])) if (w.status === "waiting" || w.status === "failed") n.set(w.policy_id, (n.get(w.policy_id) ?? 0) + 1);
  return n;
}

/** Where a waiting app stands and what happens next: `label` for the pill, `next` for the admin. */
export function waitingState(app: CatalogApp, add: Waiting): { value: string; label: string; until?: string; next: string } {
  const src = app.sources?.[0];
  if (add.status === "failed") return { value: "failed", label: t("Not added"), next: add.error ?? "" };
  if (src?.halted_reason) return { value: "failed", label: t("Paused"), next: t("Resume it on the app's page, then approve a version.") };
  const alone = src?.approval === "automatic";
  switch (add.version_status) {
    case "quarantined":
      return {
        value: "pending",
        label: t("In quarantine"),
        until: add.ready_at ? t("Until {when}.", { when: fmtDateTime(add.ready_at) }) : undefined,
        next: alone ? t("Then it is approved and goes into a new version of the policy by itself. Move the device groups to that version.") : t("Then approve it: it goes into a new version of the policy. Move the device groups to that version."),
      };
    case "ready":
      return { value: "pending", label: alone ? t("Ready, being approved") : t("Ready for approval"), next: alone ? "" : t("Approve it: it goes into a new version of the policy. Move the device groups to that version.") };
    case "needs_review":
      return { value: "unsupported", label: t("Needs review"), next: t("Look at its notes on the app's page, then approve or reject it.") };
    default:
      return { value: "pending", label: t("Waiting for its first version"), next: t("MyDM is reading the package from its feed.") };
  }
}

/** A waiting app among the policy's settings: listed from the moment it is added, though devices get
 * it only once a version is approved. Its actions are in the list of apps above. */
export function WaitingAppRow({ app, add }: { app: CatalogApp; add: Waiting }) {
  const w = waitingState(app, add);
  return (
    <div className="policy-app-row">
      <AppIcon appId={app.id} sha={app.icon_sha256} size={28} />
      <div className="policy-app-name">
        <InnerLink href={`#/app/${app.id}`}>
          <strong>{app.name}</strong>
        </InnerLink>
        <div className="small-text">
          <PackageName app={app} />
        </div>
        {add.version && <div className="small-text muted">{t("waiting: {version}", { version: add.version })}</div>}
      </div>
      <span>{waitingModeLabel(add.mode)}</span>
      <Status value={w.value} label={w.label} />
      <div className="small-text muted mode-hint">{[t("Not on devices yet."), w.until, w.next].filter(Boolean).join(" ")}</div>
    </div>
  );
}

/** Whether the published version already has this app the way the editor does. */
export function isPublished(s: Setting, published: Setting[] | null): boolean {
  const same = (a: Setting) => JSON.stringify([a.type, a.id, (a.value as { action?: string } | null)?.action, (a.value as { installType?: string } | null)?.installType, (a.value as { mdm?: { app_id?: string } } | null)?.mdm?.app_id]);
  return !!published?.some((p) => same(p) === same(s));
}

export function inPolicyLabel(s: Setting, published: Setting[] | null, version?: number | null): string {
  return version && isPublished(s, published) ? t("In v{version}", { version }) : t("In the next version, publish to apply");
}

/** Apps the published version has and the editor doesn't: taken out, but devices keep them until the
 * next version is published. */
export function removedApps(settings: Setting[], published: Setting[] | null, catalog: CatalogApp[]): CatalogApp[] {
  const here = new Set(settings.map((s) => appOfSetting(s, catalog)?.id));
  const gone = (published ?? []).map((s) => appOfSetting(s, catalog)).filter((a): a is CatalogApp => !!a && !here.has(a.id));
  return [...new Map(gone.map((a) => [a.id, a])).values()];
}

/** The apps in the policy's settings, with their rollout controls. Remove takes the setting out of
 * the editor (publish to apply), like the setting's own bin. */
export function PolicyApps({
  policyId,
  settings,
  published,
  version,
  catalog,
  err,
  canPublish,
  canApprove,
  unsaved,
  reload,
  onAdded,
  onRemove,
}: {
  policyId: string;
  settings: Setting[];
  /** The settings of the latest published version, and its number. */
  published: Setting[] | null;
  version?: number | null;
  catalog: CatalogApp[] | null;
  err: string | null;
  canPublish: boolean;
  canApprove: boolean;
  /** The editor holds unpublished changes, which a new version made meanwhile would clash with. */
  unsaved: boolean;
  reload: () => void;
  /** An approval may have published a new version. */
  onAdded: () => void;
  onRemove: (index: number) => void;
}) {
  const [msg, setMsg] = useState<Flash>(null);
  const rows = settings.map((s, i) => ({ s, i, app: catalog ? appOfSetting(s, catalog) : undefined })).filter((r) => r.app);
  const waiting = waitingApps(policyId, catalog ?? [], settings);
  const removed = removedApps(settings, published, catalog ?? []);
  const act = async (what: () => Promise<Flash>) => {
    try {
      setMsg(await what());
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const approve = (app: CatalogApp, add: Waiting) => {
    const ready = add.version_status === "ready";
    const reason = ready ? "" : window.prompt(t("Approve before the quarantine ends or despite review notes: why?"));
    if (reason === null) return;
    void act(async () => {
      await api.post(`/app-updates/sources/${add.source_id}/versions/${encodeURIComponent(add.version!)}/approve`, { reason: reason || undefined });
      onAdded();
      return t("{name} {version} approved. It goes into a new version of this policy; then move the device groups to that version.", { name: app.name, version: add.version! });
    });
  };
  const cancel = (app: CatalogApp) =>
    void act(async () => {
      await api.del(`/apps/${app.id}/waiting-policies/${policyId}`);
      return t("{name} no longer waits for this policy.", { name: app.name });
    });
  return (
    <div id="policy-apps" className="anchor">
      <Section
        title={t("Apps in this policy")}
        icon={AppWindow}
        actions={
          <a className="button" href="#/apps">
            <Plus size={16} aria-hidden="true" /> {t("Add from the catalog")}
          </a>
        }
      >
        {err && <Note tone="bad">{err}</Note>}
        {catalog && rows.length + waiting.length + removed.length === 0 && <Empty icon={AppWindow}>{t("No catalog apps in this policy. Add them from the catalog with Add to policy.")}</Empty>}
        {rows.length + waiting.length + removed.length > 0 && (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>{t("App")}</th>
                  <th>{t("On devices")}</th>
                  <th>{t("State")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {removed.map((app) => (
                  <tr key={`removed-${app.id}`}>
                    <td>
                      <div className="device-cell">
                        <span className="row-icon">
                          <AppIcon appId={app.id} sha={app.icon_sha256} size={20} />
                        </span>
                        <InnerLink href={`#/app/${app.id}`}>
                          <strong>{app.name}</strong>
                        </InnerLink>
                      </div>
                      <div className="small-text">
                        <PackageName app={app} />
                      </div>
                    </td>
                    <td>{t("Still in v{version}", { version: version ?? "" })}</td>
                    <td>
                      <Status value="pending" label={t("Removed when you publish")} />
                      <div className="small-text muted">{t("Publish the policy, then move the device groups to the new version.")}</div>
                    </td>
                    <td />
                  </tr>
                ))}
                {waiting.map(({ app, add }) => {
                  const w = waitingState(app, add);
                  return (
                    <tr key={app.id}>
                      <td>
                        <div className="device-cell">
                          <span className="row-icon">
                            <AppIcon appId={app.id} sha={app.icon_sha256} size={20} />
                          </span>
                          <InnerLink href={`#/app/${app.id}`}>
                            <strong>{app.name}</strong>
                          </InnerLink>
                        </div>
                        <div className="small-text">
                          <PackageName app={app} />
                        </div>
                        {add.version && <div className="small-text muted">{t("waiting: {version}", { version: add.version })}</div>}
                      </td>
                      <td>{waitingModeLabel(add.mode)}</td>
                      <td>
                        <Status value={w.value} label={w.label} />
                        {w.until && <div className="small-text">{w.until}</div>}
                        {w.next && <div className="small-text muted">{w.next}</div>}
                      </td>
                      <td>
                        <div className="row">
                          <InnerLink className="button" title={t("Approval, quarantine and rollout per group")} href={`#/app/${app.id}`}>
                            <Hourglass size={16} aria-hidden="true" /> {t("Review")}
                          </InnerLink>
                          {canApprove && add.version && add.status === "waiting" && add.version_status !== "needs_review" && (
                            <button disabled={unsaved} title={unsaved ? t("Publish or discard your changes to this policy first.") : undefined} onClick={() => approve(app, add)}>
                              <Check size={16} aria-hidden="true" /> {add.version_status === "ready" ? t("Approve") : t("Approve early")}
                            </button>
                          )}
                          {canPublish && (
                            <button className="icon-only" title={t("Don't add it to this policy")} aria-label={t("Remove {name} from this policy", { name: app.name })} onClick={() => cancel(app)}>
                              <Trash2 aria-hidden="true" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
                {rows.map(({ s, i, app }) => {
                  const a = app!;
                  const src = a.sources?.[0];
                  return (
                    <tr key={i}>
                      <td>
                        <div className="device-cell">
                          <span className="row-icon">
                            <AppIcon appId={a.id} sha={a.icon_sha256} size={20} />
                          </span>
                          <InnerLink href={`#/app/${a.id}`}>
                            <strong>{a.name}</strong>
                          </InnerLink>
                        </div>
                        <div className="small-text">
                          <PackageName app={a} />
                        </div>
                        <div className="small-text muted">
                          {src?.approved_version ?? a.latest_version_code}
                          {(src?.pending ?? 0) > 0 && <span className="warn-text"> · {tn(src!.pending, "{n} waiting", "{n} waiting")}</span>}
                        </div>
                      </td>
                      <td>{settingModeLabel(s)}</td>
                      <td>
                        <Status value={version && isPublished(s, published) ? "active" : "pending"} label={inPolicyLabel(s, published, version)} />
                        <br />
                        {!src ? (
                          <span className="muted">{t("Uploaded: no feed")}</span>
                        ) : src.halted_reason ? (
                          <Status value="failed" label={t("Paused")} />
                        ) : (
                          // A rule for versions to come, so no tick: nothing about it is done or waiting.
                          <span className="small-text muted">
                            {ruleLine(src)}
                          </span>
                        )}
                      </td>
                      <td>
                        <div className="row">
                          {src && (
                            <InnerLink className="button" title={t("Approval, quarantine and rollout per group")} href={`#/app/${a.id}`}>
                              <Users size={16} aria-hidden="true" /> {t("Configure rollout")}
                            </InnerLink>
                          )}
                          {src && !src.halted_reason && (
                            <button
                              title={t("Hold new versions: automatic approval and rollout stop; groups keep what they have")}
                              onClick={() => {
                                const reason = window.prompt(t("Pause automatic approval and rollout of {name}? Groups keep what they have. Reason (optional):", { name: a.name }));
                                if (reason === null) return;
                                void act(async () => {
                                  await api.post(`/app-updates/sources/${src.id}/pause`, { reason: reason || undefined });
                                  return t("Rollout of {name} paused.", { name: a.name });
                                });
                              }}
                            >
                              <Hourglass size={16} aria-hidden="true" /> {t("Pause")}
                            </button>
                          )}
                          {src?.halted_reason && (
                            <button
                              onClick={() =>
                                void act(async () => {
                                  await api.post(`/app-updates/sources/${src.id}/resume`, {});
                                  return t("Rollout of {name} resumed.", { name: a.name });
                                })
                              }
                            >
                              <Undo2 size={16} aria-hidden="true" /> {t("Resume")}
                            </button>
                          )}
                          {src?.approved_version && (
                            <button
                              title={t("Move every group to the approved version now, skipping the remaining rollout waits")}
                              onClick={() => {
                                const reason = window.prompt(t("Urgent release of {name} {version}: every group that isn't pinned moves to it now, skipping the rollout waits. Reason:", { name: a.name, version: src.approved_version! }));
                                if (!reason) return;
                                void act(async () => {
                                  const r = await api.post<{ moved: unknown[]; skipped_pinned: unknown[] }>(`/app-updates/sources/${src.id}/versions/${encodeURIComponent(src.approved_version!)}/urgent`, { reason });
                                  return t("{moved} groups moved to {version}; {pinned} pinned groups left alone.", { moved: r.moved.length, version: src.approved_version!, pinned: r.skipped_pinned.length });
                                });
                              }}
                            >
                              <Zap size={16} aria-hidden="true" /> {t("Urgent push")}
                            </button>
                          )}
                          <button className="icon-only" title={t("Remove from this policy (publish to apply)")} aria-label={t("Remove {name} from this policy", { name: a.name })} onClick={() => onRemove(i)}>
                            <Trash2 aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        <Msg msg={msg} />
      </Section>
    </div>
  );
}

interface Assignment {
  policy_id: string;
  version: number;
  priority: number;
}

/** The groups that have this policy, and Assign to a group (its latest version): the device groups,
 * or with `users` the user groups (docs/design/user-groups.md). */
export function PolicyGroups({ policyId, latestVersion, users = false }: { policyId: string; latestVersion?: number | null; users?: boolean }) {
  const base = users ? "user-groups" : "device-groups";
  const [loaded, err] = useLoad<Group[] | { items: Group[] }>(`/${base}`);
  const groups = Array.isArray(loaded) ? loaded : loaded?.items;
  const [byGroup, setByGroup] = useState<Record<string, Assignment[]> | null>(null);
  // Groups that have it because it is on every device group: changed above, not here.
  const [lockedIn, setLockedIn] = useState<string[]>([]);
  const [stamp, setStamp] = useState(0);
  const [pick, setPick] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  useEffect(() => {
    if (!groups) return;
    let live = true;
    Promise.all(
      groups.map((g) =>
        api
          .get<{ assignments: Assignment[]; all_groups?: OnEveryGroup[] }>(`/${base}/${g.id}/policies`)
          .then((r) => [g.id, r.assignments, lockedPolicies(r.all_groups).has(policyId)] as const)
          .catch(() => [g.id, [] as Assignment[], false] as const),
      ),
    ).then((all) => {
      if (!live) return;
      setByGroup(Object.fromEntries(all.map(([id, list]) => [id, list])));
      setLockedIn(all.filter(([, , locked]) => locked).map(([id]) => id));
    });
    return () => {
      live = false;
    };
  }, [loaded, stamp]);
  const having = (groups ?? []).filter((g) => byGroup?.[g.id]?.some((a) => a.policy_id === policyId));
  const others = (groups ?? []).filter((g) => byGroup && !byGroup[g.id]?.some((a) => a.policy_id === policyId));
  const set = async (groupId: string, next: Assignment[], done: string) => {
    try {
      await api.put(`/${base}/${groupId}/policies`, { assignments: next });
      setMsg(done);
      setStamp((n) => n + 1);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const name = (id: string) => groups?.find((g) => g.id === id)?.name ?? id;
  return (
    <div id={users ? "policy-user-groups" : "policy-groups"} className="anchor">
      <Section title={users ? t("User groups") : t("Device groups")} icon={Users}>
        {users && <p className="hint">{t("The policy follows the people in the group to all their devices. A policy goes to device groups or to user groups, not to both.")}</p>}
        {err && <Note tone="bad">{err}</Note>}
        {!latestVersion && <Note>{t("Publish the policy first; then assign it to groups.")}</Note>}
        {byGroup && having.length === 0 && <p className="muted">{t("No group has this policy yet.")}</p>}
        {having.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>{t("Group")}</th>
                <th>{t("Version")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {having.map((g) => {
                const list = byGroup![g.id];
                const a = list.find((x) => x.policy_id === policyId)!;
                return (
                  <tr key={g.id}>
                    <td><ObjLink kind={users ? "user-group" : "group"} id={g.id}>{g.name}</ObjLink></td>
                    <td>
                      v{a.version}
                      {latestVersion && a.version < latestVersion && <div className="small-text warn-text">{t("latest is v{version}", { version: latestVersion })}</div>}
                    </td>
                    <td>
                      {lockedIn.includes(g.id) ? (
                        <span className="muted">{t("on every device group")}</span>
                      ) : (
                        <div className="row">
                          {latestVersion && a.version < latestVersion && (
                            <button onClick={() => void set(g.id, list.map((x) => (x.policy_id === policyId ? { ...x, version: latestVersion } : x)), t("{group} moves to v{version}.", { group: g.name, version: latestVersion }))}>
                              {t("Move to v{version}", { version: latestVersion })}
                            </button>
                          )}
                          <button
                            className="icon-only"
                            title={t("Unassign from {group}", { group: g.name })}
                            aria-label={t("Unassign from {group}", { group: g.name })}
                            onClick={() => {
                              if (!confirm(t("Take this policy off {group}? Its settings are undone on the group's devices.", { group: g.name }))) return;
                              void set(g.id, list.filter((x) => x.policy_id !== policyId), t("Unassigned from {group}.", { group: g.name }));
                            }}
                          >
                            <Trash2 aria-hidden="true" />
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
        {latestVersion && others.length > 0 && (
          <div className="row">
            <select aria-label={t("Group")} value={pick} onChange={(e) => setPick(e.target.value)}>
              <option value="">{t("Choose a group…")}</option>
              {others.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
            <button
              className="primary"
              disabled={!pick}
              onClick={() => {
                const list = byGroup?.[pick] ?? [];
                void set(pick, [...list, { policy_id: policyId, version: latestVersion, priority: users ? 200 : 10 }], t("Assigned v{version} to {group}. Its devices get it at their next sync.", { version: latestVersion, group: name(pick) }));
                setPick("");
              }}
            >
              <Plus size={16} aria-hidden="true" /> {t("Assign to group")}
            </button>
          </div>
        )}
        <Msg msg={msg} />
      </Section>
    </div>
  );
}
