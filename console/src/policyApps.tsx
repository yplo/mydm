// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The policy page's apps and groups (docs/design/app-lifecycle-and-internal-app-store.md, "Console flow"):
// which catalog apps the policy installs, with their rollout controls (open, remove, pause or resume
// automatic rollout, urgent release of the approved version), and which device groups have the policy,
// with Assign to a group, so a policy goes from apps to devices without leaving the page.
import { useEffect, useState } from "react";
import { AppWindow, Hourglass, Plus, Trash2, Undo2, Users, Zap } from "lucide-react";
import { api, type Group, type Setting } from "./api";
import { AppIcon } from "./appIcon";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, Empty, Note, Section, Status } from "./ui";
import { t, tn } from "./i18n";
import type { CatalogApp } from "./apps";
import { PackageName } from "./feedPackage";

/** How an app setting lands on devices, by setting type. */
export function appModeLabel(type: string): string {
  switch (type) {
    case "desktop.applications@1":
    case "desktop.runtime@1":
    case "linux.apk_package@1":
    case "freebsd.pkg_package@1":
      return t("Install everywhere");
    case "desktop.app_upgrade@1":
      return t("Upgrade where installed");
    case "desktop.store_app@1":
      return t("Offered in the app store");
    case "windows.vm_guest_app@1":
      return t("Virtual machines only");
    case "android.applications@1":
      return t("Android app");
    default:
      return type;
  }
}

/** The catalog app a setting installs, if any: `mdm.app_id`, or an uploaded Android app by package. */
export function appOfSetting(s: Setting, catalog: CatalogApp[]): CatalogApp | undefined {
  const v = (s.value ?? {}) as { mdm?: { app_id?: string }; packageName?: string };
  const id = v.mdm?.app_id?.toLowerCase();
  if (id) return catalog.find((a) => a.id.toLowerCase() === id);
  if (s.type === "android.applications@1" && v.packageName) return catalog.find((a) => a.platform === "android" && a.identifier === v.packageName);
  return undefined;
}

/** The apps in the policy's settings, with their rollout controls. Remove takes the setting out of
 * the editor (publish to apply), like the setting's own bin. */
export function PolicyApps({ settings, onRemove }: { settings: Setting[]; onRemove: (index: number) => void }) {
  const [catalog, err, reload] = useLoad<CatalogApp[]>("/apps");
  const [msg, setMsg] = useState<Flash>(null);
  const rows = settings.map((s, i) => ({ s, i, app: catalog ? appOfSetting(s, catalog) : undefined })).filter((r) => r.app);
  const act = async (what: () => Promise<Flash>) => {
    try {
      setMsg(await what());
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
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
        {catalog && rows.length === 0 && <Empty icon={AppWindow}>{t("No catalog apps in this policy. Add them from the catalog with Add to policy.")}</Empty>}
        {rows.length > 0 && (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>{t("App")}</th>
                  <th>{t("On devices")}</th>
                  <th>{t("Approved")}</th>
                  <th>{t("Rollout")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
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
                      </td>
                      <td>{appModeLabel(s.type)}</td>
                      <td>
                        {src?.approved_version ?? a.latest_version_code ?? "—"}
                        {(src?.pending ?? 0) > 0 && <div className="small-text warn-text">{tn(src!.pending, "{n} waiting", "{n} waiting")}</div>}
                      </td>
                      <td>
                        {!src ? (
                          <span className="muted">{t("Uploaded: no feed")}</span>
                        ) : src.halted_reason ? (
                          <Status value="failed" label={t("Paused")} />
                        ) : (
                          <Status value="active" label={src.approval === "manual" ? t("Manual approval") : t("Automatic")} />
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

/** The device groups that have this policy, and Assign to a group (its latest version). */
export function PolicyGroups({ policyId, latestVersion }: { policyId: string; latestVersion?: number | null }) {
  const [groups, err] = useLoad<Group[]>("/device-groups");
  const [byGroup, setByGroup] = useState<Record<string, Assignment[]> | null>(null);
  const [stamp, setStamp] = useState(0);
  const [pick, setPick] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  useEffect(() => {
    if (!groups) return;
    let live = true;
    Promise.all(
      groups.map((g) =>
        api
          .get<{ assignments: Assignment[] }>(`/device-groups/${g.id}/policies`)
          .then((r) => [g.id, r.assignments] as const)
          .catch(() => [g.id, [] as Assignment[]] as const),
      ),
    ).then((all) => live && setByGroup(Object.fromEntries(all)));
    return () => {
      live = false;
    };
  }, [groups, stamp]);
  const having = (groups ?? []).filter((g) => byGroup?.[g.id]?.some((a) => a.policy_id === policyId));
  const others = (groups ?? []).filter((g) => byGroup && !byGroup[g.id]?.some((a) => a.policy_id === policyId));
  const set = async (groupId: string, next: Assignment[], done: string) => {
    try {
      await api.put(`/device-groups/${groupId}/policies`, { assignments: next });
      setMsg(done);
      setStamp((n) => n + 1);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const name = (id: string) => groups?.find((g) => g.id === id)?.name ?? id;
  return (
    <div id="policy-groups" className="anchor">
      <Section title={t("Device groups")} icon={Users}>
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
                    <td>{g.name}</td>
                    <td>
                      v{a.version}
                      {latestVersion && a.version < latestVersion && <div className="small-text warn-text">{t("latest is v{version}", { version: latestVersion })}</div>}
                    </td>
                    <td>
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
                void set(pick, [...list, { policy_id: policyId, version: latestVersion, priority: 10 }], t("Assigned v{version} to {group}. Its devices get it at their next sync.", { version: latestVersion, group: name(pick) }));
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
