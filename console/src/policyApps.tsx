// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A policy's catalog apps and its groups: which app a setting is, which apps wait for an approved version
// and what for, and which groups have the policy, with Assign to a group. The list itself is policyList.tsx.
import { useEffect, useState, type ReactNode } from "react";
import { Boxes, Plus, Trash2, Users } from "lucide-react";
import { EVERY_GROUP, lockedPolicies, type OnEveryGroup } from "./allGroups";
import { api, type Group, type Setting } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, Note, ObjLink, Section } from "./ui";
import { fmtDateTime, t, tj } from "./i18n";
import type { CatalogApp } from "./apps";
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
      return t("Installed automatically");
    case "desktop.app_upgrade@1":
      return t("Only where it is installed already");
    case "desktop.store_app@1":
      return t("Offered in the app store");
    case "windows.vm_guest_app@1":
      return t("Installed on virtual machines");
    case "linux.helm_release@1":
      return t("Helm app: updated with its settings kept");
    case "linux.container_update@1":
      return t("Container: updated with its settings kept");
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

export type Waiting = NonNullable<CatalogApp["waiting_policies"]>[number];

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
  // The download or the feed fails: nothing goes on until it works, whatever the quarantine says.
  if (add.problem) return { value: "failed", label: add.version ? t("Can't get the package") : t("No version yet"), next: t("{reason} MyDM tries again by itself every hour.", { reason: add.problem.replace(/[.\s]*$/, ".") }) };
  if (add.version_status === "quarantined" && add.ready_at && new Date(add.ready_at) <= new Date())
    return { value: "pending", label: t("Quarantine over"), next: alone ? t("MyDM checks the package and approves it at its next look, within the hour.") : t("MyDM checks the package at its next look, within the hour. Then approve it here.") };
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

interface Assignment {
  policy_id: string;
  version: number;
  priority: number;
}

/** The groups that have this policy, and Assign to a group (its latest version): the device groups,
 * or with `users` the user groups (docs/design/user-groups.md). `blocked` says why the policy can't go
 * to any of them; `onEvery` offers every device group in the same list; `children` come first in the
 * card; `onHaving` hears the names of the groups that have it. */
export function PolicyGroups({
  policyId,
  latestVersion,
  users = false,
  stamp: changed = 0,
  blocked,
  onEvery,
  onHaving,
  children,
}: {
  policyId: string;
  latestVersion?: number | null;
  users?: boolean;
  stamp?: number;
  blocked?: ReactNode;
  onEvery?: () => void;
  onHaving?: (names: string[]) => void;
  children?: ReactNode;
}) {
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
  }, [loaded, stamp, changed]);
  const having = (groups ?? []).filter((g) => byGroup?.[g.id]?.some((a) => a.policy_id === policyId));
  const others = (groups ?? []).filter((g) => byGroup && !byGroup[g.id]?.some((a) => a.policy_id === policyId));
  // Put on or taken off every group above: the choice and what the last one said are over.
  useEffect(() => {
    setPick("");
    setMsg(null);
  }, [changed]);
  const names = byGroup ? having.map((g) => g.name).join("\n") : null;
  useEffect(() => {
    if (names !== null) onHaving?.(names ? names.split("\n") : []);
  }, [names]);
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
        {users && having.length > 0 && <p className="hint">{t("A policy has the same version in every user group: changing it here moves the others too. Settings about the device itself, such as disk encryption, belong to device groups.")}</p>}
        {err && <Note tone="bad">{err}</Note>}
        {children}
        {!latestVersion && <Note>{t("Publish the policy first; then assign it to groups.")}</Note>}
        {byGroup && having.length === 0 && (!users || !!groups?.length) && <p className="muted">{t("No group has this policy yet.")}</p>}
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
        {users && loaded && groups?.length === 0 && (
          <p className="muted">{tj("There are no user groups yet. Create one under {page}, then assign the policy to it here.", { page: <InnerLink href="#/user-groups">{t("User groups")}</InnerLink> })}</p>
        )}
        {latestVersion && blocked && <Note>{blocked}</Note>}
        {latestVersion && (others.length > 0 || onEvery) && (
          <div className="row">
            <select aria-label={t("Group")} value={blocked ? "" : pick} disabled={!!blocked} onChange={(e) => setPick(e.target.value)}>
              <option value="">{t("Choose a group…")}</option>
              {onEvery && <option value={EVERY_GROUP}>{t("Every device group")}</option>}
              {others.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
            {onEvery && pick === EVERY_GROUP ? (
              <button className="primary" disabled={!!blocked} onClick={onEvery}>
                <Boxes size={16} aria-hidden="true" /> {t("Put on every device group")}
              </button>
            ) : (
              <button
                className="primary"
                disabled={!pick || !!blocked}
                onClick={() => {
                  const list = byGroup?.[pick] ?? [];
                  void set(pick, [...list, { policy_id: policyId, version: latestVersion, priority: users ? 200 : 10 }], t("Assigned v{version} to {group}. Its devices get it at their next sync.", { version: latestVersion, group: name(pick) }));
                  setPick("");
                }}
              >
                <Plus size={16} aria-hidden="true" /> {t("Assign to group")}
              </button>
            )}
          </div>
        )}
        {onEvery && !blocked && pick === EVERY_GROUP && <p className="hint">{t("Put the policy on every device group at once. Groups made later and devices without a group get it too. User groups don't.")}</p>}
        <Msg msg={msg} />
      </Section>
    </div>
  );
}
