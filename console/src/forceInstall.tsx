// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Force now on an Android app's page (docs/contracts/v1.md §45.2): the groups whose policies have the
// app, on which its install goes past roaming, metered networks and the person's pause, and the
// buttons that force it or end the force. A force ends by itself with the app's next version.
import { useState } from "react";
import { Undo2, Zap } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Note, ObjLink, Section, Status } from "./ui";
import { t, tn } from "./i18n";

export interface ForcedItem {
  group_id: string;
  group_name: string;
  policy_id: string;
  policy_version: number;
  version_code?: number | null;
  outcome: string;
  rules_hold_critical: boolean;
}

/** Whether Force now can change something on this item. */
export const canForce = (i: ForcedItem) => i.outcome === "ready";

/** What forcing did, in words: how many groups, and the ones whose rules still hold it back. */
export function forceResult(name: string, items: ForcedItem[]): string {
  const groups = (l: ForcedItem[]) => [...new Map(l.map((i) => [i.group_id, i.group_name])).values()];
  const done = groups(items.filter((i) => i.outcome === "forced"));
  if (done.length === 0) return t("Nothing changed: {name} is forced already, or no policy installs it.", { name });
  const held = groups(items.filter((i) => i.outcome === "forced" && i.rules_hold_critical));
  const text = tn(done.length, "{name} is forced on {n} group. Connected phones are told to sync now.", "{name} is forced on {n} groups. Connected phones are told to sync now.", { name });
  return held.length === 0 ? text : `${text} ${t("The download rules of {groups} make critical items wait too, so it still waits there.", { groups: held.join(", ") })}`;
}

function State({ item }: { item: ForcedItem }) {
  switch (item.outcome) {
    case "forced":
      return <Status value="active" label={t("Forced until the next version")} />;
    case "critical":
      return <Status value="active" label={t("Always critical (set in the policy)")} />;
    case "ready":
      return <span className="muted">{t("Follows the download rules")}</span>;
    default:
      return <span className="muted">{t("Not installed by the policy")}</span>;
  }
}

/** The section on an Android app's page; nothing when no group's policy has the app. */
export function ForceInstall({ appId, name }: { appId: string; name: string }) {
  const [d, err, reload] = useLoad<{ items: ForcedItem[] }>(`/apps/${appId}/force-install`);
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState(false);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!d || d.items.length === 0) return null;
  const send = async (groups: string[], end: boolean) => {
    let reason: string | null = null;
    if (!end) {
      reason = window.prompt(t("Force {name} now? Phones download it also while roaming or on a metered network, which can cost money. Reason (optional):", { name }));
      if (reason === null) return;
    }
    setBusy(true);
    try {
      const r = await api.post<{ items: ForcedItem[] }>(`/apps/${appId}/force-install${end ? "/end" : ""}`, { group_ids: groups, reason: reason || undefined });
      setMsg(end ? t("{name} follows the download rules again.", { name }) : forceResult(name, r.items));
      reload();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const open = [...new Set(d.items.filter(canForce).map((i) => i.group_id))];
  return (
    <Section
      title={t("Force now")}
      icon={Zap}
      actions={
        open.length > 1 && (
          <button disabled={busy} onClick={() => void send(open, false)}>
            <Zap size={16} aria-hidden="true" /> {t("Force on every group")}
          </button>
        )
      }
    >
      <p className="hint">{t("Installs this version also while a phone roams, is on a metered network or its user paused downloads. It ends by itself with the next version. Updates still wait for business hours where a policy sets them.")}</p>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>{t("Group")}</th>
              <th>{t("Version code")}</th>
              <th>{t("Status")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {d.items.map((i) => (
              <tr key={`${i.group_id} ${i.policy_id}`}>
                <td>
                  <ObjLink kind="group" id={i.group_id}>
                    {i.group_name}
                  </ObjLink>
                </td>
                <td>{i.version_code ?? "—"}</td>
                <td>
                  <State item={i} />
                  {i.rules_hold_critical && <div className="small-text warn-text">{t("This group's download rules make critical items wait too")}</div>}
                </td>
                <td>
                  {canForce(i) && (
                    <button disabled={busy} onClick={() => void send([i.group_id], false)}>
                      <Zap size={16} aria-hidden="true" /> {t("Force now")}
                    </button>
                  )}
                  {i.outcome === "forced" && (
                    <button disabled={busy} onClick={() => void send([i.group_id], true)}>
                      <Undo2 size={16} aria-hidden="true" /> {t("End")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Msg msg={msg} />
    </Section>
  );
}
