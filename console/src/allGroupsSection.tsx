// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The policy page's device groups (docs/design/policies-on-every-device-group.md): Every device
// group, which puts the policy on all of them with its version, priority and exceptions, and
// below it the table of the groups that have the policy (policyApps.tsx).
import { useEffect, useState } from "react";
import { Boxes, ShieldCheck, Trash2 } from "lucide-react";
import { changesOf, formOf, type AllGroupsForm, type AllGroupsState } from "./allGroups";
import { api, type Group } from "./api";
import { t } from "./i18n";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { PolicyGroups } from "./policyApps";
import { Note, Section } from "./ui";

export function PolicyDeviceGroups({ policyId, latestVersion, builtIn = false }: { policyId: string; latestVersion?: number | null; builtIn?: boolean }) {
  // Counts changes, so the table below reads the groups again.
  const [stamp, setStamp] = useState(0);
  return (
    <>
      {!builtIn && !!latestVersion && <EveryGroup policyId={policyId} latestVersion={latestVersion} onChanged={() => setStamp((n) => n + 1)} />}
      <PolicyGroups key={stamp} policyId={policyId} latestVersion={latestVersion} />
    </>
  );
}

function EveryGroup({ policyId, latestVersion, onChanged }: { policyId: string; latestVersion: number; onChanged: () => void }) {
  const [state, err, reload] = useLoad<AllGroupsState>(`/policies/${policyId}/all-groups`);
  const [groups] = useLoad<Group[]>("/device-groups");
  const [form, setForm] = useState<AllGroupsForm | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  useEffect(() => setForm(state ? formOf(state) : null), [state]);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!state || !form) return null;

  const act = async (run: () => Promise<unknown>, done: string) => {
    try {
      await run();
      setMsg(done);
      reload();
      onChanged();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const save = (body: Record<string, unknown>) => void act(() => api.put(`/policies/${policyId}/all-groups`, body), t("Saved and signed. Devices get it at their next sync."));
  const end = (unassign: boolean) => void act(() => api.del(`/policies/${policyId}/all-groups?unassign=${unassign}`), t("The policy is no longer on every device group."));
  const name = (id: string) => groups?.find((g) => g.id === id)?.name ?? state.exceptions.find((e) => e.id === id)?.name ?? id;
  const changes = changesOf(state, form);

  return (
    <div id="policy-every-group" className="anchor">
      <Section title={t("Every device group")} icon={Boxes}>
        {!state.enabled ? (
          <>
            <p className="hint">{t("Put the policy on every device group at once. Groups made later and devices without a group get it too. User groups don't.")}</p>
            <button
              className="primary"
              onClick={() => {
                if (confirm(t("Put v{version} of this policy on every device group? All their devices get it at their next sync.", { version: latestVersion }))) save({ version: latestVersion });
              }}
            >
              <Boxes aria-hidden="true" /> {t("Put on every device group")}
            </button>
          </>
        ) : (
          <>
            <Note tone="ok">{t("Every device group has this policy, also groups made later and devices without a group. A new group gets v{version}.", { version: state.version ?? latestVersion })}</Note>
            <div className="row">
              <label>
                {t("Version")}{" "}
                <select value={form.version} onChange={(e) => setForm({ ...form, version: e.target.value })}>
                  <option value="">{t("Each group keeps its version")}</option>
                  {Array.from({ length: latestVersion }, (_, k) => latestVersion - k).map((v) => (
                    <option key={v} value={v}>
                      {t("Move every group to v{version}", { version: v })}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                {t("Priority")} <input type="number" value={form.priority} onChange={(e) => setForm({ ...form, priority: e.target.value })} />
              </label>
            </div>
            <h4>{t("Exceptions")}</h4>
            <p className="hint">{t("An exception doesn't get this policy. You can still assign it to that group by hand, with a version and priority of its own.")}</p>
            {form.exceptions.map((id) => (
              <div className="row" key={id}>
                <span>{name(id)}</span>
                <button className="icon-only" title={t("Remove")} aria-label={t("Remove")} onClick={() => setForm({ ...form, exceptions: form.exceptions.filter((x) => x !== id) })}>
                  <Trash2 aria-hidden="true" />
                </button>
              </div>
            ))}
            <select aria-label={t("Add an exception…")} value="" onChange={(e) => e.target.value && setForm({ ...form, exceptions: [...form.exceptions, e.target.value] })}>
              <option value="">{t("Add an exception…")}</option>
              {(groups ?? [])
                .filter((g) => !form.exceptions.includes(g.id))
                .map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
            </select>
            <div className="row">
              <button className="primary" disabled={!changes} onClick={() => changes && save(changes)}>
                <ShieldCheck aria-hidden="true" /> {t("Save and sign")}
              </button>
              <button
                onClick={() => {
                  if (confirm(t("Stop putting this policy on every device group? The groups keep it as an ordinary assignment; new groups no longer get it."))) end(false);
                }}
              >
                {t("Stop, groups keep it")}
              </button>
              <button
                className="danger"
                onClick={() => {
                  if (confirm(t("Take this policy off every device group? Its settings are undone on their devices. Exceptions keep what they were given by hand."))) end(true);
                }}
              >
                <Trash2 aria-hidden="true" /> {t("Take it off every group")}
              </button>
            </div>
          </>
        )}
        <Msg msg={msg} />
      </Section>
    </div>
  );
}
