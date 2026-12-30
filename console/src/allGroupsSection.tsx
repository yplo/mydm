// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The policy page's groups (docs/design/policies-on-every-device-group.md, user-groups.md): one card
// for device groups, where every device group is a choice in the list and, once chosen, has its
// version, priority and exceptions, and one for user groups, which says why a policy can't go there.
import { useEffect, useState } from "react";
import { ShieldCheck, Trash2 } from "lucide-react";
import { changesOf, formOf, userGroupBlock, type AllGroupsForm, type AllGroupsState } from "./allGroups";
import { api, type Group, type Setting, type SettingType } from "./api";
import { t } from "./i18n";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { PolicyGroups } from "./policyApps";
import { Note } from "./ui";

/** `builtIn`: MyDM keeps the policy on every group itself. `defaultPolicy`: a platform's default. */
export function PolicyGroupCards({ policyId, latestVersion, builtIn = false, defaultPolicy = false, types }: { policyId: string; latestVersion?: number | null; builtIn?: boolean; defaultPolicy?: boolean; types?: SettingType[] }) {
  const own = !builtIn && !!latestVersion;
  const [state, err, reload] = useLoad<AllGroupsState>(own ? `/policies/${policyId}/all-groups` : null);
  const [published] = useLoad<{ policy: { settings: Setting[] } }>(own ? `/policies/${policyId}/versions/${latestVersion}` : null);
  // Counts changes, so the tables read the groups again.
  const [stamp, setStamp] = useState(0);
  const [deviceGroups, setDeviceGroups] = useState<string[]>([]);
  const [userGroups, setUserGroups] = useState<string[]>([]);
  const [msg, setMsg] = useState<Flash>(null);
  const act = async (run: () => Promise<unknown>, done: string) => {
    try {
      await run();
      setMsg(done);
      reload();
      setStamp((n) => n + 1);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const save = (body: Record<string, unknown>) => void act(() => api.put(`/policies/${policyId}/all-groups`, body), t("Saved and signed. Devices get it at their next sync."));
  const end = (unassign: boolean) => void act(() => api.del(`/policies/${policyId}/all-groups?unassign=${unassign}`), t("The policy is no longer on every device group."));
  const putOnEvery = () => {
    if (confirm(t("Put v{version} of this policy on every device group? All their devices get it at their next sync.", { version: latestVersion! }))) save({ version: latestVersion });
  };

  const schemaOf = (type: string) => types?.find((x) => x.type === type)?.schema;
  const block = userGroupBlock({
    defaultPolicy,
    onEvery: !!state?.enabled,
    deviceGroups,
    settingTypes: (published?.policy.settings ?? []).map((s) => s.type),
    deviceOnly: (type) => schemaOf(type)?.["x-user-groups"] === false,
  });
  const stackHint = t("To use the same settings there as well, make a second policy that is built on this one and assign that.");
  const userBlocked =
    block?.why === "default"
      ? t("A platform's default policy belongs to device groups.")
      : block?.why === "settings"
        ? t("These settings are about the device itself, so this policy can't go to user groups: {list}.", { list: block.types.map((x) => schemaOf(x)?.title ?? x).join(", ") })
        : block?.why === "every"
          ? `${t("This policy is on every device group, so it can't go to user groups too.")} ${stackHint}`
          : block?.why === "device-groups"
            ? `${t("This policy is on device groups ({list}), so it can't go to user groups too.", { list: block.names.join(", ") })} ${stackHint}`
            : undefined;
  const deviceBlocked = userGroups.length ? `${t("This policy is on user groups ({list}), so it can't go to device groups too.", { list: userGroups.join(", ") })} ${stackHint}` : undefined;

  return (
    <>
      <PolicyGroups policyId={policyId} latestVersion={latestVersion} stamp={stamp} blocked={deviceBlocked} onEvery={state && !state.enabled ? putOnEvery : undefined} onHaving={setDeviceGroups}>
        {err && <Note tone="bad">{err}</Note>}
        {state?.enabled && <EveryGroup state={state} latestVersion={latestVersion!} save={save} end={end} />}
        <Msg msg={msg} />
      </PolicyGroups>
      {!builtIn && <PolicyGroups users policyId={policyId} latestVersion={latestVersion} blocked={userBlocked} onHaving={setUserGroups} />}
    </>
  );
}

/** What a policy on every device group has for all of them, and how to end it. */
function EveryGroup({ state, latestVersion, save, end }: { state: AllGroupsState; latestVersion: number; save: (body: Record<string, unknown>) => void; end: (unassign: boolean) => void }) {
  const [groups] = useLoad<Group[]>("/device-groups");
  const [form, setForm] = useState<AllGroupsForm>(formOf(state));
  useEffect(() => setForm(formOf(state)), [state]);
  const name = (id: string) => groups?.find((g) => g.id === id)?.name ?? state.exceptions.find((e) => e.id === id)?.name ?? id;
  const changes = changesOf(state, form);

  return (
    <div id="policy-every-group" className="anchor">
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
    </div>
  );
}
