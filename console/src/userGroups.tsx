// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// User groups (docs/design/user-groups.md), at `#/user-groups/<id>`: groups of device users whose
// policies follow them to their devices. Changing members or mappings first asks the server which
// devices would gain or lose the group's policies (a dry run), then saves.
import { useState } from "react";
import { FileSliders, GitMerge, Laptop, Link2, Pencil, Plus, Trash2, UserMinus, Users } from "lucide-react";
import { api, type EndUser } from "./api";
import { DirectoryCheck } from "./directoryCheck";
import { EffectivePolicyView } from "./effectivePolicyView";
import { userLabel } from "./endUsers";
import { Err, fail, GroupAssignments, Msg, useLoad, type Flash } from "./pages";
import { filterGroups, TreeLayout } from "./sideTree";
import { Empty, InnerLink, Section } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";
import { useKeptFlag, useKeptText } from "./place";

interface UserGroup {
  id: string;
  name: string;
  description?: string | null;
  member_count: number;
  device_count: number;
  policy_count: number;
  mappings: string[];
}

export interface Member {
  id: string;
  username: string;
  display_name: string;
  /** Picked by hand. */
  by_hand: boolean;
  /** The identity provider's groups that bring the person in. */
  through: string[];
  groups_synced_at?: string | null;
  /** When the daily check last confirmed them at the directory (27 Dec 2026). */
  groups_checked_at?: string | null;
  disabled: boolean;
}

interface Reached {
  id: string;
  hostname?: string | null;
  supported: boolean;
}

interface Detail extends UserGroup {
  members: Member[];
  devices: Reached[];
}

export interface Changed {
  people_added: number;
  people_removed: number;
  devices_gaining: Reached[];
  devices_losing: Reached[];
}

/** What a change of people means for devices, to confirm before saving. */
export function changeText(c: Changed): string {
  return [
    tn(c.people_added, "{n} person joins the group.", "{n} people join the group."),
    tn(c.people_removed, "{n} person leaves the group.", "{n} people leave the group."),
    tn(c.devices_gaining.length, "{n} device gets its policies.", "{n} devices get its policies."),
    tn(c.devices_losing.length, "{n} device loses them.", "{n} devices lose them."),
  ].join("\n");
}

/** The IDs picked by hand, with one added or taken out. */
export function handPicked(members: Member[], change: { add?: string; remove?: string }): string[] {
  const ids = members.filter((m) => m.by_hand && m.id !== change.remove).map((m) => m.id);
  return change.add && !ids.includes(change.add) ? [...ids, change.add] : ids;
}

export function UserGroups({ id, go, canManage, canSeePolicies }: { id?: string; go: (route: string) => void; canManage: boolean; canSeePolicies: boolean }) {
  const [list, err, reload] = useLoad<{ items: UserGroup[] }>("/user-groups");
  const [name, setName] = useState("");
  const [q, setQ] = useKeptText("tree.userGroups");
  const [msg, setMsg] = useState<Flash>(null);
  const create = async () => {
    try {
      const g = await api.post<UserGroup>("/user-groups", { name });
      setName("");
      setMsg(null);
      reload();
      go(`user-groups/${g.id}`);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <TreeLayout
      label={t("User groups")}
      active={id}
      search={{ label: t("Find a group"), value: q, onChange: setQ }}
      groups={filterGroups([{ id: "user-groups", nodes: (list?.items ?? []).map((g) => ({ id: g.id, label: g.name, icon: Users, route: `user-groups/${g.id}` })) }], q)}
      foot={
        canManage && (
          <form
            className="settings-tree-add"
            onSubmit={(e) => {
              e.preventDefault();
              void create();
            }}
          >
            <input aria-label={t("New group name")} placeholder={t("New group name")} value={name} onChange={(e) => setName(e.target.value)} />
            <button disabled={!name.trim()}>
              <Plus aria-hidden="true" />
              {t("Create")}
            </button>
          </form>
        )
      }
    >
      <Err msg={err} />
      <Msg msg={msg} />
      {!id && list && <Empty icon={Users}>{list.items.length ? t("Pick a group to see its people, devices and policies.") : t("No user groups yet. Name one to create it.")}</Empty>}
      {!id && <DirectoryCheck canManage={canManage} />}
      {id && (
        <GroupPage
          key={id}
          id={id}
          canManage={canManage}
          canSeePolicies={canSeePolicies}
          onRenamed={reload}
          onDeleted={() => {
            reload();
            go("user-groups");
          }}
        />
      )}
    </TreeLayout>
  );
}

function GroupPage({ id, canManage, canSeePolicies, onRenamed, onDeleted }: { id: string; canManage: boolean; canSeePolicies: boolean; onRenamed: () => void; onDeleted: () => void }) {
  const [g, err, reload] = useLoad<Detail>(`/user-groups/${id}`);
  const [msg, setMsg] = useState<Flash>(null);
  const [effective, setEffective] = useKeptFlag("userGroup.effective");
  if (!g) return <Err msg={err} />;
  /** Ask what would change, confirm, save. */
  const change = async (part: "members" | "mappings", body: object) => {
    try {
      const c = await api.put<Changed>(`/user-groups/${id}/${part}`, { ...body, dry_run: true });
      if (!confirm(changeText(c))) return;
      await api.put<Changed>(`/user-groups/${id}/${part}`, body);
      setMsg(t("Saved."));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const rename = async () => {
    const name = prompt(t("New group name"), g.name)?.trim();
    if (!name || name === g.name) return;
    try {
      await api.patch(`/user-groups/${id}`, { name, description: g.description });
      reload();
      onRenamed();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const remove = async () => {
    if (!confirm(t("Delete the user group {name}? Its people and their devices stay.", { name: g.name }))) return;
    try {
      await api.del(`/user-groups/${id}`);
      onDeleted();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <>
      <Section
        title={t("People in {name}", { name: g.name })}
        icon={Users}
        actions={
          canManage && (
            <>
              <button onClick={() => void rename()}>
                <Pencil aria-hidden="true" />
                {t("Rename")}
              </button>
              <button className="danger" onClick={() => void remove()}>
                <Trash2 aria-hidden="true" />
                {t("Delete group")}
              </button>
            </>
          )
        }
      >
        <Msg msg={msg} />
        {g.members.length === 0 && <p className="muted">{t("Nobody is in this group yet.")}</p>}
        {g.members.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>{t("Person")}</th>
                <th>{t("In the group through")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {g.members.map((m) => (
                <tr key={m.id}>
                  <td>
                    <InnerLink href={`#/end-user/${m.id}`}>{userLabel(m)}</InnerLink>
                    {m.disabled && <div className="muted small-text">{t("Disabled: no device gets policies through this person.")}</div>}
                  </td>
                  <td>
                    {m.by_hand && <div>{t("picked by hand")}</div>}
                    {m.through.map((v) => (
                      <span key={v} className="tag mono">
                        {v}
                      </span>
                    ))}
                    {m.through.length > 0 && m.groups_synced_at && <div className="muted small-text">{t("groups seen {when}", { when: fmtDateTime(m.groups_synced_at) })}</div>}
                    {m.through.length > 0 && m.groups_checked_at && <div className="muted small-text">{t("checked at the directory {when}", { when: fmtDateTime(m.groups_checked_at) })}</div>}
                  </td>
                  <td>
                    {canManage && m.by_hand && (
                      <button className="icon-only" title={t("Take out of the group")} aria-label={t("Take out of the group")} onClick={() => void change("members", { user_ids: handPicked(g.members, { remove: m.id }) })}>
                        <UserMinus aria-hidden="true" />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {canManage && <PersonPicker onPick={(u) => void change("members", { user_ids: handPicked(g.members, { add: u.id }) })} />}
      </Section>
      <Mappings values={g.mappings} canManage={canManage} onChange={(values) => void change("mappings", { values })} />
      <Section title={t("Devices")} icon={Laptop}>
        {g.devices.length === 0 && <p className="muted">{t("No device gets policies through this group.")}</p>}
        {g.devices.map((d) => (
          <div key={d.id} className="row">
            <InnerLink href={`#/device/${d.id}/effective`}>{d.hostname ?? d.id.slice(0, 8)}</InnerLink>
            {!d.supported && <span className="muted small-text">{t("agent older than 26.12.17: gets no user group's policies")}</span>}
          </div>
        ))}
      </Section>
      {canSeePolicies && (
        <Section title={t("Policies of {v1}", { v1: g.name })} icon={FileSliders}>
          <div className="tabs" role="tablist">
            <button role="tab" aria-selected={!effective} className={effective ? "tab" : "tab active"} onClick={() => setEffective(false)}>
              <FileSliders size={16} aria-hidden="true" /> {t("Assignments")}
            </button>
            <button role="tab" aria-selected={effective} className={effective ? "tab active" : "tab"} onClick={() => setEffective(true)}>
              <GitMerge size={16} aria-hidden="true" /> {t("Effective policy")}
            </button>
          </div>
          {effective ? (
            <EffectivePolicyView userGroupId={id} />
          ) : (
            <>
              <p className="hint">{t("A policy has the same version in every user group: changing it here moves the others too. Settings about the device itself, such as disk encryption, belong to device groups.")}</p>
              <GroupAssignments base="user-groups" id={id} priority={200} />
            </>
          )}
        </Section>
      )}
    </>
  );
}

function PersonPicker({ onPick }: { onPick: (u: EndUser) => void }) {
  const [q, setQ] = useState("");
  const [page] = useLoad<{ items: EndUser[] }>(q.trim() ? `/end-users?limit=10&hide_disabled=true&q=${encodeURIComponent(q.trim())}` : null);
  return (
    <div>
      <label className="field">
        <span className="label">{t("Add a person")}</span>
        <input value={q} placeholder={t("Name, username or email")} onChange={(e) => setQ(e.target.value)} />
      </label>
      {q.trim() &&
        page?.items.map((u) => (
          <div key={u.id} className="row">
            <button
              onClick={() => {
                setQ("");
                onPick(u);
              }}
            >
              <Plus aria-hidden="true" />
              {userLabel(u)}
            </button>
            <span className="muted small-text">{u.username}</span>
          </div>
        ))}
    </div>
  );
}

function Mappings({ values, canManage, onChange }: { values: string[]; canManage: boolean; onChange: (values: string[]) => void }) {
  const [seen] = useLoad<{ items: { value: string; people: number }[] }>("/identity-groups");
  const [text, setText] = useState("");
  const add = text.trim();
  return (
    <Section title={t("Groups of the identity provider")} icon={Link2}>
      <p className="hint">{t("People in these groups at the identity provider are in this group too. MyDM learns a person's groups when they sign in.")}</p>
      {values.map((v) => (
        <div key={v} className="row">
          <span className="tag mono">{v}</span>
          {canManage && (
            <button className="icon-only" title={t("Remove")} aria-label={t("Remove")} onClick={() => onChange(values.filter((x) => x !== v))}>
              <Trash2 aria-hidden="true" />
            </button>
          )}
        </div>
      ))}
      {canManage && (
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            if (!add || values.includes(add)) return;
            setText("");
            onChange([...values, add]);
          }}
        >
          <input style={{ width: "19rem", maxWidth: "100%" }} list="seen-idp-groups" aria-label={t("Group at the identity provider")} placeholder={t("Group at the identity provider")} value={text} onChange={(e) => setText(e.target.value)} />
          <datalist id="seen-idp-groups">
            {seen?.items.map((s) => (
              <option key={s.value} value={s.value}>
                {tn(s.people, "{n} person", "{n} people")}
              </option>
            ))}
          </datalist>
          <button disabled={!add || values.includes(add)}>
            <Plus aria-hidden="true" />
            {t("Add")}
          </button>
        </form>
      )}
    </Section>
  );
}
