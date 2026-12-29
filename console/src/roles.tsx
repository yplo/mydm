// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Settings → Roles (docs/design/role-based-access-control-for-admins.md, "Build spec: custom
// roles"): built-in roles to look at and copy, custom roles with a permission grid by area, who
// holds each role and its history. Also the role picker the account, token and sign-on forms use.

import { Fragment, useState } from "react";
import { Copy, History, Pencil, Plus, Save, ShieldCheck, Trash2 } from "lucide-react";
import { fmtDateTime, t, tn } from "./i18n";
import { Msg, useLoad, type Flash } from "./pages";
import { heldOrFail, roleApi, RoleHeldError } from "./roleRequests";
import { nice, Note, Section } from "./ui";

/** Built-in roles below Owner, for servers that don't list roles yet. */
const BUILT_IN = ["admin", "policy_author", "app_manager", "helpdesk", "auditor", "read_only"];

export interface Role {
  key: string;
  name: string;
  built_in: boolean;
  description?: string;
  permissions: string[];
  used_by: { accounts: string[]; api_tokens: string[]; idp_groups: string[] };
}

export interface Permission {
  permission: string;
  area: string;
  title: string;
  assignable: boolean;
}

interface RoleVersion {
  version: number;
  action: string;
  name: string;
  permissions: string[];
  changed_by: string;
  changed_at: string;
}

/** A role as people read it: a custom role's name, a built-in role's words. */
export function roleName(key: string, roles: Role[] | null): string {
  return roles?.find((r) => r.key === key && !r.built_in)?.name ?? nice(key.replace(/^custom:/, ""));
}

/** The roles on offer, built-in ones first; a role already chosen is always among them. */
export function roleChoices(roles: Role[] | null, owner: boolean, current: string): string[] {
  const keys = [...(owner ? ["owner"] : []), ...BUILT_IN, ...(roles ?? []).filter((r) => !r.built_in).map((r) => r.key)];
  return keys.includes(current) ? keys : [...keys, current];
}

/** Permissions by area, in the server's order, without areas a custom role can't use. */
export function byArea(perms: Permission[]): [string, Permission[]][] {
  const m = new Map<string, Permission[]>();
  for (const p of perms) if (p.assignable) m.set(p.area, [...(m.get(p.area) ?? []), p]);
  return [...m];
}

/** What a change added and removed, against the version before it. */
export function changes(now: string[], before: string[]): { added: string[]; removed: string[] } {
  return { added: now.filter((p) => !before.includes(p)), removed: before.filter((p) => !now.includes(p)) };
}

export function useRoles(): Role[] | null {
  return useLoad<Role[]>("/roles")[0];
}

export function RoleSelect({ value, roles, owner = false, onChange }: { value: string; roles: Role[] | null; owner?: boolean; onChange: (key: string) => void }) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value)}>
      {roleChoices(roles, owner, value).map((k) => (
        <option key={k} value={k}>
          {roleName(k, roles)}
        </option>
      ))}
    </select>
  );
}

interface Draft {
  /** null = a new role. */
  key: string | null;
  based_on?: string;
  name: string;
  description: string;
  permissions: string[];
}

function RoleForm({ value, perms, holders, onChange, onSave, onCancel }: { value: Draft; perms: Permission[]; holders: number; onChange: (d: Draft) => void; onSave: () => void; onCancel: () => void }) {
  const has = (p: string) => value.permissions.includes(p);
  const set = (list: string[], on: boolean) =>
    onChange({ ...value, permissions: on ? [...new Set([...value.permissions, ...list])] : value.permissions.filter((p) => !list.includes(p)) });
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        onSave();
      }}
    >
      <label className="field">
        <span className="label">{t("Name")}</span>
        <input value={value.name} maxLength={100} onChange={(e) => onChange({ ...value, name: e.target.value })} />
      </label>
      <label className="field">
        <span className="label">{t("Description")}</span>
        <input value={value.description} maxLength={500} onChange={(e) => onChange({ ...value, description: e.target.value })} />
      </label>
      {byArea(perms).map(([area, list]) => {
        const keys = list.map((p) => p.permission);
        return (
          <fieldset key={area}>
            <legend>{area}</legend>
            <button type="button" className="link" onClick={() => set(keys, !keys.every(has))}>
              {keys.every(has) ? t("Clear all") : t("Select all")}
            </button>
            {list.map((p) => (
              <label key={p.permission} className="field checkbox">
                <input type="checkbox" checked={has(p.permission)} onChange={(e) => set([p.permission], e.target.checked)} />
                <span>
                  {p.title} <small className="muted mono permission">{p.permission}</small>
                </span>
              </label>
            ))}
          </fieldset>
        );
      })}
      <p className="hint">{t("Managing roles, accounts, keys, security settings and server updates stays with Owners and can't be part of a custom role.")}</p>
      {value.key && holders > 0 && <p className="hint">{t("Changing the permissions signs out everyone who holds this role.")}</p>}
      <button className="primary" disabled={!value.name.trim() || value.permissions.length === 0}>
        <Save aria-hidden="true" />
        {t("Save")}
      </button>{" "}
      <button type="button" onClick={onCancel}>
        {t("Cancel")}
      </button>
    </form>
  );
}

function RoleHistory({ roleKey }: { roleKey: string }) {
  const [list, err] = useLoad<RoleVersion[]>(`/roles/${encodeURIComponent(roleKey)}/history`, [roleKey]);
  if (err) return <Note tone="bad">{err}</Note>;
  return (
    <table>
      <thead>
        <tr>
          <th>{t("Version")}</th>
          <th>{t("When")}</th>
          <th>{t("Who")}</th>
          <th>{t("Name")}</th>
          <th>{t("Added")}</th>
          <th>{t("Removed")}</th>
        </tr>
      </thead>
      <tbody>
        {(list ?? []).map((v, i) => {
          const d = changes(v.permissions, list![i + 1]?.permissions ?? []);
          return (
            <tr key={v.version}>
              <td>{v.version}</td>
              <td>{fmtDateTime(v.changed_at)}</td>
              <td>{v.changed_by}</td>
              <td>{v.name}</td>
              <td className="mono permission">{d.added.join(", ") || "—"}</td>
              <td className="mono permission">{d.removed.join(", ") || "—"}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/** The Roles section of Settings (Owner). */
export function Roles() {
  const [roles, err, reload] = useLoad<Role[]>("/roles");
  const [perms] = useLoad<Permission[]>("/permissions");
  const [draft, setDraft] = useState<Draft | null>(null);
  const [open, setOpen] = useState<{ key: string; what: "permissions" | "history" } | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const act = async (fn: () => Promise<unknown>, ok: string) => {
    try {
      await fn();
      setMsg(ok);
      reload();
    } catch (e) {
      // Nothing to correct in the form of a change that waits for a second admin.
      if (e instanceof RoleHeldError) setDraft(null);
      setMsg(heldOrFail(e));
    }
  };
  const start = (d: Draft) => {
    setOpen(null);
    setMsg(null);
    setDraft(d);
  };
  const toggle = (key: string, what: "permissions" | "history") => setOpen(open?.key === key && open.what === what ? null : { key, what });
  const assignable = new Set((perms ?? []).filter((p) => p.assignable).map((p) => p.permission));
  const copy = (r: Role) =>
    start({
      key: null,
      based_on: r.key,
      name: t("Copy of {name}", { name: r.name }),
      description: r.description ?? "",
      permissions: r.permissions.includes("*") ? [...assignable] : r.permissions.filter((p) => assignable.has(p)),
    });
  const holders = (r: Role) => r.used_by.accounts.length + r.used_by.api_tokens.length + r.used_by.idp_groups.length;
  const save = (d: Draft) =>
    act(
      async () => {
        const body = { name: d.name.trim(), description: d.description.trim(), permissions: d.permissions };
        if (d.key) await roleApi.patch(`/roles/${encodeURIComponent(d.key)}`, body);
        else await roleApi.post("/roles", { ...body, based_on: d.based_on });
        setDraft(null);
      },
      t("Saved {name}.", { name: d.name.trim() }),
    );
  const form = draft && perms && (
    <RoleForm
      value={draft}
      perms={perms}
      holders={holders(roles?.find((r) => r.key === draft.key) ?? { key: "", name: "", built_in: false, permissions: [], used_by: { accounts: [], api_tokens: [], idp_groups: [] } })}
      onChange={setDraft}
      onSave={() => void save(draft)}
      onCancel={() => setDraft(null)}
    />
  );
  return (
    <Section
      title={t("Roles")}
      icon={ShieldCheck}
      actions={
        <button disabled={!perms} onClick={() => start({ key: null, name: "", description: "", permissions: [] })}>
          <Plus aria-hidden="true" />
          {t("New role")}
        </button>
      }
    >
      <p className="muted">
        {t("What console accounts, API tokens and identity provider groups may do. Built-in roles can't be changed: copy one and tick permissions on or off to make your own.")}
      </p>
      {err && <Note tone="bad">{err}</Note>}
      <Msg msg={msg} />
      {draft && !draft.key && (
        <>
          <h3>{t("New role")}</h3>
          {form}
        </>
      )}
      <table>
        <thead>
          <tr>
            <th>{t("Role")}</th>
            <th>{t("Permissions")}</th>
            <th>{t("Held by")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {(roles ?? []).map((r) => (
            <Fragment key={r.key}>
              <tr>
                <td>
                  {r.name} <small className="muted">{r.built_in ? t("built-in") : r.key}</small>
                  {r.description && <div className="muted small-text">{r.description}</div>}
                </td>
                <td style={{ whiteSpace: "nowrap" }}>
                  <button className="link" onClick={() => toggle(r.key, "permissions")}>
                    {r.permissions.includes("*") ? t("Everything") : tn(r.permissions.length, "{n} permission", "{n} permissions")}
                  </button>
                </td>
                <td>
                  {holders(r) === 0 && <span className="muted">{t("nobody")}</span>}
                  {r.used_by.accounts.length > 0 && <div>{t("Accounts: {names}", { names: r.used_by.accounts.join(", ") })}</div>}
                  {r.used_by.api_tokens.length > 0 && <div>{t("API tokens: {names}", { names: r.used_by.api_tokens.join(", ") })}</div>}
                  {r.used_by.idp_groups.length > 0 && <div>{t("IdP groups: {names}", { names: r.used_by.idp_groups.join(", ") })}</div>}
                </td>
                <td>
                  <button disabled={!perms} onClick={() => copy(r)}>
                    <Copy aria-hidden="true" />
                    {t("Copy")}
                  </button>{" "}
                  {!r.built_in && (
                    <>
                      <button disabled={!perms} onClick={() => start({ key: r.key, name: r.name, description: r.description ?? "", permissions: r.permissions })}>
                        <Pencil aria-hidden="true" />
                        {t("Edit")}
                      </button>{" "}
                      <button onClick={() => toggle(r.key, "history")}>
                        <History aria-hidden="true" />
                        {t("History")}
                      </button>{" "}
                      <button
                        className="danger"
                        disabled={holders(r) > 0}
                        title={holders(r) > 0 ? t("In use: give its holders another role first.") : undefined}
                        onClick={() => window.confirm(t("Delete the role {name}?", { name: r.name })) && void act(() => roleApi.del(`/roles/${encodeURIComponent(r.key)}`), t("Deleted {name}.", { name: r.name }))}
                      >
                        <Trash2 aria-hidden="true" />
                        {t("Delete")}
                      </button>
                    </>
                  )}
                </td>
              </tr>
              {draft?.key === r.key && (
                <tr>
                  <td colSpan={4}>{form}</td>
                </tr>
              )}
              {open?.key === r.key && (
                <tr>
                  <td colSpan={4}>
                    {open.what === "history" ? (
                      <RoleHistory roleKey={r.key} />
                    ) : (
                      <ul>
                        {(perms ?? [])
                          .filter((p) => r.permissions.includes("*") || r.permissions.includes(p.permission))
                          .map((p) => (
                            <li key={p.permission}>
                              {p.area}: {p.title} <small className="muted mono permission">{p.permission}</small>
                            </li>
                          ))}
                      </ul>
                    )}
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
    </Section>
  );
}
