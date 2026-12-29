// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Device users (PLAN.md, Device users): the people who use the devices, not console accounts.
// Devices enroll without one; here an admin creates users (or imports a CSV) and assigns devices.
import { Fragment, useEffect, useState } from "react";
import { SsoSessions } from "./ssoApps";
import { EndUserSync } from "./userSync";
import { Ban, CircleCheck, Contact, FileUp, KeyRound, Laptop, Link2, LogIn, RotateCcw, Save, Search, ShieldCheck, Trash2, Unlink, UserPlus, Users as UsersIcon } from "lucide-react";
import { api, type Device, type EndUser, type Group } from "./api";
import { getAssertion } from "./webauthn";
import { fail, Msg, useServerPage, useLoad, type Flash } from "./pages";
import { InnerLink, PlatformIcon, Empty, nice, Note, ObjLink, Section, Status } from "./ui";
import { GroupLink, groupsPath } from "./deviceLinks";
import { usersFromCsv, type UserRow } from "./endUsersCsv";
import { fmtDateTime, t, tn } from "./i18n";
import { formChanges } from "./changes";
import { SaveBar } from "./saveBar";

type Go = (route: string) => void;

/** A search string that settles 300 ms after the last keystroke. */
function useSettled(q: string): string {
  const [v, setV] = useState("");
  useEffect(() => {
    const id = setTimeout(() => setV(q.trim()), 300);
    return () => clearTimeout(id);
  }, [q]);
  return v;
}

/** Up to `max` group names as labels, then "+N more" (title lists them all). */
export function groupsShown(groups: string[] | undefined, max?: number): { shown: string[]; more: number } {
  const all = groups ?? [];
  const n = max === undefined ? all.length : Math.max(0, max);
  return { shown: all.slice(0, n), more: Math.max(0, all.length - n) };
}

function IdpGroups({ groups, max }: { groups?: string[]; max?: number }) {
  const { shown, more } = groupsShown(groups, max);
  if (shown.length === 0) return <span className="muted">—</span>;
  return (
    <span title={(groups ?? []).join(", ")}>
      {shown.map((g) => (
        <span key={g} className="tag mono">
          {g}
        </span>
      ))}
      {more > 0 && <span className="muted small-text">{t("+{n} more", { n: more })}</span>}
    </span>
  );
}

export function userLabel(u: Pick<EndUser, "display_name" | "username">): string {
  return u.display_name || u.username;
}

const FIELDS: [keyof UserRow, string][] = [
  ["username", t("Username")],
  ["display_name", t("Full name")],
  ["email", t("Email")],
  ["department", t("Department")],
  ["employee_id", t("Employee ID")],
];

function UserFields({ value, onChange }: { value: UserRow; onChange: (v: UserRow) => void }) {
  return (
    <>
      {FIELDS.map(([k, label]) => (
        <label className="field" key={k}>
          <span className="label">{label}</span>
          <input value={value[k] ?? ""} type={k === "email" ? "email" : "text"} onChange={(e) => onChange({ ...value, [k]: e.target.value })} />
        </label>
      ))}
      <label className="field">
        <span className="label">{t("Notes")}</span>
        <textarea rows={2} value={value.notes ?? ""} onChange={(e) => onChange({ ...value, notes: e.target.value })} />
      </label>
    </>
  );
}

const EMPTY: UserRow = { username: "" };

export function EndUsers({ go, canImportTokens = false, canManageTokens = false }: { go: Go; canImportTokens?: boolean; canManageTokens?: boolean }) {
  const [q, setQ] = useState("");
  const search = useSettled(q);
  const paged = useServerPage<EndUser>(`/end-users${search ? `?q=${encodeURIComponent(search)}` : ""}`, "deviceUsers");
  const { rows, err, reload } = paged;
  // The column only when someone on the page signed in through the identity provider.
  const showGroups = rows?.some((u) => (u.idp_groups?.length ?? 0) > 0) ?? false;
  const [form, setForm] = useState<UserRow>(EMPTY);
  const [msg, setMsg] = useState<Flash>(null);
  const [imported, setImported] = useState<{ created: number; existing: number; invalid: number; rows: { row: number; username: string; result: string; error?: string }[] } | null>(null);

  const create = async () => {
    try {
      const u = await api.post<EndUser>("/end-users", form);
      setForm(EMPTY);
      setMsg(t("Created {name}.", { name: userLabel(u) }));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };

  const importFile = async (file: File) => {
    setImported(null);
    try {
      let users: UserRow[];
      try {
        users = usersFromCsv(await file.text());
      } catch {
        setMsg({ error: t("The file has no username column. The first row must name the columns, e.g. username,name,email,department,employee_id.") });
        return;
      }
      if (users.length === 0) {
        setMsg({ error: t("The file has no users.") });
        return;
      }
      const r = await api.post<NonNullable<typeof imported>>("/end-users/import", { users });
      setImported(r);
      setMsg(t("Imported: {created} created, {existing} already there, {invalid} not valid.", { created: r.created, existing: r.existing, invalid: r.invalid }));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };

  return (
    <>
      <Section title={t("Device users")} icon={UsersIcon}>
        <div className="searchbox">
          <Search size={16} aria-hidden="true" />
          <input className="search" placeholder={t("Search username, name, email, department or employee ID")} value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        {err && <Note tone="bad">{err}</Note>}
        {rows && rows.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>{t("User")}</th>
                <th>{t("Email")}</th>
                <th>{t("Department")}</th>
                {showGroups && <th>{t("Identity provider groups")}</th>}
                <th>{t("Devices")}</th>
                <th>{t("State")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((u) => (
                <tr key={u.id} className="click" onClick={() => go(`end-user/${u.id}`)}>
                  <td>
                    <strong>
                      <ObjLink kind="end-user" id={u.id}>
                        {userLabel(u)}
                      </ObjLink>
                    </strong>
                    {u.display_name && <div className="muted small-text mono">{u.username}</div>}
                  </td>
                  <td>{u.email ?? "—"}</td>
                  <td>{u.department ?? "—"}</td>
                  {showGroups && (
                    <td>
                      <IdpGroups groups={u.idp_groups} max={3} />
                    </td>
                  )}
                  <td>{u.device_count}</td>
                  <td>
                    <Status value={u.disabled_at ? "disabled" : "active"} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {paged.pager}
        {rows?.length === 0 && <Empty icon={Contact}>{search ? t("No user matches this search.") : t("No device users yet. Create one below or import a CSV file, then assign devices to them.")}</Empty>}
      </Section>
      <Section title={t("New device user")} icon={UserPlus}>
        <UserFields value={form} onChange={setForm} />
        <button className="primary" disabled={!form.username.trim()} onClick={create}>
          <UserPlus aria-hidden="true" />
          {t("Create user")}
        </button>
        <h3>{t("Import from a CSV file")}</h3>
        <p className="muted">
          {t("The first row names the columns: username (required), name, email, department, employee_id, notes. Users whose username is already here are left as they are.")}
        </p>
        <label className="button">
          <FileUp aria-hidden="true" />
          {t("Choose CSV file")}
          <input
            type="file"
            accept=".csv,text/csv"
            hidden
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = "";
              if (f) importFile(f);
            }}
          />
        </label>
        <Msg msg={msg} />
        {imported && imported.invalid > 0 && (
          <table>
            <thead>
              <tr>
                <th>{t("Row")}</th>
                <th>{t("Username")}</th>
                <th>{t("Problem")}</th>
              </tr>
            </thead>
            <tbody>
              {imported.rows
                .filter((r) => r.result === "invalid")
                .map((r) => (
                  <tr key={r.row}>
                    <td>{r.row + 2}</td>
                    <td className="mono">{r.username || "—"}</td>
                    <td>{r.error}</td>
                  </tr>
                ))}
            </tbody>
          </table>
        )}
      </Section>
      <HardwareTokens canImport={canImportTokens} canManage={canManageTokens} />
    </>
  );
}

/** Pick a device user by search; `onPick(null)` is never called (use a separate Remove). */
export function UserPicker({ onPick, onCancel }: { onPick: (u: EndUser) => void; onCancel: () => void }) {
  const [q, setQ] = useState("");
  const search = useSettled(q);
  const [page] = useLoad<{ items: EndUser[] }>(`/end-users?limit=10&hide_disabled=true${search ? `&q=${encodeURIComponent(search)}` : ""}`);
  return (
    <div className="picker">
      <div className="searchbox">
        <Search size={16} aria-hidden="true" />
        <input autoFocus className="search" placeholder={t("Search users")} value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      {page?.items.map((u) => (
        <div key={u.id}>
          <button className="link" onClick={() => onPick(u)}>
            {userLabel(u)}
          </button>{" "}
          <span className="muted small-text">{[u.username, u.email, u.department].filter(Boolean).join(" · ")}</span>
        </div>
      ))}
      {page?.items.length === 0 && (
        <p className="muted">
          {t("No user found.")} <a href="#/end-users">{t("Create one on the Device users page.")}</a>
        </p>
      )}
      <button onClick={onCancel}>{t("Cancel")}</button>
    </div>
  );
}

/** The device's user on the device page: shown, changed or removed. */
export function DeviceOwner({ device, canManage, onSaved }: { device: Device; canManage: boolean; onSaved: () => void }) {
  const [pick, setPick] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const set = async (id: string | null) => {
    try {
      await api.patch(`/devices/${device.id}`, { primary_user_id: id });
      setPick(false);
      setMsg(null);
      onSaved();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <>
      {device.primary_user_id ? <InnerLink href={`#/end-user/${device.primary_user_id}`}>{device.primary_user_name}</InnerLink> : <span className="muted">{t("Not assigned")}</span>}{" "}
      {canManage && !pick && (
        <>
          <button className="link" onClick={() => setPick(true)}>
            {device.primary_user_id ? t("Change") : t("Assign")}
          </button>{" "}
          {device.primary_user_id && (
            <button className="link" onClick={() => set(null)}>
              {t("Remove")}
            </button>
          )}
        </>
      )}
      {pick && <UserPicker onPick={(u) => set(u.id)} onCancel={() => setPick(false)} />}
      <Msg msg={msg} />
    </>
  );
}

/** Find a device to assign: search by name, serial, asset tag or IMEI. */
function DevicePicker({ onPick }: { onPick: (d: Device) => void }) {
  const [q, setQ] = useState("");
  const search = useSettled(q);
  const [page] = useLoad<{ items: Device[] }>(search ? `/devices?limit=10&hide_retired=true&q=${encodeURIComponent(search)}` : `/devices?limit=10&hide_retired=true&unassigned=true`);
  return (
    <div className="picker">
      <div className="searchbox">
        <Search size={16} aria-hidden="true" />
        <input className="search" placeholder={t("Search name, serial, asset tag or IMEI")} value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      {!search && <p className="muted small-text">{t("Devices assigned to nobody:")}</p>}
      {page?.items.map((d) => (
        <div key={d.id} className="device-cell">
          <PlatformIcon platform={d.platform} />
          <button className="link" onClick={() => onPick(d)}>
            {d.hostname ?? d.id.slice(0, 8)}
          </button>
          <span className="muted small-text">
            {[d.serial, d.asset_tag].filter(Boolean).join(" · ")}
            {d.primary_user_name ? ` · ${t("now {name}'s", { name: d.primary_user_name })}` : ""}
          </span>
        </div>
      ))}
      {page?.items.length === 0 && <p className="muted">{t("No device found.")}</p>}
    </div>
  );
}

/** The details form as it opens. */
const rowOf = (u: EndUser): UserRow => ({ username: u.username, display_name: u.display_name, email: u.email ?? "", department: u.department ?? "", employee_id: u.employee_id ?? "", notes: u.notes ?? "" });

export function EndUserDetail({ id, go, canManage, canResetFactors = false, canSeeSso = false, canEndSso = false, canSeeSync = false, canManageSync = false }: { id: string; go: Go; canManage: boolean; canResetFactors?: boolean; canSeeSso?: boolean; canEndSso?: boolean; canSeeSync?: boolean; canManageSync?: boolean }) {
  const [u, err, reload] = useLoad<EndUser>(`/end-users/${id}`);
  const [devs, , reloadDevs] = useLoad<{ items: Device[] }>(`/devices?limit=200&hide_retired=true&primary_user_id=${id}`);
  const [groups] = useLoad<Group[]>(groupsPath());
  const [form, setForm] = useState<UserRow | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [assigning, setAssigning] = useState(false);
  useEffect(() => {
    if (u) setForm(rowOf(u));
  }, [u]);
  const act = async (fn: () => Promise<unknown>, ok: Flash) => {
    try {
      await fn();
      setMsg(ok);
      reload();
      reloadDevs();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  if (!u || !form) return err ? <Note tone="bad">{err}</Note> : null;
  const n = devs?.items.length ?? 0;
  const changes = formChanges(rowOf(u), form, { ...Object.fromEntries(FIELDS), notes: t("Notes") });
  return (
    <>
      <div className="crumbs">
        <a href="#/end-users">{t("Device users")}</a> / {userLabel(u)}
      </div>
      <section className="device-hero">
        <Contact size={34} aria-hidden="true" />
        <div className="device-hero-text">
          <h1>{userLabel(u)}</h1>
          <p className="muted">{[u.username, u.email, u.department].filter(Boolean).join(" · ")}</p>
        </div>
        <div className="device-hero-badges">
          <Status value={u.disabled_at ? "disabled" : "active"} />
        </div>
      </section>
      <SaveBar title={userLabel(u)} open={canManage && changes.length > 0} changes={changes} onDiscard={() => setForm(rowOf(u))} msg={msg} onCloseMsg={() => setMsg(null)}>
        <button className="primary" disabled={!form.username.trim()} onClick={() => act(() => api.patch(`/end-users/${id}`, form), t("Saved."))}>
          <Save aria-hidden="true" />
          {t("Save")}
        </button>
      </SaveBar>
      <Section
        title={t("Devices")}
        icon={Laptop}
        actions={
          canManage && (
            <button onClick={() => setAssigning(!assigning)}>
              <Link2 aria-hidden="true" />
              {t("Assign a device")}
            </button>
          )
        }
      >
        {assigning && (
          <DevicePicker
            onPick={(d) =>
              act(async () => {
                await api.patch(`/devices/${d.id}`, { primary_user_id: id });
                setAssigning(false);
              }, t("Assigned {device}.", { device: d.hostname ?? d.id.slice(0, 8) }))
            }
          />
        )}
        {n > 0 ? (
          <table>
            <thead>
              <tr>
                <th>{t("Device")}</th>
                <th>{t("Serial / asset tag")}</th>
                {groupsPath() && <th>{t("Group")}</th>}
                <th>{t("Compliance")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {devs!.items.map((d) => (
                <tr key={d.id}>
                  <td>
                    <div className="device-cell">
                      <PlatformIcon platform={d.platform} size={18} />
                      <InnerLink href={`#/device/${d.id}`}>{d.hostname ?? d.id.slice(0, 8)}</InnerLink>
                    </div>
                  </td>
                  <td className="mono small-text">
                    {d.serial ?? "—"}
                    {d.asset_tag && <div>{d.asset_tag}</div>}
                  </td>
                  {groupsPath() && (
                    <td>
                      <GroupLink id={d.device_group_id} groups={groups} />
                    </td>
                  )}
                  <td>
                    <Status value={d.compliance} />
                  </td>
                  <td>
                    {canManage && (
                      <button onClick={() => act(() => api.patch(`/devices/${d.id}`, { primary_user_id: null }), t("Removed {device} from this user.", { device: d.hostname ?? d.id.slice(0, 8) }))}>
                        <Unlink aria-hidden="true" />
                        {t("Unassign")}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty icon={Laptop}>{t("No devices assigned to this user.")}</Empty>
        )}
      </Section>
      <SigninPassword id={id} canManage={canManage} />
      <SigninFactors id={id} canReset={canResetFactors} />
      {canSeeSso && <SsoSessions userId={id} canEnd={canEndSso} />}
      {canSeeSync && <EndUserSync id={id} canManage={canManageSync} />}
      <Section title={t("Details")} icon={Contact}>
        {canManage ? (
          <>
            <UserFields value={form} onChange={setForm} />
            <div className="buttons">
              <button onClick={() => act(() => api.patch(`/end-users/${id}`, { disabled: !u.disabled_at }), u.disabled_at ? t("Enabled.") : t("Disabled."))}>
                {u.disabled_at ? <CircleCheck aria-hidden="true" /> : <Ban aria-hidden="true" />}
                {u.disabled_at ? t("Enable") : t("Disable")}
              </button>
              <button
                className="danger"
                onClick={async () => {
                  if (!confirm(n ? tn(n, "Delete {name}? Their {n} device stays enrolled and is no longer assigned to anyone.", "Delete {name}? Their {n} devices stay enrolled and are no longer assigned to anyone.", { name: userLabel(u) }) : t("Delete {name}?", { name: userLabel(u) }))) return;
                  try {
                    await api.del(`/end-users/${id}`);
                    go("end-users");
                  } catch (e) {
                    setMsg(fail(e));
                  }
                }}
              >
                <Trash2 aria-hidden="true" />
                {t("Delete")}
              </button>
            </div>
          </>
        ) : (
          <dl>
            {FIELDS.map(([k, label]) => (
              <span key={k}>
                <dt>{label}</dt>
                <dd>{(u as unknown as Record<string, string | undefined>)[k] || "—"}</dd>
              </span>
            ))}
            <dt>{t("Notes")}</dt>
            <dd>{u.notes ?? "—"}</dd>
            {(u.idp_groups?.length ?? 0) > 0 && (
              <>
                <dt>{t("Identity provider groups")}</dt>
                <dd>
                  <IdpGroups groups={u.idp_groups} />
                  {u.groups_synced_at && <div className="muted small-text">{t("As of the sign-in on {when}", { when: fmtDateTime(u.groups_synced_at) })}</div>}
                  {u.groups_checked_at && <div className="muted small-text">{t("checked at the directory {when}", { when: fmtDateTime(u.groups_checked_at) })}</div>}
                </dd>
              </>
            )}
          </dl>
        )}
        {u.directory_state === "missing" && <div className="msg warn">{t("The directory no longer knows this person.")}</div>}
        {u.directory_state === "disabled" && <div className="msg warn">{t("The account is disabled at the directory. MyDM changes nothing because of that: disable the person here to take their policies away.")}</div>}
        <p className="muted small-text">{t("Added {when} by {who} ({source}).", { when: fmtDateTime(u.created_at), who: u.created_by, source: nice(u.source) })}</p>
      </Section>
    </>
  );
}

type PasswordState = { has_password: boolean; must_change: boolean; password_set_at?: string | null; locked_until?: string | null };

/** The MyDM password a device user signs in with on a device's sign-in screen (PLAN.md, User
 * sign-in on enrolled devices). Only the state is shown, never the password; a generated one is
 * shown once. */
function SigninPassword({ id, canManage }: { id: string; canManage: boolean }) {
  const [s, err, reload] = useLoad<PasswordState>(`/end-users/${id}/password`);
  const [typed, setTyped] = useState("");
  const [oneTime, setOneTime] = useState(true);
  const [shown, setShown] = useState<string | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const set = async (body: Record<string, unknown>) => {
    try {
      const r = await api.post<{ password?: string }>(`/end-users/${id}/password`, { ...body, must_change: oneTime });
      setShown(r.password ?? null);
      setTyped("");
      setMsg(t("Password set."));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section title={t("Device sign-in password")} icon={KeyRound}>
      <p className="muted">{t("The person signs in on a device's sign-in screen with their username and this password while the device's policy turns on sign-in with a MyDM account. The device then sets itself up and creates their account.")}</p>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {s && (
        <dl>
          <dt>{t("Password")}</dt>
          <dd>{s.has_password ? (s.must_change ? t("Set; one-time, to be changed at the first sign-in") : t("Set")) : t("None: this person can't sign in on devices")}</dd>
          <dt>{t("Set on")}</dt>
          <dd>{fmtDateTime(s.password_set_at)}</dd>
          {s.locked_until && (
            <>
              <dt>{t("Locked until")}</dt>
              <dd>{fmtDateTime(s.locked_until)}</dd>
            </>
          )}
        </dl>
      )}
      {shown && (
        <Note tone="info">
          {t("Give this password to the person now; it isn't shown again:")} <code className="mono">{shown}</code>
        </Note>
      )}
      {canManage && (
        <div className="buttons">
          <input type="password" autoComplete="new-password" placeholder={t("New password")} value={typed} onChange={(e) => setTyped(e.target.value)} />
          <label>
            <input type="checkbox" checked={oneTime} onChange={(e) => setOneTime(e.target.checked)} /> {t("Must change at first sign-in")}
          </label>
          <button disabled={!typed} onClick={() => set({ password: typed })}>
            <Save aria-hidden="true" />
            {t("Set password")}
          </button>
          <button onClick={() => set({ generate: true })}>
            <KeyRound aria-hidden="true" />
            {t("Generate password")}
          </button>
          {s?.has_password && (
            <button
              className="danger"
              onClick={async () => {
                try {
                  await api.del(`/end-users/${id}/password`);
                  setShown(null);
                  setMsg(t("Password removed."));
                  reload();
                } catch (e) {
                  setMsg(fail(e));
                }
              }}
            >
              <Trash2 aria-hidden="true" />
              {t("Remove password")}
            </button>
          )}
        </div>
      )}
    </Section>
  );
}

type FactorsData = {
  holder_id?: string | null;
  grace_from?: string | null;
  factors: { id: string; kind: string; label: string; status: string; created_at: string; last_used_at?: string | null; removed_at?: string | null; removed_by?: string | null; removed_reason?: string | null }[];
  recovery_codes_left: number;
  devices: { device_id: string; hostname?: string | null; platform: string; account: string }[];
};

function factorKind(kind: string): string {
  switch (kind) {
    case "totp":
      return t("Authenticator app");
    case "hotp":
      return t("Hardware token (HOTP)");
    case "security_key":
      return t("Security key");
    default:
      return kind;
  }
}

type Factor = FactorsData["factors"][number];

/** The reset form for sign-in factors: a reason and the admin's own fresh second factor. `body`
 * is sent with it (e.g. the holder on a device page). */
function FactorReset({ url, body, factorId, onDone, onCancel }: { url: string; body: Record<string, unknown>; factorId?: string; onDone: (m: Flash) => void; onCancel: () => void }) {
  const [reason, setReason] = useState("");
  const [kind, setKind] = useState("totp");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [ssoOpened, setSsoOpened] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const reset = async (second_factor: { kind: string; code: string; challenge?: string }) => {
    setBusy(true);
    try {
      const r = await api.post<{ removed: number; commands: unknown[] }>(url, { ...body, factor_id: factorId, reason, second_factor });
      onDone(tn(r.commands.length, "Reset. {removed} factor removed; {n} device drops it at its next contact.", "Reset. {removed} factor removed; {n} devices drop it at their next contact.", { removed: r.removed }));
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const withKey = async () => {
    try {
      const s = await api.post<{ challenge?: string; webauthn?: unknown; oidc_url?: string }>("/me/step-up");
      if (s.oidc_url) {
        window.open(s.oidc_url, "mydm-step-up", "width=520,height=680");
        setSsoOpened(true);
        return;
      }
      if (!s.challenge || !s.webauthn) {
        setMsg({ error: t("Your account has no security key; use your authenticator app.") });
        return;
      }
      await reset({ kind: "webauthn", code: await getAssertion(s.webauthn), challenge: s.challenge });
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <form
      className="note"
      onSubmit={(e) => {
        e.preventDefault();
        void reset({ kind, code });
      }}
    >
      <Msg msg={msg} />
      <p>{factorId ? t("Remove this factor. The person can still sign in with their other factors or a recovery code.") : t("Remove every factor and the recovery codes. The person must register a new factor at their next sign-in, within the policy's grace time.")}</p>
      <p>{t("The reset is audited with your name and the reason. Confirm it is you with your second factor.")}</p>
      <input placeholder={t("Reason or ticket number")} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} required minLength={3} autoFocus />
      <select value={kind} onChange={(e) => setKind(e.target.value)}>
        <option value="totp">{t("authenticator app")}</option>
        <option value="hotp">{t("hardware token (HOTP)")}</option>
      </select>
      <input placeholder={t("6-digit code")} value={code} inputMode="numeric" autoComplete="one-time-code" onChange={(e) => setCode(e.target.value.trim())} maxLength={10} />
      <button type="submit" className="danger" disabled={busy || reason.trim().length < 3 || code.length < 6}>
        {t("Reset")}
      </button>
      <button type="button" disabled={busy || reason.trim().length < 3} onClick={withKey}>
        {t("Use security key or single sign-on")}
      </button>
      {ssoOpened && (
        <button type="button" disabled={busy || reason.trim().length < 3} onClick={() => void reset({ kind: "oidc", code: "" })}>
          {t("I've confirmed it: reset")}
        </button>
      )}
      <button type="button" onClick={onCancel}>
        {t("Cancel")}
      </button>
    </form>
  );
}

/** The factors of one holder, with a Remove button per active factor. */
function FactorTable({ factors, onRemove }: { factors: Factor[]; onRemove?: (id: string) => void }) {
  if (!factors.length) return <Empty icon={ShieldCheck}>{t("No sign-in factors registered.")}</Empty>;
  return (
    <table>
      <thead>
        <tr>
          <th>{t("Type")}</th>
          <th>{t("Name")}</th>
          <th>{t("Status")}</th>
          <th>{t("Added")}</th>
          <th>{t("Last used")}</th>
          {onRemove && <th />}
        </tr>
      </thead>
      <tbody>
        {factors.map((f) => (
          <tr key={f.id}>
            <td>{factorKind(f.kind)}</td>
            <td>{f.label || "—"}</td>
            <td>
              <Status value={f.status} />
              {f.removed_at && <div className="muted small-text">{t("{when} by {who}: {why}", { when: fmtDateTime(f.removed_at), who: f.removed_by ?? "—", why: f.removed_reason ?? "—" })}</div>}
            </td>
            <td>{fmtDateTime(f.created_at)}</td>
            <td>{fmtDateTime(f.last_used_at)}</td>
            {onRemove && (
              <td>
                {f.status === "active" && (
                  <button onClick={() => onRemove(f.id)}>
                    <Trash2 aria-hidden="true" />
                    {t("Remove")}
                  </button>
                )}
              </td>
            )}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Second factors at a device's sign-in screen (docs/contracts/v1.md §35): what the person
 * registered on their devices, and an admin reset for a lost phone or key. Secrets and recovery
 * codes are never shown here; a reset needs a reason and the admin's own fresh second factor. */
function SigninFactors({ id, canReset }: { id: string; canReset: boolean }) {
  const [d, err, reload] = useLoad<FactorsData>(`/end-users/${id}/signin-factors`);
  const [resetting, setResetting] = useState<{ factor_id?: string } | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const active = d?.factors.filter((f) => f.status === "active") ?? [];
  return (
    <Section
      title={t("Sign-in factors")}
      icon={ShieldCheck}
      actions={
        canReset &&
        active.length > 0 && (
          <button className="danger" onClick={() => setResetting({})}>
            <RotateCcw aria-hidden="true" />
            {t("Reset sign-in factors")}
          </button>
        )
      }
    >
      <p className="muted">{t("Second factors the person registered in the MyDM tray to sign in on devices whose policy asks for one. A device checks them itself, also offline.")}</p>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {d && (
        <>
          <FactorTable factors={d.factors} onRemove={canReset ? (fid) => setResetting({ factor_id: fid }) : undefined} />
          <dl>
            <dt>{t("Recovery codes left")}</dt>
            <dd>{active.length ? d.recovery_codes_left : "—"}</dd>
            {d.grace_from && (
              <>
                <dt>{t("Time to register a new factor since")}</dt>
                <dd>{fmtDateTime(d.grace_from)}</dd>
              </>
            )}
            <dt>{t("Accounts covered")}</dt>
            <dd>
              {d.devices.length
                ? d.devices.map((b, i) => (
                    <Fragment key={`${b.device_id} ${b.account}`}>
                      {i > 0 && ", "}
                      {b.account} @{" "}
                      <ObjLink kind="device" id={b.device_id}>
                        {b.hostname ?? b.device_id}
                      </ObjLink>
                    </Fragment>
                  ))
                : "—"}
            </dd>
          </dl>
        </>
      )}
      {resetting && (
        <FactorReset
          url={`/end-users/${id}/signin-factors/reset`}
          body={{}}
          factorId={resetting.factor_id}
          onCancel={() => setResetting(null)}
          onDone={(m) => {
            setMsg(m);
            setResetting(null);
            reload();
          }}
        />
      )}
    </Section>
  );
}

type DeviceHolder = { holder_id: string; end_user_id?: string | null; accounts: string[]; grace_from?: string | null; factors: Factor[]; recovery_codes_left: number };

/** Device page: the sign-in factors of every account on this device, also local accounts no
 * device user is known for, with the same reset (docs/contracts/v1.md §35.5). */
export function DeviceSigninFactors({ deviceId, canReset }: { deviceId: string; canReset: boolean }) {
  const [d, err, reload] = useLoad<{ holders: DeviceHolder[] }>(`/devices/${deviceId}/signin-factors`);
  const [resetting, setResetting] = useState<{ holder_id: string; factor_id?: string } | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  if (err || !d) return null;
  return (
    <Section title={t("Sign-in factors")} icon={ShieldCheck}>
      <p className="muted">{t("Second factors registered for the accounts on this device. A person's factors work on every device they use; those of a local account only here.")}</p>
      {d.holders.length === 0 && <Empty icon={ShieldCheck}>{t("No account on this device has a sign-in factor yet.")}</Empty>}
      <Msg msg={msg} />
      {d.holders.map((h) => {
        const active = h.factors.filter((f) => f.status === "active");
        return (
          <div key={h.holder_id}>
            <h4>
              {h.accounts.join(", ")} {h.end_user_id ? <InnerLink href={`#/end-user/${h.end_user_id}`}>{t("device user")}</InnerLink> : <span className="muted">{t("local account")}</span>}
            </h4>
            <FactorTable factors={h.factors} onRemove={canReset ? (fid) => setResetting({ holder_id: h.holder_id, factor_id: fid }) : undefined} />
            <p className="muted">
              {t("Recovery codes left")}: {active.length ? h.recovery_codes_left : "—"}
              {canReset && active.length > 0 && (
                <>
                  {" "}
                  <button className="danger" onClick={() => setResetting({ holder_id: h.holder_id })}>
                    <RotateCcw aria-hidden="true" />
                    {t("Reset sign-in factors")}
                  </button>
                </>
              )}
            </p>
            {resetting?.holder_id === h.holder_id && (
              <FactorReset
                url={`/devices/${deviceId}/signin-factors/reset`}
                body={{ holder_id: h.holder_id }}
                factorId={resetting.factor_id}
                onCancel={() => setResetting(null)}
                onDone={(m) => {
                  setMsg(m);
                  setResetting(null);
                  reload();
                }}
              />
            )}
          </div>
        );
      })}
    </Section>
  );
}

type DeviceSigninData = {
  accounts: { end_user_id: string; username?: string | null; account_name: string; account_type: string; created_at: string; last_signin_at: string }[];
  events: { username: string; result: string; created_at: string }[];
};

/** Device page: accounts the sign-in created and the latest attempts. */
export function DeviceSignin({ deviceId }: { deviceId: string }) {
  const [d, err] = useLoad<DeviceSigninData>(`/devices/${deviceId}/user-signin`);
  if (err) return null;
  if (!d) return null;
  return (
    <Section title={t("User sign-in")} icon={LogIn}>
      {d.accounts.length === 0 && d.events.length === 0 && <Empty icon={LogIn}>{t("Nobody has signed in on this device with a MyDM account yet.")}</Empty>}
      {d.accounts.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Device user")}</th>
              <th>{t("Account on the device")}</th>
              <th>{t("Type")}</th>
              <th>{t("Created")}</th>
            </tr>
          </thead>
          <tbody>
            {d.accounts.map((a) => (
              <tr key={a.end_user_id}>
                <td>
                  <InnerLink href={`#/end-user/${a.end_user_id}`}>{a.username ?? a.end_user_id.slice(0, 8)}</InnerLink>
                </td>
                <td className="mono">{a.account_name}</td>
                <td>{nice(a.account_type)}</td>
                <td>{fmtDateTime(a.created_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {d.events.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("When")}</th>
              <th>{t("Username")}</th>
              <th>{t("Result")}</th>
            </tr>
          </thead>
          <tbody>
            {d.events.map((e, i) => (
              <tr key={i}>
                <td>{fmtDateTime(e.created_at)}</td>
                <td>{e.username}</td>
                <td>
                  <Status value={e.result} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}

type TokenRow = {
  id: string;
  serial: string;
  kind: string;
  model: string;
  state: "available" | "assigned" | "in_use" | "retired";
  end_user_id?: string | null;
  username?: string | null;
  display_name?: string | null;
  imported_at: string;
  retired_reason?: string | null;
};
type TokenImport = { dry_run: boolean; imported: string[]; skipped: { serial: string; reason: string }[] };

function tokenState(s: TokenRow["state"]): string {
  switch (s) {
    case "available":
      return t("Available");
    case "assigned":
      return t("Assigned");
    case "in_use":
      return t("In use");
    default:
      return t("Retired");
  }
}

/** Hardware OTP tokens for second factors at the sign-in (docs/contracts/v1.md §35.8): import the
 * vendor's seed file (checked first, then imported), assign a token to a device user by serial,
 * unassign or retire it. Seeds are never shown; the person confirms the token in the MyDM tray. */
function HardwareTokens({ canImport, canManage }: { canImport: boolean; canManage: boolean }) {
  const [q, setQ] = useState("");
  const search = useSettled(q);
  const [retired, setRetired] = useState(false);
  const [d, err, reload] = useLoad<{ items: TokenRow[] }>(`/signin-tokens?retired=${retired}${search ? `&q=${encodeURIComponent(search)}` : ""}`);
  const [msg, setMsg] = useState<Flash>(null);
  const [file, setFile] = useState<{ name: string; data: string } | null>(null);
  const [key, setKey] = useState("");
  const [password, setPassword] = useState("");
  const [check, setCheck] = useState<TokenImport | null>(null);
  const [busy, setBusy] = useState(false);
  const [assigning, setAssigning] = useState<string | null>(null);
  const format = file && /\.(xml|pskc)$/i.test(file.name) ? "pskc" : "csv";
  const run = async (dry_run: boolean) => {
    if (!file) return;
    setBusy(true);
    try {
      const r = await api.post<TokenImport>("/signin-tokens/import", { format, data: file.data, preshared_key: key || undefined, password: password || undefined, dry_run });
      setCheck(r);
      if (!dry_run) {
        setMsg(tn(r.imported.length, "{n} token imported.", "{n} tokens imported.", {}));
        setFile(null);
        setKey("");
        setPassword("");
        reload();
      } else {
        setMsg(null);
      }
    } catch (e) {
      setMsg(fail(e));
      setCheck(null);
    } finally {
      setBusy(false);
    }
  };
  const act = async (id: string, path: string, body: unknown) => {
    try {
      await api.post(`/signin-tokens/${id}/${path}`, body);
      setMsg(null);
      setAssigning(null);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section title={t("Hardware tokens")} icon={KeyRound}>
      <p className="muted">{t("OTP tokens for the second factor at the sign-in. Import the seed file from the token's vendor, assign a token to a person by its serial number, and they add it in the MyDM tray with one code from the token.")}</p>
      <Msg msg={msg} />
      <div className="searchbox">
        <Search size={16} aria-hidden="true" />
        <input className="search" placeholder={t("Search serial number, model or user")} value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      <label>
        <input type="checkbox" checked={retired} onChange={(e) => setRetired(e.target.checked)} /> {t("Show retired tokens")}
      </label>
      {err && <Note tone="bad">{err}</Note>}
      {d && d.items.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Serial number")}</th>
              <th>{t("Type")}</th>
              <th>{t("Model")}</th>
              <th>{t("State")}</th>
              <th>{t("Device user")}</th>
              {canManage && <th />}
            </tr>
          </thead>
          <tbody>
            {d.items.map((tk) => (
              <tr key={tk.id}>
                <td className="mono">{tk.serial}</td>
                <td>{tk.kind === "totp" ? t("Time-based (TOTP)") : t("Counter-based (HOTP)")}</td>
                <td>{tk.model || "—"}</td>
                <td>
                  <Status value={tk.state} label={tokenState(tk.state)} />
                  {tk.retired_reason && <div className="muted small-text">{tk.retired_reason}</div>}
                </td>
                <td>{tk.end_user_id ? <InnerLink href={`#/end-user/${tk.end_user_id}`}>{tk.display_name || tk.username}</InnerLink> : "—"}</td>
                {canManage && (
                  <td>
                    {tk.state === "available" && (
                      <button onClick={() => setAssigning(tk.id)}>
                        <Link2 aria-hidden="true" />
                        {t("Assign")}
                      </button>
                    )}
                    {tk.state === "assigned" && (
                      <button onClick={() => act(tk.id, "unassign", {})}>
                        <Unlink aria-hidden="true" />
                        {t("Unassign")}
                      </button>
                    )}
                    {(tk.state === "available" || tk.state === "assigned") && (
                      <button
                        className="danger"
                        onClick={() => {
                          const reason = window.prompt(t("Why is this token retired? (lost, broken, returned)"));
                          if (reason && reason.trim().length >= 3) void act(tk.id, "retire", { reason });
                        }}
                      >
                        <Ban aria-hidden="true" />
                        {t("Retire")}
                      </button>
                    )}
                    {tk.state === "in_use" && <span className="muted small-text">{t("Reset the person's factor to free it.")}</span>}
                    {assigning === tk.id && <UserPicker onPick={(u) => act(tk.id, "assign", { end_user_id: u.id })} onCancel={() => setAssigning(null)} />}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {d?.items.length === 0 && <Empty icon={KeyRound}>{search ? t("No token matches this search.") : t("No hardware tokens yet.")}</Empty>}
      {canImport && (
        <>
          <h3>{t("Import tokens")}</h3>
          <p className="muted">{t("A PSKC file (.xml or .pskc), or a CSV file whose first row names the columns: serial, secret (base32) or secret_hex, and optionally kind (hotp or totp), counter and model. Codes must be 6 digits with HMAC-SHA1, time-based ones every 30 seconds. Serial numbers already here are left as they are.")}</p>
          <label className="button">
            <FileUp aria-hidden="true" />
            {t("Choose seed file")}
            <input
              type="file"
              accept=".csv,.xml,.pskc,text/csv,application/xml"
              hidden
              onChange={async (e) => {
                const f = e.target.files?.[0];
                e.target.value = "";
                if (f) {
                  setFile({ name: f.name, data: await f.text() });
                  setCheck(null);
                }
              }}
            />
          </label>
          {file && (
            <>
              <p>
                <span className="mono">{file.name}</span> ({format.toUpperCase()})
              </p>
              {format === "pskc" && (
                <>
                  <input placeholder={t("Pre-shared key (hex), if the file needs one")} value={key} onChange={(e) => setKey(e.target.value.trim())} autoComplete="off" spellCheck={false} />
                  <input type="password" placeholder={t("Password, if the file needs one")} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="off" />
                </>
              )}
              <button disabled={busy} onClick={() => run(true)}>
                <CircleCheck aria-hidden="true" />
                {t("Check file")}
              </button>
              {check?.dry_run && check.imported.length > 0 && (
                <button className="primary" disabled={busy} onClick={() => run(false)}>
                  <FileUp aria-hidden="true" />
                  {tn(check.imported.length, "Import {n} token", "Import {n} tokens", {})}
                </button>
              )}
            </>
          )}
          {check && (
            <>
              <p>{check.dry_run ? tn(check.imported.length, "{n} token can be imported.", "{n} tokens can be imported.", {}) : null}</p>
              {check.skipped.length > 0 && (
                <table>
                  <thead>
                    <tr>
                      <th>{t("Serial number")}</th>
                      <th>{t("Left out because")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {check.skipped.map((s, i) => (
                      <tr key={i}>
                        <td className="mono">{s.serial || "—"}</td>
                        <td>{s.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </>
          )}
        </>
      )}
    </Section>
  );
}
