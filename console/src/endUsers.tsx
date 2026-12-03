// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-2.1-only
// Device users (PLAN.md, Device users): the people who use the devices, not console accounts.
// Devices enroll without one; here an admin creates users (or imports a CSV) and assigns devices.
import { useEffect, useState } from "react";
import { Ban, CircleCheck, Contact, FileUp, KeyRound, Laptop, Link2, LogIn, Save, Search, Trash2, Unlink, UserPlus, Users as UsersIcon } from "lucide-react";
import { usePaged } from "./readable";
import { api, type Device, type EndUser } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Empty, nice, Note, PlatformIcon, Section, Status } from "./ui";
import { usersFromCsv, type UserRow } from "./endUsersCsv";
import { t, tn } from "./i18n";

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

export function EndUsers({ go }: { go: Go }) {
  const [q, setQ] = useState("");
  const search = useSettled(q);
  const [page, err, reload] = useLoad<{ items: EndUser[] }>(`/end-users?limit=200${search ? `&q=${encodeURIComponent(search)}` : ""}`);
  const rows = page?.items;
  const paged = usePaged(rows, "deviceUsers");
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
                <th>{t("Devices")}</th>
                <th>{t("State")}</th>
              </tr>
            </thead>
            <tbody>
              {paged.page.map((u) => (
                <tr key={u.id} className="click" onClick={() => go(`end-user/${u.id}`)}>
                  <td>
                    <strong>{userLabel(u)}</strong>
                    {u.display_name && <div className="muted small-text mono">{u.username}</div>}
                  </td>
                  <td>{u.email ?? "—"}</td>
                  <td>{u.department ?? "—"}</td>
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
    </>
  );
}

/** Pick a device user by search; `onPick(null)` is never called (use a separate Remove). */
function UserPicker({ onPick, onCancel }: { onPick: (u: EndUser) => void; onCancel: () => void }) {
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
      {device.primary_user_id ? <a href={`#/end-user/${device.primary_user_id}`}>{device.primary_user_name}</a> : <span className="muted">{t("Not assigned")}</span>}{" "}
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

export function EndUserDetail({ id, go, canManage }: { id: string; go: Go; canManage: boolean }) {
  const [u, err, reload] = useLoad<EndUser>(`/end-users/${id}`);
  const [devs, , reloadDevs] = useLoad<{ items: Device[] }>(`/devices?limit=200&hide_retired=true&primary_user_id=${id}`);
  const [form, setForm] = useState<UserRow | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [assigning, setAssigning] = useState(false);
  useEffect(() => {
    if (u) setForm({ username: u.username, display_name: u.display_name, email: u.email ?? "", department: u.department ?? "", employee_id: u.employee_id ?? "", notes: u.notes ?? "" });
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
      <Msg msg={msg} />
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
                      <a href={`#/device/${d.id}`}>{d.hostname ?? d.id.slice(0, 8)}</a>
                    </div>
                  </td>
                  <td className="mono small-text">
                    {d.serial ?? "—"}
                    {d.asset_tag && <div>{d.asset_tag}</div>}
                  </td>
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
      <Section title={t("Details")} icon={Contact}>
        {canManage ? (
          <>
            <UserFields value={form} onChange={setForm} />
            <div className="buttons">
              <button className="primary" disabled={!form.username.trim()} onClick={() => act(() => api.patch(`/end-users/${id}`, form), t("Saved."))}>
                <Save aria-hidden="true" />
                {t("Save")}
              </button>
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
          </dl>
        )}
        <p className="muted small-text">{t("Added {when} by {who} ({source}).", { when: new Date(u.created_at).toLocaleString(), who: u.created_by, source: nice(u.source) })}</p>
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
          <dd>{s.password_set_at ? new Date(s.password_set_at).toLocaleString() : "—"}</dd>
          {s.locked_until && (
            <>
              <dt>{t("Locked until")}</dt>
              <dd>{new Date(s.locked_until).toLocaleString()}</dd>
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

type DeviceSigninData = {
  accounts: { end_user_id: string; username?: string | null; account_name: string; account_type: string; created_at: string; last_signin_at: string }[];
  events: { username: string; result: string; created_at: string }[];
};

/** Device page: accounts the sign-in created and the latest attempts. */
export function DeviceSignin({ deviceId }: { deviceId: string }) {
  const [d, err] = useLoad<DeviceSigninData>(`/devices/${deviceId}/user-signin`);
  if (err) return null;
  if (!d || (d.accounts.length === 0 && d.events.length === 0)) return null;
  return (
    <Section title={t("User sign-in")} icon={LogIn}>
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
                  <a href={`#/end-user/${a.end_user_id}`}>{a.username ?? a.end_user_id.slice(0, 8)}</a>
                </td>
                <td className="mono">{a.account_name}</td>
                <td>{nice(a.account_type)}</td>
                <td>{new Date(a.created_at).toLocaleString()}</td>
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
                <td>{new Date(e.created_at).toLocaleString()}</td>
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
