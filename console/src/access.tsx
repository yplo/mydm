// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { Fragment, useEffect, useState } from "react";
import { CHANGED as EMERGENCY_CHANGED } from "./breakGlass";
import { api } from "./api";
import { createCredential } from "./webauthn";
import { useLoad, useServerPage, fail, Msg, type Flash } from "./pages";
import { ChevronDown, ChevronRight, CircleCheck, FileUp, Fingerprint, KeyRound, LogIn, Pencil, Plus, RotateCcw, Ban, Save, ScrollText, ShieldCheck, Smartphone, Trash2, UserCheck, UserCog, UserPlus, Users as UsersIcon } from "lucide-react";
import { SignInAs, type Impersonating } from "./impersonate";
import type { SessionTimes } from "./sessionTimeout";
import { accountsFromCsv, type AccountRow } from "./adminUsersCsv";
import { Empty, InnerLink, NewPasswordFields, Note, passwordProblem, QrCode, Section, Status, nice } from "./ui";
import { mayOpen, objectHref } from "./navTree";
import { fmtDate, fmtDateTime, t, tn } from "./i18n";
import { formChanges } from "./changes";
import { SaveBar } from "./saveBar";
import { isObj, JsonToggle, usePaged } from "./readable";
import { DurationInput } from "./duration";
import { heldOrFail, roleApi, RoleHeldError } from "./roleRequests";
import { roleName, RoleSelect, useRoles, type Role } from "./roles";
import { SamlSso } from "./samlSso";
import { OidcClientKeys } from "./oidcClientKeys";
import { isEntraIssuer, ssoBody, ssoForm, type Mapping, type Provider, type SsoForm } from "./ssoForm";
import { MultiPicker } from "./picker";

export interface Me {
  actor: string;
  role: string;
  /** A custom role's name; missing from older servers. */
  role_name?: string | null;
  permissions: string[];
  device_groups: string[] | null;
  /** Added 30 Nov 2026; missing from older servers. */
  preferences?: { locale?: string | null };
  /** Set while signed in as another account; missing from older servers. */
  impersonating?: Impersonating | null;
  /** When the session ends by itself (added 14 Dec 2026); null for tokens, missing from older servers. */
  session?: SessionTimes | null;
}

/** Whether the signed-in role grants a permission (the server checks again on every request). */
export function can(me: Me | null, perm: string): boolean {
  return !!me && (me.permissions.includes("*") || me.permissions.includes(perm));
}

interface Token {
  id: string;
  name: string;
  role: string;
  device_group_ids: string[] | null;
  expires_at: string;
  last_used_at?: string;
  revoked_at?: string;
}

export function Access() {
  const [tokens, err, reload] = useLoad<Token[]>("/api-tokens");
  const pagedTokens = usePaged(tokens, "apiTokens");
  const roles = useRoles();
  const [groups] = useLoad<{ id: string; name: string }[]>("/device-groups");
  const [form, setForm] = useState({ name: "", role: "read_only", group: "", ttl_days: 365 });
  const [secret, setSecret] = useState<string | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const create = async () => {
    try {
      const r = await roleApi.post<{ token: string }>("/api-tokens", {
        name: form.name,
        role: form.role,
        ttl_days: form.ttl_days,
        device_group_ids: form.group ? [form.group] : undefined,
      });
      setSecret(r.token);
      setMsg(null);
      reload();
    } catch (e) {
      // The token is shown only now; it works once another Owner has approved it.
      if (e instanceof RoleHeldError) setSecret(e.held.token ?? null);
      setMsg(heldOrFail(e));
    }
  };
  return (
    <Section title={t("API tokens")} icon={KeyRound} actions={<a href="#/api-docs">{t("API documentation")}</a>}>
      {err && <Note tone="bad">{err}</Note>}
      <table>
        <thead>
          <tr>
            <th>{t("Name")}</th>
            <th>{t("Role")}</th>
            <th>{t("Scope")}</th>
            <th>{t("Expires")}</th>
            <th>{t("Last used")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {pagedTokens.page.map((tok) => (
            <tr key={tok.id}>
              <td>{tok.name}</td>
              <td>{roleName(tok.role, roles)}</td>
              <td>{tok.device_group_ids ? tok.device_group_ids.map((g) => groups?.find((x) => x.id === g)?.name ?? g).join(", ") : t("all devices")}</td>
              <td>{fmtDate(tok.expires_at)}</td>
              <td>{tok.last_used_at ? fmtDateTime(tok.last_used_at) : "never"}</td>
              <td>
                {tok.revoked_at ? (
                  <Status value="revoked" />
                ) : (
                  <button className="danger" onClick={() => api.del(`/api-tokens/${tok.id}`).then(reload)}>
                    <Ban aria-hidden="true" />
                    {t("Revoke")}
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {pagedTokens.pager}
      <h3>{t("New token")}</h3>
      <label className="field">
        <span className="label">{t("Name")}</span>
        <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
      </label>
      <label className="field">
        <span className="label">{t("Role")}</span>
        <RoleSelect value={form.role} roles={roles} onChange={(role) => setForm({ ...form, role })} />
      </label>
      <label className="field">
        <span className="label">{t("Limit to device group")}</span>
        <select value={form.group} onChange={(e) => setForm({ ...form, group: e.target.value })}>
          <option value="">{t("all devices")}</option>
          {groups?.map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
      </label>
      <label className="field">
        <span className="label">{t("Valid for")}</span>
        <DurationInput base="days" min={1} max={730} value={form.ttl_days} aria-label={t("Valid for")} onChange={(v) => setForm({ ...form, ttl_days: v ?? 365 })} />
      </label>
      <button className="primary" disabled={!form.name} onClick={create}>
        <Plus aria-hidden="true" />
        {t("Create token")}
      </button>
      {secret && (
        <Note tone="ok">
          {t("Copy it now; it is not shown again:")} <span className="mono">{secret}</span>
        </Note>
      )}
      <Msg msg={msg} />
    </Section>
  );
}

interface UserRow {
  user: {
    id: string;
    username: string;
    display: string;
    role: string;
    device_group_ids?: string[] | null;
    require_phishing_resistant?: boolean;
    locked_until?: string;
    disabled_at?: string;
    created_at: string;
    /** The emergency account, changed only in its own section. */
    break_glass?: boolean;
  };
  factors: string[];
}

interface ImportResult {
  dry_run: boolean;
  created: number;
  existing: number;
  invalid: number;
  rows: { row: number; username: string; result: string; error?: string; password?: string }[];
}

interface AccountEdit {
  id: string;
  display: string;
  role: string;
  /** null = every group. */
  groups: string[] | null;
  require_phishing_resistant: boolean;
}

/** Edit an account: name, role, device-group scope, security key. */
function AccountForm({ value, groups, roles, onChange, onSave, onCancel }: { value: AccountEdit; groups: { id: string; name: string }[]; roles: Role[] | null; onChange: (v: AccountEdit) => void; onSave: () => void; onCancel: () => void }) {
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        onSave();
      }}
    >
      <label className="field">
        <span className="label">{t("Full name")}</span>
        <input value={value.display} onChange={(e) => onChange({ ...value, display: e.target.value })} />
      </label>
      <label className="field">
        <span className="label">{t("Role")}</span>
        <RoleSelect value={value.role} roles={roles} owner onChange={(role) => onChange({ ...value, role })} />
      </label>
      <label className="field checkbox">
        <input type="checkbox" checked={value.groups === null} onChange={(e) => onChange({ ...value, groups: e.target.checked ? null : [] })} />
        <span>{t("Every device group")}</span>
      </label>
      {value.groups !== null && (
        <div className="field">
          <label className="label" htmlFor="account-groups">
            {t("Device groups")}
          </label>
          <MultiPicker id="account-groups" choices={groups.map((g) => ({ value: g.id, label: g.name }))} value={value.groups} onChange={(ids) => onChange({ ...value, groups: ids })} />
        </div>
      )}
      <label className="field checkbox">
        <input type="checkbox" checked={value.require_phishing_resistant} onChange={(e) => onChange({ ...value, require_phishing_resistant: e.target.checked })} />
        <span>{t("Require a security key")}</span>
      </label>
      <p className="hint">{t("A new role or scope signs the person out; they sign in again with the new one.")}</p>
      <button className="primary" disabled={!value.display.trim() || (value.groups !== null && value.groups.length === 0)}>
        <Save aria-hidden="true" />
        {t("Save")}
      </button>{" "}
      <button type="button" onClick={onCancel}>
        {t("Cancel")}
      </button>
    </form>
  );
}

/** Local console accounts (Owner): create, reset (new password, factors cleared), disable. */
export function Users() {
  const [rows, err, reload] = useLoad<UserRow[]>("/users");
  useEffect(() => {
    window.addEventListener(EMERGENCY_CHANGED, reload);
    return () => window.removeEventListener(EMERGENCY_CHANGED, reload);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const [form, setForm] = useState({ username: "", display: "", role: "helpdesk", password: "", require_phishing_resistant: false });
  const [confirm, setConfirm] = useState("");
  const [reset, setReset] = useState<{ id: string; password: string; confirm: string } | null>(null);
  const [edit, setEdit] = useState<AccountEdit | null>(null);
  const [as, setAs] = useState<string | null>(null);
  const [me] = useLoad<Me>("/me");
  const pagedUsers = usePaged(rows, "consoleAccounts");
  const roles = useRoles();
  const [groups] = useLoad<{ id: string; name: string }[]>("/device-groups");
  const [pending, setPending] = useState<{ accounts: AccountRow[]; check: ImportResult } | null>(null);
  const [imported, setImported] = useState<ImportResult | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const createProblem = passwordProblem(form.password, confirm);
  const resetProblem = reset && passwordProblem(reset.password, reset.confirm);
  const act = async (fn: () => Promise<unknown>, ok: string) => {
    try {
      await fn();
      setMsg(ok);
      reload();
    } catch (e) {
      // A change that waits for a second admin is asked for: its form is done with.
      if (e instanceof RoleHeldError) {
        setEdit(null);
        setReset(null);
        setPending(null);
      }
      setMsg(heldOrFail(e));
    }
  };
  return (
    <Section title={t("Console accounts")} icon={UsersIcon}>
      <p className="muted">
        {t("Username and password accounts for people who don't sign in through an identity provider. Every account needs a second step (authenticator app, hardware token or recovery code); it is set up at the first sign-in.")}
      </p>
      {err && <Note tone="bad">{err}</Note>}
      <table>
        <thead>
          <tr>
            <th>{t("Username")}</th>
            <th>{t("Name")}</th>
            <th>{t("Role")}</th>
            <th>{t("Second steps")}</th>
            <th>{t("State")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {pagedUsers.page.map(({ user: u, factors }) => (
            <Fragment key={u.id}>
            <tr>
              <td className="mono">{u.username}</td>
              <td>{u.display}</td>
              <td>{roleName(u.role, roles)}</td>
              <td>{u.break_glass ? t("none (emergency account)") : factors.length ? factors.join(", ") : t("not set up yet")}</td>
              <td>
                <Status value={u.disabled_at ? "disabled" : u.locked_until && new Date(u.locked_until) > new Date() ? "locked" : "active"} />
              </td>
              <td>
                {!u.break_glass && (
                <>
                <button
                  onClick={() => {
                    setReset(null);
                    setAs(null);
                    setEdit(edit?.id === u.id ? null : { id: u.id, display: u.display, role: u.role, groups: u.device_group_ids ?? null, require_phishing_resistant: !!u.require_phishing_resistant });
                  }}
                >
                  <Pencil aria-hidden="true" />
                  {t("Edit")}
                </button>{" "}
                <button
                  onClick={() => {
                    setEdit(null);
                    setAs(null);
                    setReset(reset?.id === u.id ? null : { id: u.id, password: "", confirm: "" });
                  }}
                >
                  <RotateCcw aria-hidden="true" />
                  {t("Reset")}
                </button>{" "}
                {me?.actor.startsWith("user:") && !me.impersonating && can(me, "user.impersonate") && !u.disabled_at && me.actor !== `user:${u.username}` && (
                  <>
                    <button
                      onClick={() => {
                        setEdit(null);
                        setReset(null);
                        setAs(as === u.id ? null : u.id);
                      }}
                    >
                      <UserCheck aria-hidden="true" />
                      {t("Sign in as")}
                    </button>{" "}
                  </>
                )}
                <button onClick={() => act(() => roleApi.post(`/users/${u.id}/reset`, { disabled: !u.disabled_at }), u.disabled_at ? t("Enabled.") : t("Disabled."))}>
                  {u.disabled_at ? <CircleCheck aria-hidden="true" /> : <Ban aria-hidden="true" />}
                  {u.disabled_at ? t("Enable") : t("Disable")}
                </button>{" "}
                <button
                  className="danger"
                  onClick={() =>
                    window.confirm(t("Delete the account {username}? The person is signed out and can't sign in again; the audit log keeps their history.", { username: u.username })) &&
                    act(() => api.del(`/users/${u.id}`), t("Deleted {username}.", { username: u.username }))
                  }
                >
                  <Trash2 aria-hidden="true" />
                  {t("Delete")}
                </button>
                </>
                )}
              </td>
            </tr>
            {edit?.id === u.id && (
              <tr>
                <td colSpan={6}>
                  <AccountForm
                    value={edit}
                    groups={groups ?? []}
                    roles={roles}
                    onChange={setEdit}
                    onCancel={() => setEdit(null)}
                    onSave={() =>
                      act(async () => {
                        await roleApi.patch(`/users/${u.id}`, {
                          display: edit.display.trim(),
                          role: edit.role,
                          device_group_ids: edit.groups,
                          require_phishing_resistant: edit.require_phishing_resistant,
                        });
                        setEdit(null);
                      }, t("Saved {username}.", { username: u.username }))
                    }
                  />
                </td>
              </tr>
            )}
            {as === u.id && (
              <tr>
                <td colSpan={6}>
                  <SignInAs user={u} onCancel={() => setAs(null)} />
                </td>
              </tr>
            )}
            {reset?.id === u.id && (
              <tr>
                <td colSpan={6}>
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (resetProblem) return;
                      act(async () => {
                        await roleApi.post(`/users/${u.id}/reset`, { password: reset.password });
                        setReset(null);
                      }, t("Reset {username}.", { username: u.username }));
                    }}
                  >
                    <p className="hint">
                      {t("New password for {username}. Their second steps are removed and set up again at the next sign-in.", { username: u.username })}
                    </p>
                    <NewPasswordFields
                      label={t("New password (10+ characters)")}
                      password={reset.password}
                      confirm={reset.confirm}
                      onChange={(password, confirm) => setReset({ ...reset, password, confirm })}
                    />
                    <button className="primary" disabled={!!resetProblem}>
                      <RotateCcw aria-hidden="true" />
                      {t("Reset password")}
                    </button>{" "}
                    <button type="button" onClick={() => setReset(null)}>
                      {t("Cancel")}
                    </button>
                  </form>
                </td>
              </tr>
            )}
            </Fragment>
          ))}
        </tbody>
      </table>
      {pagedUsers.pager}
      <h3>{t("New account")}</h3>
      {(
        [
          ["username", t("Username"), "text"],
          ["display", t("Full name"), "text"],
        ] as const
      ).map(([k, label, type]) => (
        <label className="field" key={k}>
          <span className="label">{label}</span>
          <input type={type} value={form[k]} onChange={(e) => setForm({ ...form, [k]: e.target.value })} />
        </label>
      ))}
      <NewPasswordFields
        label={t("First password (10+ characters)")}
        password={form.password}
        confirm={confirm}
        onChange={(password, c) => {
          setForm({ ...form, password });
          setConfirm(c);
        }}
      />
      <label className="field">
        <span className="label">{t("Role")}</span>
        <RoleSelect value={form.role} roles={roles} owner onChange={(role) => setForm({ ...form, role })} />
      </label>
      <label className="field">
        <span className="label">
          {t("Require a security key")}<small className="hint">{t("Once the person has added a key, only the key signs them in (recommended for owners and admins).")}</small>
        </span>
        <input type="checkbox" checked={form.require_phishing_resistant} onChange={(e) => setForm({ ...form, require_phishing_resistant: e.target.checked })} />
      </label>
      <button
        className="primary"
        disabled={!form.username || !!createProblem}
        onClick={() =>
          !createProblem &&
          act(async () => {
            const done = () => {
              setForm({ username: "", display: "", role: "helpdesk", password: "", require_phishing_resistant: false });
              setConfirm("");
            };
            await roleApi.post("/users", { ...form, display: form.display || undefined }).catch((e) => {
              if (e instanceof RoleHeldError) done();
              throw e;
            });
            done();
          }, t("Account created. Give the person the password; they set up their second step at the first sign-in."))
        }
      >
        <UserPlus aria-hidden="true" />
        {t("Create account")}
      </button>
      <h3>{t("Import from a CSV file")}</h3>
      <p className="muted">
        {t("The first row names the columns: username and role (required), name, device_groups (names separated by ;, empty for every group), require_security_key (yes or no). Accounts whose username is already here are left as they are. Each new account gets a first password, shown once after the import.")}
      </p>
      <label className="button">
        <FileUp aria-hidden="true" />
        {t("Choose CSV file")}
        <input
          type="file"
          accept=".csv,text/csv"
          hidden
          onChange={async (e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (!f) return;
            setImported(null);
            setPending(null);
            let accounts: AccountRow[];
            try {
              accounts = accountsFromCsv(await f.text());
            } catch {
              setMsg({ error: t("The file needs username and role columns. The first row must name the columns, e.g. username,name,role,device_groups.") });
              return;
            }
            if (accounts.length === 0) {
              setMsg({ error: t("The file has no users.") });
              return;
            }
            try {
              setPending({ accounts, check: await api.post<ImportResult>("/users/import", { users: accounts, dry_run: true }) });
              setMsg(null);
            } catch (x) {
              setMsg(fail(x));
            }
          }}
        />
      </label>
      {pending && (
        <>
          <Note>
            {t("Check: {created} to create, {existing} already there, {invalid} not valid.", { created: pending.check.created, existing: pending.check.existing, invalid: pending.check.invalid })}
          </Note>
          <ImportRows rows={pending.check.rows.filter((r) => r.result === "invalid")} />
          <button
            className="primary"
            disabled={pending.check.created === 0}
            onClick={() =>
              act(async () => {
                try {
                  const r = await roleApi.post<ImportResult>("/users/import", { users: pending.accounts });
                  setPending(null);
                  setImported(r);
                } catch (e) {
                  // The first passwords are shown only now, also while the accounts wait for a second admin.
                  if (e instanceof RoleHeldError) setImported({ ...pending.check, rows: (e.held.rows as ImportResult["rows"] | undefined) ?? [] });
                  throw e;
                }
              }, t("Imported. Give each person their first password; they set up their second step at the first sign-in."))
            }
          >
            <UserPlus aria-hidden="true" />
            {tn(pending.check.created, "Create {n} account", "Create {n} accounts")}
          </button>{" "}
          <button onClick={() => setPending(null)}>{t("Cancel")}</button>
        </>
      )}
      {imported && imported.rows.some((r) => r.password) && (
        <>
          <Note tone="ok">{t("Copy the first passwords now; they are not shown again:")}</Note>
          <table>
            <thead>
              <tr>
                <th>{t("Username")}</th>
                <th>{t("First password")}</th>
              </tr>
            </thead>
            <tbody>
              {imported.rows
                .filter((r) => r.password)
                .map((r) => (
                  <tr key={r.row}>
                    <td className="mono">{r.username}</td>
                    <td className="mono">{r.password}</td>
                  </tr>
                ))}
            </tbody>
          </table>
          <button onClick={() => setImported(null)}>{t("Done")}</button>
        </>
      )}
      <Msg msg={msg} />
    </Section>
  );
}

function ImportRows({ rows }: { rows: ImportResult["rows"] }) {
  if (rows.length === 0) return null;
  return (
    <table>
      <thead>
        <tr>
          <th>{t("Row")}</th>
          <th>{t("Username")}</th>
          <th>{t("Problem")}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.row}>
            <td>{r.row + 2}</td>
            <td className="mono">{r.username || "—"}</td>
            <td>{r.error}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

interface Factor {
  id: string;
  kind: string;
  label: string;
  confirmed: boolean;
  created_at: string;
  last_used_at?: string;
}

/** The signed-in local account's own second steps. Hidden for token and single sign-on callers. */
export function MyFactors() {
  const [factors, err, reload] = useLoad<Factor[]>("/me/factors");
  const [pending, setPending] = useState<{ id: string; secret?: string; qr?: string; codes?: string[] } | null>(null);
  const [code, setCode] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  if (err && err.includes("local accounts")) return null;
  return (
    <Section title={t("Your sign-in steps")} icon={Fingerprint}>
      {err && <Note tone="bad">{err}</Note>}
      <table>
        <tbody>
          {factors?.map((f) => (
            <tr key={f.id}>
              <td>{f.label}</td>
              <td>{f.kind}</td>
              <td>{f.confirmed ? (f.last_used_at ? t("last used {when}", { when: fmtDateTime(f.last_used_at) }) : t("ready")) : t("waiting for a code")}</td>
              <td>
                <button onClick={() => api.del(`/me/factors/${f.id}`).then(reload, (e) => setMsg(fail(e)))} className="icon-only" title={t("Remove")}>
                  <Trash2 aria-hidden="true" />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <button
        onClick={async () => {
          const r = await api.post<{ factor: Factor; secret: string; otpauth_qr_svg?: string | null }>("/me/factors", { kind: "totp" });
          setPending({ id: r.factor.id, secret: r.secret, qr: r.otpauth_qr_svg ?? undefined });
        }}
      >
        <Smartphone aria-hidden="true" />
        {t("Add authenticator app")}
      </button>{" "}
      <button
        onClick={async () => {
          try {
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            const r = await api.post<{ factor: Factor; webauthn: any }>("/me/factors", { kind: "webauthn", label: prompt(t("Name for this key"), t("Security key")) ?? t("Security key") });
            const reg = await createCredential(r.webauthn);
            await api.post(`/me/factors/${r.factor.id}/confirm`, reg);
            setMsg(t("Security key added."));
            reload();
          } catch (e) {
            setMsg(fail(e));
          }
        }}
      >
        <Fingerprint aria-hidden="true" />
        {t("Add security key")}
      </button>{" "}
      <button
        onClick={async () => {
          const seed = prompt(t("The hardware token's seed (base32), from its vendor"));
          if (!seed) return;
          try {
            const r = await api.post<{ factor: Factor }>("/me/factors", { kind: "hotp", secret: seed, label: t("Hardware token") });
            setPending({ id: r.factor.id });
          } catch (e) {
            setMsg(fail(e));
          }
        }}
      >
        <KeyRound aria-hidden="true" />
        {t("Add hardware token")}
      </button>{" "}
      <button
        onClick={async () => {
          const r = await api.post<{ recovery_codes: string[] }>("/me/factors", { kind: "recovery" });
          setPending({ id: "", codes: r.recovery_codes });
          reload();
        }}
      >
        <ShieldCheck aria-hidden="true" />
        {t("New recovery codes")}
      </button>
      {pending?.codes && <pre className="mono">{pending.codes.join("\n")}</pre>}
      {pending && !pending.codes && (
        <p>
          {pending.secret && (
            <>
              {pending.qr && <QrCode svg={pending.qr} caption={t("Scan with your authenticator app")} />}
              {t("Or type this key into the app:")} <span className="mono">{pending.secret}</span>
              <br />
            </>
          )}
          <input placeholder={t("Code it shows now")} value={code} onChange={(e) => setCode(e.target.value)} />{" "}
          <button
            className="primary"
            onClick={async () => {
              try {
                await api.post(`/me/factors/${pending.id}/confirm`, { code });
                setPending(null);
                setCode("");
                setMsg(t("Added."));
                reload();
              } catch (e) {
                setMsg(fail(e));
              }
            }}
          >
            {t("Confirm")}
          </button>
        </p>
      )}
      <Msg msg={msg} />
    </Section>
  );
}

export type { Mapping };

/** Which identity provider groups (or app roles) get which role, first match wins (OIDC and SAML). */
export function RoleMappings({ maps, onChange }: { maps: Mapping[]; onChange: (maps: Mapping[]) => void }) {
  const [groups] = useLoad<{ id: string; name: string }[]>("/device-groups");
  const roles = useRoles();
  const f = { maps };
  const set = (patch: { maps: Mapping[] }) => onChange(patch.maps);
  const setMap = (i: number, patch: Partial<Mapping>) => set({ maps: f.maps.map((m, j) => (j === i ? { ...m, ...patch } : m)) });
  return (
    <>
      <h3>
        <UserCog size={16} aria-hidden="true" /> {t("Group → role")}
      </h3>
      <table>
        <thead>
          <tr>
            <th>{t("IdP group or app role")}</th>
            <th>{t("Role")}</th>
            <th>{t("Limit to device group")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {f.maps.map((m, i) => (
            <tr key={i}>
              <td>
                <input value={m.group} onChange={(e) => setMap(i, { group: e.target.value })} />
              </td>
              <td>
                <RoleSelect value={m.role} roles={roles} owner onChange={(role) => setMap(i, { role })} />
              </td>
              <td>
                <MultiPicker
                  label={t("Limit to device group")}
                  none={t("all devices")}
                  choices={groups && groups.map((g) => ({ value: g.id, label: g.name }))}
                  value={m.device_group_ids ?? []}
                  onChange={(ids) => setMap(i, { device_group_ids: ids.length ? ids : undefined })}
                />
              </td>
              <td>
                <button className="icon-only" title={t("Remove")} onClick={() => set({ maps: f.maps.filter((_, j) => j !== i) })}>
                  <Trash2 aria-hidden="true" />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <button onClick={() => set({ maps: [...f.maps, { group: "", role: "read_only" }] })}>
        <Plus aria-hidden="true" />
        {t("Add mapping")}
      </button>
    </>
  );
}

/** The mappings in words, for the list of unsaved changes. */
export function mappingsText(v: unknown, groups: { id: string; name: string }[] | null): string {
  return ((v as Mapping[] | undefined) ?? [])
    .filter((m) => m.group.trim())
    .map((m) => {
      const limit = (m.device_group_ids ?? []).map((id) => groups?.find((g) => g.id === id)?.name ?? id);
      return `${m.group} → ${nice(m.role)}${limit.length ? ` (${limit.join(", ")})` : ""}`;
    })
    .join("; ");
}

/** Single sign-on: OIDC or SAML 2.0, the identity provider and which of its groups get which role. */
export function Sso() {
  const [data, err, reload] = useLoad<{ provider: Provider | null }>("/oidc");
  const [proto, setProto] = useState<"oidc" | "saml" | null>(null);
  const [form, setForm] = useState<SsoForm | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const p = data?.provider;
  const base = ssoForm(p, window.location.origin);
  const f: SsoForm = form ?? base;
  const [groups] = useLoad<{ id: string; name: string }[]>("/device-groups");
  const set = (patch: Partial<SsoForm>) => setForm({ ...f, ...patch });
  const current = proto ?? (p?.kind === "saml" ? "saml" : "oidc");
  const save = async () => {
    try {
      await roleApi.put("/oidc", ssoBody(f));
      setMsg(t("Saved. Single sign-on is on."));
      setForm(null);
      reload();
    } catch (e) {
      if (e instanceof RoleHeldError) setForm(null);
      setMsg(heldOrFail(e));
    }
  };
  const fields: [keyof SsoForm, string][] = [
    ["issuer", t("Issuer URL")],
    ["client_id", t("Client ID")],
    ["redirect_uri", t("Redirect URI")],
    ["groups_claim", t("Groups claim")],
  ];
  const changes = formChanges(base, f, {
    ...Object.fromEntries(fields),
    client_auth: { label: t("MyDM proves itself with"), text: (v) => (v === "private_key_jwt" ? t("Client certificate") : v === "client_secret" ? t("Client secret") : undefined) },
    client_secret: { label: t("Client secret"), secret: true },
    subject_mode: { label: t("Person is identified by"), text: (v) => (v === "sub" ? t("Subject claim (sub)") : v === "entra_oid" ? t("Entra tenant and object ID (tid + oid)") : undefined) },
    roles_claim: t("App roles claim"),
    graph_tenant_id: t("Graph tenant ID"),
    graph_base_url: t("Graph address"),
    maps: { label: t("Group → role"), text: (v) => mappingsText(v, groups) },
  });
  const choose = (
    <div className="field" role="radiogroup" aria-label={t("Protocol")}>
      <span className="label">{t("Protocol")}</span>
      <label>
        <input type="radio" checked={current === "oidc"} onChange={() => setProto("oidc")} /> OpenID Connect {/* i18n-ignore */}
      </label>{" "}
      <label>
        <input type="radio" checked={current === "saml"} onChange={() => setProto("saml")} /> SAML 2.0 {/* i18n-ignore */}
      </label>
    </div>
  );
  if (current === "saml") {
    return (
      <Section title={t("Single sign-on")} icon={LogIn}>
        {choose}
        <SamlSso onSaved={reload} />
      </Section>
    );
  }
  return (
    <Section title={t("Single sign-on")} icon={LogIn}>
      {err && <Note tone="bad">{err}</Note>}
      {choose}
      <p className="muted">
        {t("Register MyDM with your identity provider as a confidential client with the redirect URI below. A user gets the role of the first group in this list they belong to; anyone in none of them is refused.")}
      </p>
      {fields.map(([k, label]) => (
        <label className="field" key={k}>
          <span className="label">{label}</span>
          <input value={f[k] as string} onChange={(e) => set({ [k]: e.target.value })} />
        </label>
      ))}
      <label className="field">
        <span className="label">{t("MyDM proves itself with")}</span>
        <select value={f.client_auth} onChange={(e) => set({ client_auth: e.target.value, client_secret: "" })}>
          <option value="client_secret">{t("Client secret")}</option>
          <option value="private_key_jwt" disabled={!p}>
            {t("Client certificate")}
          </option>
        </select>
      </label>
      {f.client_auth === "client_secret" ? (
        <label className="field">
          <span className="label">{t("Client secret")}</span>
          <input type="password" placeholder={p ? "unchanged" : ""} value={f.client_secret} onChange={(e) => set({ client_secret: e.target.value })} />
        </label>
      ) : (
        <p className="muted small-text">{t("The active key below signs. Saving tests it with the identity provider first; the stored client secret is kept for going back.")}</p>
      )}
      {p ? (
        <OidcClientKeys inUse={p.kind !== "saml" && p.client_auth === "private_key_jwt"} />
      ) : (
        <p className="muted small-text">{t("To use a certificate instead of a client secret, save the provider first, without a secret if you like.")}</p>
      )}
      <label className="field">
        <span className="label">{t("Person is identified by")}</span>
        <select value={f.subject_mode} onChange={(e) => set({ subject_mode: e.target.value })}>
          {!p && <option value="">{isEntraIssuer(f.issuer) ? t("Automatic (Entra object ID for this issuer)") : t("Automatic (subject claim for this issuer)")}</option>}
          <option value="sub">{t("Subject claim (sub)")}</option>
          <option value="entra_oid">{t("Entra tenant and object ID (tid + oid)")}</option>
        </select>
      </label>
      <p className="muted small-text">
        {t("Changing this on a provider people already sign in with makes them new people to MyDM: their console accounts and device users no longer match.")}
      </p>
      <label className="field">
        <span className="label">{t("App roles claim")}</span>
        <input value={f.roles_claim} onChange={(e) => set({ roles_claim: e.target.value })} />
      </label>
      <h3>{t("Microsoft Graph (group overage)")}</h3>
      <p className="muted">
        {t("When a token has too many groups to carry them, MyDM asks Microsoft Graph for the person's groups. Leave the tenant empty to ask for tokens of any tenant.")}
      </p>
      <label className="field">
        <span className="label">{t("Graph tenant ID")}</span>
        <input value={f.graph_tenant_id} placeholder={t("any tenant")} onChange={(e) => set({ graph_tenant_id: e.target.value })} />
      </label>
      <label className="field">
        <span className="label">{t("Graph address")}</span>
        <input value={f.graph_base_url} onChange={(e) => set({ graph_base_url: e.target.value })} />
      </label>
      <RoleMappings maps={f.maps} onChange={(maps) => set({ maps })} />
      <SaveBar title={t("Single sign-on")} open={changes.length > 0} changes={changes} onDiscard={() => setForm(null)} msg={msg} onCloseMsg={() => setMsg(null)}>
        <button className="primary" disabled={!f.issuer || !f.client_id} onClick={save}>
          <ShieldCheck aria-hidden="true" />
          {t("Save")}
        </button>
      </SaveBar>
    </Section>
  );
}

interface AuditEntry {
  id: number;
  at: string;
  actor: string;
  action: string;
  target: string;
  detail: unknown;
}

/** `only`: what one person did in a span of time (`[actor, from, until]`, from the address). */
/** What an audit entry's target (`device:<id>`, `device_group:<id>`, `policy:<id>`) opens, while it
 * still exists: devices are never deleted (retired ones keep their page); groups and policies only
 * when the current lists hold them. Other targets stay text. */
export function auditTargetHref(target: string, live: { groups?: string[] | null; policies?: string[] | null }): string | null {
  const m = /^(device|device_group|policy):([0-9a-f-]{36})$/i.exec(target);
  if (!m) return null;
  const [, kind, id] = m;
  if (kind === "device") return objectHref("device", id);
  if (kind === "device_group") return live.groups?.includes(id) ? objectHref("group", id) : null;
  return live.policies?.includes(id) ? objectHref("policy", id) : null;
}

export function Audit({ only = [] }: { only?: string[] }) {
  const [actor, from, until] = only.map(decodeURIComponent);
  const filter = actor && from && until ? `&${new URLSearchParams({ actor, from, until })}` : "";
  // The hash chain is checked once, not for every page: the check reads the whole log.
  const [chain, chainErr] = useLoad<{ chain_ok: boolean; first_bad_id: number | null }>("/audit?limit=1");
  const paged = useServerPage<AuditEntry>(`/audit?verify=false${filter}`, "audit");
  const [groups] = useLoad<{ id: string }[]>(mayOpen("#/groups") ? "/device-groups" : null);
  const [policies] = useLoad<{ id: string }[]>(mayOpen("#/policies") ? "/policies" : null);
  const live = { groups: groups?.map((g) => g.id), policies: policies?.map((p) => p.id) };
  const items = paged.rows ?? [];
  const [open, setOpen] = useState<Set<number>>(new Set());
  const toggle = (id: number) => {
    const next = new Set(open);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setOpen(next);
  };
  return (
    <Section title={t("Audit log")} icon={ScrollText}>
      {(paged.err ?? chainErr) && <Note tone="bad">{paged.err ?? chainErr}</Note>}
      {chain && (
        <Note tone={chain.chain_ok ? "ok" : "bad"}>
          {chain.chain_ok ? t("The hash chain verifies: no entry was changed or removed.") : t("The hash chain is broken at entry {first_bad_id}.", { first_bad_id: chain.first_bad_id })}
        </Note>
      )}
      {filter && (
        <Note>
          {t("Only what {who} did from {from} to {until}.", { who: actor, from: fmtDateTime(from), until: fmtDateTime(until) })} <a href="#/audit">{t("Show everything")}</a>
        </Note>
      )}
      {paged.rows?.length === 0 && <Empty icon={ScrollText}>{t("No entries yet.")}</Empty>}
      <table>
        <thead>
          <tr>
            <th>{t("When")}</th>
            <th>{t("Who")}</th>
            <th>{t("Action")}</th>
            <th>{t("Target")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {items.map((e) => {
            const has = e.detail !== null && e.detail !== undefined && !(isObj(e.detail) && Object.keys(e.detail).length === 0);
            const shown = open.has(e.id);
            return (
              <Fragment key={e.id}>
                <tr className={shown ? "audit-open" : ""}>
                  <td className="small-text">{fmtDateTime(e.at)}</td>
                  <td className="mono small-text">{e.actor}</td>
                  <td>
                    <span className="tag">{e.action}</span>
                  </td>
                  <td className="mono small-text">{(() => {
                    const href = auditTargetHref(e.target, live);
                    return href ? <InnerLink href={href}>{e.target}</InnerLink> : e.target;
                  })()}</td>
                  <td>
                    {has && (
                      <button type="button" className="small" aria-expanded={shown} onClick={() => toggle(e.id)}>
                        {shown ? <ChevronDown aria-hidden="true" /> : <ChevronRight aria-hidden="true" />}
                        {t("Details")}
                      </button>
                    )}
                  </td>
                </tr>
                {has && shown && (
                  <tr className="audit-detail-row">
                    <td colSpan={5}>
                      <JsonToggle value={e.detail} pageKey="auditDetail" />
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
      {paged.pager}
    </Section>
  );
}
