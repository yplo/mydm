// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Settings → SSO apps (docs/design/identity-sso-and-sign-in-security.md, "MyDM as an identity
// provider (SSO for web apps)"): the web apps people sign in to with MyDM, who may use each, their
// client secrets (shown once, two valid while an app changes over) and the provider's signing
// keys; also a person's SSO sessions on the Device users page. API: /api/v1/sso
// (mdm-api/src/sso/admin.rs).

import { useState } from "react";
import { AppWindow, KeyRound, LogOut, Pencil, Plus, RefreshCw, Save, ShieldAlert, Trash2 } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, Empty, Note, Section, Status } from "./ui";
import { usePaged } from "./readable";
import { DurationInput } from "./duration";
import { fmtDateTime, t, tn } from "./i18n";
import { CopyButton } from "./copy";
import { Copyable } from "./copyField";

export interface Template {
  id: string;
  name: string;
  description: string;
  client_type: string;
  auth_method: string;
  scopes: string[];
  redirect_example: string;
  post_logout_example?: string | null;
  backchannel_example?: string | null;
  claims: Claims;
  app_side: string;
}

interface SsoStatus {
  mode: string;
  active: boolean;
  console_url_set: boolean;
  kek_set: boolean;
  issuer?: string | null;
  discovery_url?: string | null;
  account_url?: string | null;
  templates: Template[];
  scopes: string[];
}

export interface Claims {
  groups_as?: string;
  roles?: Record<string, string[]>;
  extra?: string[];
  email_verified?: boolean;
}

/** What the API takes; an app's answer carries these fields too. */
export interface AppInput {
  name: string;
  description: string;
  launch_url?: string | null;
  template?: string | null;
  client_type: string;
  auth_method: string;
  jwks_url?: string | null;
  jwks?: unknown;
  redirect_uris: string[];
  post_logout_uris: string[];
  backchannel_logout_uri?: string | null;
  scopes: string[];
  claims: Claims;
  allowed_groups: string[];
  allow_everyone: boolean;
  paused: boolean;
  id_token_alg: string;
  access_token_minutes: number;
  id_token_minutes: number;
  refresh_idle_minutes: number;
  refresh_max_days: number;
  require_second_factor: boolean;
  accept_device_verified_mfa: boolean;
  consent: string;
}

interface Secret {
  id: string;
  created_at: string;
  revoked_at?: string | null;
}

interface SsoApp extends AppInput {
  id: string;
  client_id: string;
}

interface AppView extends SsoApp {
  secrets: Secret[];
  client_secret?: string;
}

interface Group {
  id: string;
  name: string;
}

/** Replace the placeholders of a template: `<host>` and `<issuer>`. */
export function fill(text: string, host: string, issuer?: string | null): string {
  return text.replaceAll("<host>", host || "app.example.com").replaceAll("<issuer>", issuer ?? "<issuer>"); // i18n-ignore
}

/** A host name as people paste it: an address loses its scheme, path and query. */
export function hostOf(s: string): string {
  return s.trim().replace(/^[a-z]+:\/\//i, "").replace(/[/?#].*$/, "");
}

/** A new app as its template has it, at `host`. */
export function fromTemplate(tpl: Template, name: string, host: string): AppInput {
  const at = (s?: string | null) => (s ? fill(s, host) : null);
  return {
    name,
    description: "",
    launch_url: tpl.client_type === "confidential" ? `https://${host}/` : null,
    template: tpl.id,
    client_type: tpl.client_type,
    auth_method: tpl.auth_method,
    redirect_uris: [fill(tpl.redirect_example, host)],
    post_logout_uris: tpl.post_logout_example ? [fill(tpl.post_logout_example, host)] : [],
    backchannel_logout_uri: at(tpl.backchannel_example),
    scopes: tpl.scopes,
    claims: tpl.claims,
    allowed_groups: [],
    allow_everyone: false,
    paused: false,
    id_token_alg: "ES256", // i18n-ignore
    access_token_minutes: 10,
    id_token_minutes: 10,
    refresh_idle_minutes: 60 * 24 * 14,
    refresh_max_days: 90,
    require_second_factor: false,
    accept_device_verified_mfa: true,
    consent: "none",
  };
}

/** One address per line. */
export function lines(s: string): string[] {
  return s
    .split("\n")
    .map((x) => x.trim())
    .filter(Boolean);
}

/** Only what the API takes: an app's answer also has ids, dates and secrets. Role names lose
 * spaces and empty entries (a trailing comma). */
export function input(a: AppInput): AppInput {
  const roles: Record<string, string[]> = {};
  for (const [g, names] of Object.entries(a.claims.roles ?? {})) {
    const clean = names.map((x) => x.trim()).filter(Boolean);
    if (clean.length) roles[g] = clean;
  }
  return {
    name: a.name.trim(),
    description: a.description,
    launch_url: a.launch_url || null,
    template: a.template,
    client_type: a.client_type,
    auth_method: a.auth_method,
    jwks_url: a.jwks_url || null,
    jwks: a.jwks ?? null,
    redirect_uris: a.redirect_uris,
    post_logout_uris: a.post_logout_uris,
    backchannel_logout_uri: a.backchannel_logout_uri || null,
    scopes: a.scopes,
    claims: { ...a.claims, roles },
    allowed_groups: a.allowed_groups,
    allow_everyone: a.allow_everyone,
    paused: a.paused,
    id_token_alg: a.id_token_alg,
    access_token_minutes: a.access_token_minutes,
    id_token_minutes: a.id_token_minutes,
    refresh_idle_minutes: a.refresh_idle_minutes,
    refresh_max_days: a.refresh_max_days,
    require_second_factor: a.require_second_factor,
    accept_device_verified_mfa: a.accept_device_verified_mfa,
    consent: a.consent,
  };
}

function CopyLine({ label, value }: { label: string; value: string }) {
  return (
    <div className="row">
      <span className="label">{label}</span>
      <code className="mono">{value}</code>
      <CopyButton text={value} />
    </div>
  );
}

function Addresses({ label, hint, value, onChange }: { label: string; hint?: string; value: string[]; onChange: (v: string[]) => void }) {
  const [text, setText] = useState(value.join("\n"));
  return (
    <label className="field">
      <span className="label">{label}</span>
      <textarea
        rows={Math.max(2, value.length + 1)}
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          onChange(lines(e.target.value));
        }}
      />
      {hint && <span className="hint">{hint}</span>}
    </label>
  );
}

function AppForm({ value, groups, scopes, isNew, busy, onSave, onCancel }: { value: AppInput; groups: Group[]; scopes: string[]; isNew: boolean; busy: boolean; onSave: (v: AppInput) => void; onCancel: () => void }) {
  const [v, setV] = useState(value);
  const [jwks, setJwks] = useState(value.jwks ? JSON.stringify(value.jwks, null, 2) : "");
  const [problem, setProblem] = useState<string | null>(null);
  const set = (p: Partial<AppInput>) => setV({ ...v, ...p });
  const toggle = (list: string[], x: string, on: boolean) => (on ? [...list, x] : list.filter((y) => y !== x));
  const nobody = !v.allow_everyone && !v.allowed_groups.length;
  const save = () => {
    let keys: unknown = null;
    if (v.auth_method === "private_key_jwt" && jwks.trim()) {
      try {
        keys = JSON.parse(jwks);
      } catch {
        setProblem(t("The app's public keys aren't valid JSON."));
        return;
      }
    }
    setProblem(null);
    onSave(input({ ...v, jwks: keys }));
  };
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        save();
      }}
    >
      <label className="field">
        <span className="label">{t("Name")}</span>
        <input value={v.name} maxLength={200} onChange={(e) => set({ name: e.target.value })} />
      </label>
      <label className="field">
        <span className="label">{t("Description")}</span>
        <input value={v.description} maxLength={2000} onChange={(e) => set({ description: e.target.value })} />
      </label>
      <label className="field">
        <span className="label">{t("Address people open")}</span>
        <input value={v.launch_url ?? ""} onChange={(e) => set({ launch_url: e.target.value })} />
      </label>
      <Addresses label={t("Redirect addresses")} hint={t("One per line. The app's sign-in is sent back only to exactly these addresses.")} value={v.redirect_uris} onChange={(x) => set({ redirect_uris: x })} />
      <h4>{t("Who may use it")}</h4>
      <label className="check">
        <input type="checkbox" checked={v.allow_everyone} onChange={(e) => set({ allow_everyone: e.target.checked })} /> {t("Every device user")}
      </label>
      {!v.allow_everyone && (
        <div className="row wrap">
          {groups.map((g) => (
            <label key={g.id} className="check">
              <input type="checkbox" checked={v.allowed_groups.includes(g.id)} onChange={(e) => set({ allowed_groups: toggle(v.allowed_groups, g.id, e.target.checked) })} /> {g.name}
            </label>
          ))}
        </div>
      )}
      <p className="hint">{t("People count through the groups of the devices assigned to them. Taking a group away ends the app's sign-ins.")}</p>
      {nobody && <Note>{t("Nobody can sign in to this app yet: pick a group or every device user.")}</Note>}
      <label className="check">
        <input type="checkbox" checked={v.require_second_factor} onChange={(e) => set({ require_second_factor: e.target.checked })} /> {t("Always ask for a second factor")}
      </label>
      <label className="check">
        <input type="checkbox" checked={v.accept_device_verified_mfa} onChange={(e) => set({ accept_device_verified_mfa: e.target.checked })} /> {t("Accept a second factor that only the managed device checked (the person signed in to it offline)")}
      </label>
      <label className="check">
        <input type="checkbox" checked={v.consent === "ask"} onChange={(e) => set({ consent: e.target.checked ? "ask" : "none" })} /> {t("Ask the person before sharing their details with the app")}
      </label>
      <label className="check">
        <input type="checkbox" checked={v.paused} onChange={(e) => set({ paused: e.target.checked })} /> {t("Paused: nobody signs in, and running sign-ins end")}
      </label>
      <details>
        <summary>{t("What the app learns, sign-out and lifetimes")}</summary>
        <h4>{t("Details the app may ask for")}</h4>
        <div className="row wrap">
          {scopes.map((s) => (
            <label key={s} className="check">
              <input type="checkbox" disabled={s === "openid"} checked={v.scopes.includes(s)} onChange={(e) => set({ scopes: toggle(v.scopes, s, e.target.checked) })} /> <code>{s}</code>
            </label>
          ))}
        </div>
        <label className="field">
          <span className="label">{t("Device groups are sent as")}</span>
          <select value={v.claims.groups_as ?? "names"} onChange={(e) => set({ claims: { ...v.claims, groups_as: e.target.value } })}>
            <option value="names">{t("Names")}</option>
            <option value="ids">{t("IDs (stay the same when a group is renamed)")}</option>
          </select>
        </label>
        <h4>{t("Roles in the app")}</h4>
        <p className="hint">{t("Role names the app gets for people of a group, separated by commas.")}</p>
        {groups.map((g) => (
          <label key={g.id} className="field">
            <span className="label">{g.name}</span>
            <input
              value={(v.claims.roles?.[g.id] ?? []).join(",")}
              onChange={(e) => {
                const roles = { ...(v.claims.roles ?? {}) };
                if (e.target.value) roles[g.id] = e.target.value.split(",");
                else delete roles[g.id];
                set({ claims: { ...v.claims, roles } });
              }}
            />
          </label>
        ))}
        <label className="check">
          <input type="checkbox" checked={!!v.claims.email_verified} onChange={(e) => set({ claims: { ...v.claims, email_verified: e.target.checked } })} /> {t("Tell the app that email addresses are verified")}
        </label>
        {[
          ["department", t("Send the department")],
          ["employee_id", t("Send the employee ID")],
        ].map(([k, label]) => (
          <label key={k} className="check">
            <input type="checkbox" checked={!!v.claims.extra?.includes(k)} onChange={(e) => set({ claims: { ...v.claims, extra: toggle(v.claims.extra ?? [], k, e.target.checked) } })} /> {label}
          </label>
        ))}
        <h4>{t("Sign-out")}</h4>
        <Addresses label={t("Addresses after signing out")} value={v.post_logout_uris} onChange={(x) => set({ post_logout_uris: x })} />
        <label className="field">
          <span className="label">{t("Address told when a session ends (back-channel logout)")}</span>
          <input value={v.backchannel_logout_uri ?? ""} onChange={(e) => set({ backchannel_logout_uri: e.target.value })} />
        </label>
        <h4>{t("How the app proves itself")}</h4>
        {v.client_type === "public" ? (
          <p className="muted">{t("This app keeps no secret; PKCE protects its sign-ins.")}</p>
        ) : (
          <label className="field">
            <span className="label">{t("Method")}</span>
            <select value={v.auth_method} onChange={(e) => set({ auth_method: e.target.value })}>
              <option value="client_secret_basic">{t("Client secret in the header (usual)")}</option>
              <option value="client_secret_post">{t("Client secret in the request body")}</option>
              <option value="private_key_jwt">{t("The app's own key (no shared secret)")}</option>
            </select>
          </label>
        )}
        {v.auth_method === "private_key_jwt" && (
          <>
            <label className="field">
              <span className="label">{t("Address of the app's public keys")}</span>
              <input value={v.jwks_url ?? ""} onChange={(e) => set({ jwks_url: e.target.value })} />
            </label>
            <label className="field">
              <span className="label">{t("Or the public keys themselves (JWK set)")}</span>
              <textarea rows={4} value={jwks} onChange={(e) => setJwks(e.target.value)} />
            </label>
          </>
        )}
        <label className="field">
          <span className="label">{t("ID token signature")}</span>
          <select value={v.id_token_alg} onChange={(e) => set({ id_token_alg: e.target.value })}>
            <option value="ES256">{"ES256" /* i18n-ignore */}</option>
            <option value="RS256">{t("RS256 (for older apps)")}</option>
          </select>
        </label>
        <h4>{t("Lifetimes")}</h4>
        <label className="field">
          <span className="label">{t("Access token")}</span>
          <DurationInput base="minutes" min={1} max={1440} value={v.access_token_minutes} aria-label={t("Access token")} onChange={(x) => set({ access_token_minutes: x ?? 10 })} />
        </label>
        <label className="field">
          <span className="label">{t("ID token")}</span>
          <DurationInput base="minutes" min={1} max={1440} value={v.id_token_minutes} aria-label={t("ID token")} onChange={(x) => set({ id_token_minutes: x ?? 10 })} />
        </label>
        <label className="field">
          <span className="label">{t("Refresh token, when not used")}</span>
          <DurationInput base="minutes" min={5} max={60 * 24 * 90} value={v.refresh_idle_minutes} aria-label={t("Refresh token, when not used")} onChange={(x) => set({ refresh_idle_minutes: x ?? 20160 })} />
        </label>
        <label className="field">
          <span className="label">{t("Refresh token, at most")}</span>
          <DurationInput base="days" min={1} max={365} value={v.refresh_max_days} aria-label={t("Refresh token, at most")} onChange={(x) => set({ refresh_max_days: x ?? 90 })} />
        </label>
      </details>
      {problem && <Note tone="bad">{problem}</Note>}
      <button className="primary" disabled={busy || !v.name.trim() || !v.redirect_uris.length}>
        <Save aria-hidden="true" />
        {isNew ? t("Add app") : t("Save")}
      </button>{" "}
      <button type="button" onClick={onCancel}>
        {t("Cancel")}
      </button>
    </form>
  );
}

/** An open app: what to enter on its side, its secrets, and its form. */
function AppDetail({ id, status, groups, canManage, shown, onSecret, reload, close }: { id: string; status: SsoStatus; groups: Group[]; canManage: boolean; shown?: string; onSecret: (s?: string) => void; reload: () => void; close: () => void }) {
  const [app, err, again] = useLoad<AppView>(`/sso/apps/${id}`);
  const [edit, setEdit] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!app) return <p className="muted">{t("Loading…")}</p>;
  const tpl = status.templates.find((x) => x.id === app.template);
  const live = app.secrets.filter((s) => !s.revoked_at);
  const secretMethod = app.auth_method.startsWith("client_secret");
  const act = async (f: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    try {
      await f();
      setMsg(ok);
      again();
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
    setBusy(false);
  };
  return (
    <div className="note">
      <CopyLine label={t("Client ID")} value={app.client_id} />
      {shown && (
        <Note tone="ok">
          {t("Client secret, shown only now:")}
          <CopyLine label="" value={shown} />
        </Note>
      )}
      {status.issuer && <CopyLine label={t("Issuer")} value={status.issuer} />}
      {status.discovery_url && <CopyLine label={t("Discovery address")} value={status.discovery_url} />}
      {tpl && (
        <p>
          <strong>{t("On the app's side")}:</strong> <span className="mono">{fill(tpl.app_side, "", status.issuer)}</span>
        </p>
      )}
      {secretMethod && (
        <>
          <h4>{t("Client secrets")}</h4>
          <table>
            <tbody>
              {live.map((s) => (
                <tr key={s.id}>
                  <td>{t("Made {time}", { time: fmtDateTime(s.created_at) })}</td>
                  <td>
                    {canManage && (
                      <button
                        className="danger"
                        disabled={busy}
                        onClick={() =>
                          window.confirm(live.length > 1 ? t("Revoke this secret? Do it once the app uses the other one.") : t("Revoke the only secret? The app can't sign anyone in until it has a new one.")) &&
                          void act(() => api.del(`/sso/apps/${id}/secrets/${s.id}`), t("Secret revoked."))
                        }
                      >
                        {t("Revoke")}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {canManage && live.length < 2 && (
            <button
              disabled={busy}
              onClick={() =>
                void act(async () => {
                  const r = await api.post<AppView>(`/sso/apps/${id}/secrets`, {});
                  onSecret(r.client_secret);
                }, t("New secret made. The old one keeps working until you revoke it."))
              }
            >
              <KeyRound aria-hidden="true" />
              {t("New secret")}
            </button>
          )}
        </>
      )}
      <Msg msg={msg} />
      {canManage &&
        (edit ? (
          <AppForm
            value={app}
            groups={groups}
            scopes={status.scopes}
            isNew={false}
            busy={busy}
            onCancel={() => setEdit(false)}
            onSave={(v) =>
              void act(async () => {
                await api.put(`/sso/apps/${id}`, v);
                setEdit(false);
              }, t("Saved."))
            }
          />
        ) : (
          <p>
            <button onClick={() => setEdit(true)}>
              <Pencil aria-hidden="true" />
              {t("Edit")}
            </button>{" "}
            <button
              disabled={busy}
              onClick={() => window.confirm(t("End every sign-in of {name}? People sign in to it again.", { name: app.name })) && void act(() => api.post(`/sso/apps/${id}/revoke-tokens`, {}), t("Every sign-in of this app ended."))}
            >
              <LogOut aria-hidden="true" />
              {t("End all sign-ins")}
            </button>{" "}
            <button
              className="danger"
              disabled={busy}
              onClick={() =>
                window.confirm(t("Delete {name}? Nobody can sign in to it with MyDM any more.", { name: app.name })) &&
                void (async () => {
                  try {
                    await api.del(`/sso/apps/${id}`);
                    close();
                    reload();
                  } catch (e) {
                    setMsg(fail(e));
                  }
                })()
              }
            >
              <Trash2 aria-hidden="true" />
              {t("Delete")}
            </button>
          </p>
        ))}
    </div>
  );
}

interface SsoKey {
  kid: string;
  algorithm: string;
  status: string;
  created_at: string;
  sign_from?: string | null;
  signing_since?: string | null;
}

/** The keys that sign ID tokens: prepare the next one, use it, retire the old; or replace at once. */
function SsoKeys({ canManage }: { canManage: boolean }) {
  const [d, err, reload] = useLoad<{ items: SsoKey[]; publish_days: number }>("/sso/keys");
  const [msg, setMsg] = useState<Flash>(null);
  const act = async (path: string, ok: string) => {
    try {
      await api.post(`/sso/keys/${path}`, {});
      setMsg(ok);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const algs = [...new Set(d?.items.map((k) => k.algorithm) ?? [])];
  return (
    <Section title={t("Keys for web sign-ins")} icon={KeyRound}>
      <p className="muted">{t("These keys sign what apps receive at a sign-in. A new key is published first, so apps know it before it signs.")}</p>
      {err && <Note tone="bad">{err}</Note>}
      {d && !d.items.length && <p className="muted">{t("The first key is made with the first app.")}</p>}
      {!!d?.items.length && (
        <table>
          <thead>
            <tr>
              <th>{t("Key")}</th>
              <th>{t("Type")}</th>
              <th>{t("State")}</th>
              <th>{t("Signs since")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {d.items.map((k) => (
              <tr key={k.kid}>
                <td className="mono">
                  <Copyable quiet="touch" value={k.kid} what={t("Key ID")} />
                </td>
                <td>{k.algorithm}</td>
                <td>
                  <Status value={k.status} />
                </td>
                <td>{k.signing_since ? fmtDateTime(k.signing_since) : k.sign_from ? t("from {time}", { time: fmtDateTime(k.sign_from) }) : ""}</td>
                <td>
                  {canManage && k.status === "next" && <button onClick={() => void act(`${k.kid}/activate`, t("The key signs now."))}>{t("Use now")}</button>}
                  {canManage && k.status === "retiring" && <button onClick={() => void act(`${k.kid}/retire`, t("The key is no longer published."))}>{t("Retire")}</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {canManage &&
        algs.map((a) => (
          <p key={a}>
            <button onClick={() => void act(`${a}/next`, t("The next key is published."))}>
              <RefreshCw aria-hidden="true" />
              {t("Prepare the next {alg} key", { alg: a })}
            </button>{" "}
            <button
              className="danger"
              onClick={() =>
                window.confirm(t("Replace the {alg} key at once? Do this when the key may have leaked: everyone is signed out of every app.", { alg: a })) && void act(`${a}/emergency`, t("The key was replaced and every session ended."))
              }
            >
              <ShieldAlert aria-hidden="true" />
              {t("Replace at once")}
            </button>
          </p>
        ))}
      <Msg msg={msg} />
    </Section>
  );
}

/** Settings → SSO apps. */
export function SsoApps({ can, go }: { can: (perm: string) => boolean; go?: (r: string) => void }) {
  const [status, err] = useLoad<SsoStatus>("/sso/status");
  const [apps, appsErr, reload] = useLoad<{ items: SsoApp[] }>("/sso/apps");
  const [groups] = useLoad<Group[]>("/device-groups");
  const paged = usePaged(apps?.items, "ssoApps");
  const [open, setOpen] = useState<string | null>(null);
  const [secret, setSecret] = useState<{ id: string; value?: string } | null>(null);
  const [pick, setPick] = useState({ template: "", name: "", host: "" });
  const [draft, setDraft] = useState<AppInput | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const manage = can("sso.apps.manage");
  if (err || appsErr) return <Note tone="bad">{err ?? appsErr}</Note>;
  if (!status || !apps) return <p className="muted">{t("Loading…")}</p>;
  const who = (a: SsoApp) => (a.allow_everyone ? t("every device user") : a.allowed_groups.map((g) => groups?.find((x) => x.id === g)?.name ?? g).join(", ") || t("nobody yet"));
  const create = async (v: AppInput) => {
    setBusy(true);
    try {
      const r = await api.post<AppView>("/sso/apps", v);
      setDraft(null);
      setPick({ template: "", name: "", host: "" });
      setSecret({ id: r.id, value: r.client_secret });
      setOpen(r.id);
      setMsg(null);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
    setBusy(false);
  };
  const tpl = status.templates.find((x) => x.id === pick.template);
  return (
    <>
      <Section title={t("SSO apps")} icon={AppWindow}>
        <p className="muted">{t("Web apps that people sign in to with MyDM (OpenID Connect). One sign-in covers every app until the session ends.")}</p>
        {!status.active && (
          <Note>
            {status.mode !== "mydm"
              ? t("MyDM's single sign-on is off. Apps can be prepared here; they work once it is turned on.")
              : !status.console_url_set
                ? t("The server has no console address (MDM_CONSOLE_URL), which single sign-on needs.")
                : t("The server has no key for secrets (MDM_KEK), which single sign-on needs.")}{" "}
            {status.mode !== "mydm" && go && <button onClick={() => go("settings/web_sso")}>{t("Open the settings")}</button>}
          </Note>
        )}
        {!apps.items.length ? (
          <Empty icon={AppWindow}>{t("No apps yet.")}</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>{t("Name")}</th>
                <th>{t("Who may use it")}</th>
                <th>{t("State")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {paged.page.map((a) => (
                <tr key={a.id}>
                  <td>
                    {a.name}
                    {a.description && <div className="muted">{a.description}</div>}
                  </td>
                  <td>{who(a)}</td>
                  <td>
                    <Status value={a.paused ? "paused" : "active"} />
                  </td>
                  <td>
                    <button
                      onClick={() => {
                        setSecret(null);
                        setOpen(open === a.id ? null : a.id);
                      }}
                    >
                      {open === a.id ? t("Close") : t("Open")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {paged.pager}
        {open && (
          <AppDetail
            key={open}
            id={open}
            status={status}
            groups={groups ?? []}
            canManage={manage}
            shown={secret?.id === open ? secret.value : undefined}
            onSecret={(s) => setSecret({ id: open, value: s })}
            reload={reload}
            close={() => setOpen(null)}
          />
        )}
        {manage && !draft && (
          <>
            <h3>{t("New app")}</h3>
            <label className="field">
              <span className="label">{t("Kind of app")}</span>
              <select value={pick.template} onChange={(e) => setPick({ ...pick, template: e.target.value, name: pick.name || (status.templates.find((x) => x.id === e.target.value && !x.id.startsWith("generic"))?.name ?? "") })}>
                <option value="">{t("Choose…")}</option>
                {status.templates.map((x) => (
                  <option key={x.id} value={x.id}>
                    {x.name}
                  </option>
                ))}
              </select>
              {tpl && <span className="hint">{tpl.description}</span>}
            </label>
            <label className="field">
              <span className="label">{t("Name")}</span>
              <input value={pick.name} onChange={(e) => setPick({ ...pick, name: e.target.value })} />
            </label>
            <label className="field">
              <span className="label">{t("Host name of the app")}</span>
              <input value={pick.host} placeholder="app.example.com" onChange={(e) => setPick({ ...pick, host: e.target.value })} />
            </label>
            <button className="primary" disabled={!tpl || !pick.name.trim() || !hostOf(pick.host)} onClick={() => tpl && setDraft(fromTemplate(tpl, pick.name.trim(), hostOf(pick.host)))}>
              <Plus aria-hidden="true" />
              {t("Continue")}
            </button>
          </>
        )}
        {draft && (
          <>
            <h3>{t("New app")}</h3>
            <AppForm value={draft} groups={groups ?? []} scopes={status.scopes} isNew busy={busy} onSave={(v) => void create(v)} onCancel={() => setDraft(null)} />
          </>
        )}
        <Msg msg={msg} />
      </Section>
      {can("key.view") && <SsoKeys canManage={can("key.manage")} />}
    </>
  );
}

interface Session {
  id: string;
  amr: string[];
  upstream: boolean;
  user_agent: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  device_session_id?: string | null;
}

interface DeviceSession {
  id: string;
  device_id: string;
  hostname?: string | null;
  account: string;
  amr: string[];
  created_at: string;
  last_seen_at: string;
  key_protection?: string | null;
  certificate_not_after?: string | null;
}

/** What somebody proved, in words. On a managed device that is the OS sign-in. */
export function signedInWith(s: { amr: string[]; upstream?: boolean; device_session_id?: string | null }, device = false): string {
  const factor = s.amr.includes("mfa") || s.amr.includes("device_mfa");
  if (device || s.device_session_id) return factor ? t("Managed device and second factor") : t("Managed device");
  if (s.upstream) return t("Identity provider");
  return factor ? t("Password and second factor") : t("Password");
}

/** A device user's page: where they are signed in to web apps, with sign-out. */
export function SsoSessions({ userId, canEnd }: { userId: string; canEnd: boolean }) {
  const [d, err, reload] = useLoad<{ items: Session[]; device_sessions?: DeviceSession[] }>(`/sso/sessions?end_user_id=${userId}`);
  const [msg, setMsg] = useState<Flash>(null);
  const paged = usePaged(d?.items, "ssoSessions");
  const devices = d?.device_sessions ?? [];
  // Never used, or a server without it: no empty section on every person's page.
  if (err || !d || (!d.items.length && !devices.length && !msg)) return null;
  const end = async (f: () => Promise<{ ended: number }>) => {
    try {
      const r = await f();
      setMsg(tn(r.ended, "{n} session ended.", "{n} sessions ended."));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section title={t("Web app sign-ins")} icon={AppWindow}>
      {!!devices.length && (
        <>
          <p className="hint">{t("On these devices the person is signed in to work apps for as long as they are signed in to the device. Ending one lasts until their next sign-in to the device.")}</p>
          <table>
            <thead>
              <tr>
                <th>{t("Device")}</th>
                <th>{t("Account")}</th>
                <th>{t("Signed in with")}</th>
                <th>{t("Browser key")}</th>
                <th>{t("Signed in")}</th>
                <th>{t("Last used")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {devices.map((s) => (
                <tr key={s.id}>
                  <td>
                    <InnerLink href={`#/device/${s.device_id}`}>{s.hostname || s.device_id}</InnerLink>
                  </td>
                  <td>{s.account}</td>
                  <td>{signedInWith(s, true)}</td>
                  <td>{!s.certificate_not_after ? t("None yet") : s.key_protection === "tpm" ? t("In the TPM") : t("In the user's key store")}</td>
                  <td>{fmtDateTime(s.created_at)}</td>
                  <td>{fmtDateTime(s.last_seen_at)}</td>
                  <td>{canEnd && <button onClick={() => void end(() => api.del(`/sso/sessions/${s.id}`))}>{t("End")}</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {!!d.items.length && (
        <table>
          <thead>
            <tr>
              <th>{t("Browser")}</th>
              <th>{t("Signed in with")}</th>
              <th>{t("Signed in")}</th>
              <th>{t("Last used")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {paged.page.map((s) => (
              <tr key={s.id}>
                <td>{s.user_agent}</td>
                <td>{signedInWith(s)}</td>
                <td>{fmtDateTime(s.created_at)}</td>
                <td>{fmtDateTime(s.last_seen_at)}</td>
                <td>{canEnd && <button onClick={() => void end(() => api.del(`/sso/sessions/${s.id}`))}>{t("End")}</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {paged.pager}
      {canEnd && (!!d.items.length || !!devices.length) && (
        <button className="danger" onClick={() => window.confirm(t("Sign this person out of every web app?")) && void end(() => api.post(`/end-users/${userId}/sso/signout`, {}))}>
          <LogOut aria-hidden="true" />
          {t("Sign out everywhere")}
        </button>
      )}
      <Msg msg={msg} />
    </Section>
  );
}
