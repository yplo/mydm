// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Settings sync as admins see it (docs/design/user-settings-sync.md, "Policy, server, API and
// RBAC"; contract §36): who syncs, how much they store and when, size limits per person and per
// group, one-time link codes, OS account links per device, reset, and the app definitions. The
// server holds only ciphertext, so nothing here shows what a person syncs.
import { useState } from "react";
import { AppWindow, CloudCog, Database, KeyRound, Link2, RotateCcw, Trash2, Unlink, Upload, Users, X } from "lucide-react";
import { api, type Group } from "./api";
import { UserPicker } from "./endUsers";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { formatBytes } from "./readable";
import { InnerLink, LinkStat, Empty, Note, ObjLink, Section, Stat, Status } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";
import { DeviceAccountPicker } from "./knownPicker";
import { Copyable } from "./copyField";

export type SyncSummary = {
  end_user_id: string;
  username: string;
  display_name: string;
  has_vault: boolean;
  header_version: number;
  bytes: number;
  items: number;
  devices: number;
  last_sync_at?: string | null;
  user_sync_max_mb?: number | null;
};

type Totals = { total_bytes: number; total_limit_bytes: number; per_user_limit_bytes: number; total_warning: boolean };
type GroupLimit = { device_group_id: string; max_mb: number; updated_by: string; updated_at: string };
type SyncLink = { device_id: string; os_account: string; end_user_id: string; username: string; linked_by: string; linked_at: string; last_sync_at?: string | null };
type AppSummary = {
  id: string;
  name?: string | null;
  description?: string | null;
  version?: number | null;
  platforms?: string[] | null;
  source: "built_in" | "uploaded" | "uploaded_replaces_built_in";
  built_in_version?: number | null;
  removed: boolean;
  uploaded_by?: string | null;
  uploaded_at?: string | null;
  touches: string[];
};

/** "1.2 MB of 10 MB", or just the size when there is no limit. */
export function usedOf(bytes: number, limit: number): string {
  return limit > 0 ? t("{used} of {limit}", { used: formatBytes(bytes), limit: formatBytes(limit) }) : formatBytes(bytes);
}

/** Megabytes typed into a limit box: a whole number 0-1024, empty = none. */
export function parseMb(s: string): number | null | undefined {
  const v = s.trim();
  if (!v) return null;
  if (!/^\d+$/.test(v)) return undefined;
  const n = Number(v);
  return n <= 1024 ? n : undefined;
}

function LimitBox({ value, onSave }: { value: number | null | undefined; onSave: (mb: number | null) => Promise<void> }) {
  const [typed, setTyped] = useState(value == null ? "" : String(value));
  const mb = parseMb(typed);
  return (
    <span className="row">
      <input className="narrow" inputMode="numeric" value={typed} onChange={(e) => setTyped(e.target.value)} placeholder={t("default")} aria-label={t("Limit in MB")} />
      <span className="muted">MB</span> {/* i18n-ignore */}
      <button disabled={mb === undefined || mb === (value ?? null)} onClick={() => mb !== undefined && onSave(mb)}>
        {t("Save")}
      </button>
    </span>
  );
}

/** The people the page's table lists: everyone, or with `?syncing=1` in the address only those who
 * sync, which is what the number at the top counts. */
export function listedPeople(items: SyncSummary[], query?: string): { syncing: boolean; people: SyncSummary[] } {
  const syncing = new URLSearchParams(query ?? "").get("syncing") === "1";
  return { syncing, people: syncing ? items.filter((s) => s.has_vault) : items };
}

/** The Settings sync page: totals, people, group limits and app definitions. */
export function UserSyncPage({ query, canManage, canManageApps }: { query?: string; canManage: boolean; canManageApps: boolean }) {
  const [data, err, reload] = useLoad<{ items: SyncSummary[]; totals: Totals; group_limits: GroupLimit[] }>("/user-sync");
  const [msg, setMsg] = useState<Flash>(null);
  const tot = data?.totals;
  const { syncing, people } = listedPeople(data?.items ?? [], query);
  return (
    <>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {tot && (
        <div className="stats">
          <LinkStat href="#/user-sync?syncing=1" icon={Users} label={t("People syncing")} value={listedPeople(data!.items, "syncing=1").people.length} />
          <Stat icon={Database} label={t("Stored on this server")} value={usedOf(tot.total_bytes, tot.total_limit_bytes)} tone={tot.total_warning ? "warn" : undefined} />
          <Stat icon={CloudCog} label={t("Default limit per person")} value={formatBytes(tot.per_user_limit_bytes)} />
        </div>
      )}
      {tot?.total_warning && <Note tone="bad">{t("Settings sync uses more than 80% of the space this server allows for it (setting user_sync.max_total_gb).")}</Note>}
      <Section title={t("People")} icon={Users}>
        <p className="hint">{t("Everyone who syncs settings or has an account linked on a device. Their settings are encrypted on their devices with a key from their password: this server can't read them.")}</p>
        {data && people.length === 0 && <Empty icon={Users}>{t("Nobody syncs settings yet. Turn on Settings sync in a policy (setting desktop.user_sync@1) and link the device users' accounts.")}</Empty>}
        {syncing && (
          <div className="chips" aria-label={t("Filters")}>
            <span className="chip">
              {t("People syncing")}
              <a href="#/user-sync" aria-label={t("Clear filter: {name}", { name: t("People syncing") })} title={t("Clear this filter")}>
                <X size={14} aria-hidden="true" />
              </a>
            </span>
          </div>
        )}
        {people.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>{t("Person")}</th>
                <th>{t("Devices")}</th>
                <th>{t("Storage")}</th>
                <th>{t("Last sync")}</th>
              </tr>
            </thead>
            <tbody>
              {people.map((s) => (
                <tr key={s.end_user_id}>
                  <td>
                    <InnerLink href={`#/end-user/${s.end_user_id}`}>
                      {s.display_name || s.username}
                    </InnerLink>
                    <div className="muted small-text">{s.username}</div>
                  </td>
                  <td>{s.devices}</td>
                  <td>
                    {s.has_vault ? (
                      <>
                        {formatBytes(s.bytes)}
                        <div className="muted small-text">{tn(s.items, "{n} item", "{n} items")}</div>
                      </>
                    ) : (
                      <span className="muted">{t("not started")}</span>
                    )}
                    {s.user_sync_max_mb != null && <div className="muted small-text">{t("own limit {mb} MB", { mb: s.user_sync_max_mb })}</div>}
                  </td>
                  <td>{s.last_sync_at ? fmtDateTime(s.last_sync_at) : <span className="muted">—</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
      {data && <GroupLimits limits={data.group_limits} canManage={canManage} onSaved={(m) => (setMsg(m), reload())} />}
      <SyncApps canManage={canManageApps} />
    </>
  );
}

function GroupLimits({ limits, canManage, onSaved }: { limits: GroupLimit[]; canManage: boolean; onSaved: (m: Flash) => void }) {
  const [groups] = useLoad<Group[]>("/device-groups");
  const byId = new Map(limits.map((l) => [l.device_group_id, l]));
  const save = async (g: Group, mb: number | null) => {
    try {
      await api.put(`/device-groups/${g.id}/user-sync/limit`, { max_mb: mb });
      onSaved(mb == null ? t("{group} uses the server's limit again.", { group: g.name }) : t("Limit for {group} set to {mb} MB.", { group: g.name, mb }));
    } catch (e) {
      onSaved(fail(e));
    }
  };
  return (
    <Section title={t("Limits per device group")} icon={Database}>
      <p className="hint">{t("A person whose devices are in several groups gets the largest of their groups' limits; a limit set on the person wins over all of them. Empty means the server's default.")}</p>
      {groups && (
        <table>
          <thead>
            <tr>
              <th>{t("Group")}</th>
              <th>{t("Limit")}</th>
            </tr>
          </thead>
          <tbody>
            {groups.map((g) => {
              const l = byId.get(g.id);
              return (
                <tr key={g.id}>
                  <td><ObjLink kind="group" id={g.id}>{g.name}</ObjLink></td>
                  <td>
                    {canManage ? <LimitBox value={l?.max_mb} onSave={(mb) => save(g, mb)} /> : l ? `${l.max_mb} MB` : <span className="muted">{t("default")}</span>}
                    {l && <div className="muted small-text">{t("Set by {who} on {when}", { who: l.updated_by, when: fmtDateTime(l.updated_at) })}</div>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </Section>
  );
}

function SyncApps({ canManage }: { canManage: boolean }) {
  const [apps, err, reload] = useLoad<{ items: AppSummary[] }>("/user-sync/apps");
  const [msg, setMsg] = useState<Flash>(null);
  const [open, setOpen] = useState<string | null>(null);
  const upload = async (file: File) => {
    try {
      const body = JSON.parse(await file.text());
      const r = await api.post<{ id: string; version: number }>("/user-sync/apps", body);
      setMsg(t("Uploaded {id} version {version}. Policies get it the next time they are published.", { id: r.id, version: r.version }));
      reload();
    } catch (e) {
      setMsg(e instanceof SyntaxError ? { error: t("The file is not JSON.") } : fail(e));
    }
  };
  const remove = async (a: AppSummary) => {
    if (!confirm(a.built_in_version ? t("Remove the uploaded definition of {name}? The built-in one comes back.", { name: a.name ?? a.id }) : t("Remove {name}? Its settings stop syncing once policies are published again.", { name: a.name ?? a.id }))) return;
    try {
      await api.del(`/user-sync/apps/${encodeURIComponent(a.id)}`);
      setMsg(t("Removed {id}.", { id: a.id }));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section
      title={t("Apps whose settings can sync")}
      icon={AppWindow}
      actions={
        canManage && (
          <label className="button">
            <Upload aria-hidden="true" /> {t("Upload a definition")}
            <input type="file" accept=".json,application/json" hidden onChange={(e) => (e.target.files?.[0] && upload(e.target.files[0]), (e.target.value = ""))} />
          </label>
        )
      }
    >
      <p className="hint">
        {t("Each app definition names the files or registry keys of an app and the values in them that may sync (format user_sync_app@1). A policy's Apps whose settings may sync picks from this list; empty means all of them except those marked opt-in. An uploaded definition replaces the built-in one when its version is higher.")}
      </p>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {apps && (
        <table>
          <thead>
            <tr>
              <th>{t("App")}</th>
              <th>{t("Version")}</th>
              <th>{t("Source")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {apps.items.map((a) => (
              <tr key={a.id}>
                <td>
                  <button className="link" onClick={() => setOpen(open === a.id ? null : a.id)}>
                    <strong>{a.name ?? a.id}</strong>
                  </button>
                  <div className="muted small-text mono">
                    {a.id}
                    {a.platforms?.length ? ` · ${a.platforms.join(", ")}` : ""}
                  </div>
                  {open === a.id && (
                    <div className="small-text">
                      {a.description && <p>{a.description}</p>}
                      <ul>
                        {a.touches.map((l) => (
                          <li key={l}>{l}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </td>
                <td>{a.removed ? <span className="muted">—</span> : a.version}</td>
                <td>
                  <Status value={a.removed ? "disabled" : "active"} label={a.removed ? t("removed") : a.source === "built_in" ? t("built in") : a.source === "uploaded" ? t("uploaded") : t("uploaded, replaces the built-in one")} />
                  {a.uploaded_by && <div className="muted small-text">{t("{who}, {when}", { who: a.uploaded_by, when: fmtDateTime(a.uploaded_at!) })}</div>}
                </td>
                <td>
                  {canManage && a.source !== "built_in" && !a.removed && (
                    <button className="secondary" onClick={() => remove(a)}>
                      <Trash2 aria-hidden="true" /> {t("Remove")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}

/** A person's settings sync on their page: storage, limit, links, link code, activity, reset. */
export function EndUserSync({ id, canManage }: { id: string; canManage: boolean }) {
  const [d, err, reload] = useLoad<{
    summary?: SyncSummary | null;
    limit: { limit_bytes: number; source: "person" | "group" | "server"; own_mb?: number | null };
    links: SyncLink[];
    daily: { day: string; pushed: number; pulled: number; conflicts: number; refused: number }[];
  }>(`/end-users/${id}/user-sync`);
  const [msg, setMsg] = useState<Flash>(null);
  const [code, setCode] = useState<{ code: string; expires_at: string } | null>(null);
  const act = async (fn: () => Promise<unknown>, ok: Flash) => {
    try {
      await fn();
      setMsg(ok);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  if (!d) return err ? <Note tone="bad">{err}</Note> : null;
  const s = d.summary;
  const source = d.limit.source === "person" ? t("set for this person") : d.limit.source === "group" ? t("from a device group") : t("server default");
  return (
    <Section title={t("Settings sync")} icon={CloudCog}>
      <Msg msg={msg} />
      <dl>
        <dt>{t("Storage")}</dt>
        <dd>
          {s?.has_vault ? usedOf(s.bytes, d.limit.limit_bytes) : t("not started")} <span className="muted small-text">({source})</span>
        </dd>
        <dt>{t("Items")}</dt>
        <dd>{s?.items ?? 0}</dd>
        <dt>{t("Last sync")}</dt>
        <dd>{s?.last_sync_at ? fmtDateTime(s.last_sync_at) : "—"}</dd>
        {canManage && (
          <>
            <dt>{t("Own limit")}</dt>
            <dd>
              <LimitBox value={d.limit.own_mb} onSave={(mb) => act(() => api.put(`/end-users/${id}/user-sync/limit`, { max_mb: mb }), t("Saved."))} />
            </dd>
          </>
        )}
      </dl>
      <h3>{t("Linked accounts")}</h3>
      {d.links.length === 0 ? (
        <p className="muted">{t("No device account is linked to this person yet.")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Device")}</th>
              <th>{t("Account on the device")}</th>
              <th>{t("Linked")}</th>
              <th>{t("Last sync")}</th>
            </tr>
          </thead>
          <tbody>
            {d.links.map((l) => (
              <tr key={l.device_id + l.os_account}>
                <td>
                  <InnerLink href={`#/device/${l.device_id}`}>{l.device_id.slice(0, 8)}</InnerLink>
                </td>
                <td className="mono">{l.os_account}</td>
                <td className="small-text">
                  {fmtDateTime(l.linked_at)}
                  <div className="muted">{l.linked_by}</div>
                </td>
                <td>{l.last_sync_at ? fmtDateTime(l.last_sync_at) : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {canManage && (
        <div className="buttons">
          <button onClick={() => act(async () => setCode(await api.post(`/end-users/${id}/user-sync/link-codes`, {})), null)}>
            <KeyRound aria-hidden="true" /> {t("New link code")}
          </button>
          {s?.has_vault && (
            <button
              className="danger"
              onClick={() =>
                confirm(t("Reset settings sync for this person? Their encrypted settings are deleted from the server; each device keeps its own settings and asks for a new sync password. Use it when they forgot their password."))
                && act(() => api.del(`/end-users/${id}/user-sync`), t("Settings sync reset."))
              }
            >
              <RotateCcw aria-hidden="true" /> {t("Reset")}
            </button>
          )}
        </div>
      )}
      {code && (
        <Note tone="ok">
          {t("Link code (shown once, works once until {when}):", { when: fmtDateTime(code.expires_at) })} <strong className="mono">
            <Copyable value={code.code} what={t("Code")} />
          </strong>
          <div className="small-text">{t("The person types it in the MyDM window's Settings sync tab, or runs mydm-sync link, on the device whose account to link.")}</div>
        </Note>
      )}
      {d.daily.length > 0 && (
        <>
          <h3>{t("Last 30 days")}</h3>
          <table>
            <thead>
              <tr>
                <th>{t("Day")}</th>
                <th>{t("Sent")}</th>
                <th>{t("Received")}</th>
                <th>{t("Conflicts")}</th>
                <th>{t("Refused")}</th>
              </tr>
            </thead>
            <tbody>
              {d.daily.map((r) => (
                <tr key={r.day}>
                  <td>{r.day}</td>
                  <td>{r.pushed}</td>
                  <td>{r.pulled}</td>
                  <td>{r.conflicts}</td>
                  <td>{r.refused}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </Section>
  );
}

/** Accounts on a device linked to device users for settings sync. */
export function DeviceSyncLinks({ deviceId, canManage }: { deviceId: string; canManage: boolean }) {
  const [d, err, reload] = useLoad<{ items: SyncLink[] }>(`/devices/${deviceId}/user-sync/links`);
  const [msg, setMsg] = useState<Flash>(null);
  const [account, setAccount] = useState("");
  const [picking, setPicking] = useState(false);
  const act = async (fn: () => Promise<unknown>, ok: Flash) => {
    try {
      await fn();
      setMsg(ok);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  if (!d) return err ? <Note tone="bad">{err}</Note> : null;
  return (
    <>
      <Msg msg={msg} />
      {d.items.length === 0 ? (
        <Empty icon={Link2}>{t("No account on this device is linked for settings sync.")}</Empty>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Account on the device")}</th>
              <th>{t("Person")}</th>
              <th>{t("Last sync")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {d.items.map((l) => (
              <tr key={l.os_account}>
                <td className="mono">{l.os_account}</td>
                <td>
                  <InnerLink href={`#/end-user/${l.end_user_id}`}>{l.username}</InnerLink>
                  <div className="muted small-text">{l.linked_by}</div>
                </td>
                <td>{l.last_sync_at ? fmtDateTime(l.last_sync_at) : "—"}</td>
                <td>
                  {canManage && (
                    <button className="secondary" onClick={() => act(() => api.del(`/devices/${deviceId}/user-sync/links?os_account=${encodeURIComponent(l.os_account)}`), t("Unlinked {account}.", { account: l.os_account }))}>
                      <Unlink aria-hidden="true" /> {t("Unlink")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {canManage && (
        <div className="row">
          <DeviceAccountPicker deviceId={deviceId} label={t("Account on the device")} placeholder={t("Account on the device")} value={account} onChange={setAccount} />
          <button disabled={!account.trim()} onClick={() => setPicking(true)}>
            <Link2 aria-hidden="true" /> {t("Link to a person")}
          </button>
        </div>
      )}
      {picking && (
        <UserPicker
          onCancel={() => setPicking(false)}
          onPick={(u) =>
            act(async () => {
              await api.post(`/devices/${deviceId}/user-sync/links`, { os_account: account.trim(), end_user_id: u.id });
              setPicking(false);
              setAccount("");
            }, t("Linked {account} to {name}.", { account: account.trim(), name: u.display_name || u.username }))
          }
        />
      )}
    </>
  );
}
