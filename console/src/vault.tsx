// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Credential vault on the device page (PLAN.md, "Credential vault"): managed admin accounts, their
// password history (no secrets), rollback warnings, "Show password" with a reason and a fresh
// second factor, and "Rotate now". BitLocker recovery keys (docs/contracts/v1.md §15) are vault
// accounts `bitlocker:<volume>` shown in their own section, with key IDs, and found across devices
// by key ID with RecoveryKeySearch. Break-glass codes (docs/contracts/v1.md §27.3) are vault
// accounts `breakglass:<action>` with their own section. Uses only /api/v1 and the console's
// existing styles.

import { useEffect, useState } from "react";
import { api, ApiError } from "./api";
import { getAssertion } from "./webauthn";

import { t, tj } from "./i18n";
import { Paged } from "./readable";
import { ObjLink } from "./ui";
interface VaultAccount {
  account: string;
  current_counter?: number;
  state: "never" | "ok" | "rollback" | "unknown";
  reported_counter?: number;
  reported_at?: string;
  grace_hours: number;
  rollback_detected_at?: string;
  rollback_counter?: number;
  rotate_requested_at?: string;
  rotate_after?: string;
  checked_out_by?: string;
  checked_out_until?: string;
  label?: string;
  last_viewed_at?: string;
  last_viewed_by?: string;
  rotated_at?: string;
}

interface VaultVersion {
  id: string;
  account: string;
  counter: number;
  vault_kid: string;
  status: "pending" | "applied" | "failed" | "uncertain";
  reason: string;
  detail?: string;
  created_at: string;
  applied_at?: string;
  key_id?: string;
}

interface Revealed {
  account: string;
  counter: number;
  set_at: string;
  password: string;
  rotate_after?: string;
}

const STATUS: Record<string, string> = {
  applied: "set on the device",
  pending: "stored, being set",
  failed: "never set (the device could not apply it)",
  uncertain: "rotation interrupted: may be set",
};

const REASON: Record<string, string> = {
  initial: "first rotation",
  schedule: "schedule",
  viewed: "after a view",
  requested: "requested",
  rollback: "after a rollback",
  unknown_to_vault: "unknown version on the device",
  interrupted: "after an interrupted rotation",
  local_change: "changed on the device",
  checkout_ended: "checkout ended",
  used: "used on the device",
};

export const isBitLocker = (a: string) => a.startsWith("bitlocker:");
export const isBreakglass = (a: string) => a.startsWith("breakglass:");
type VaultKind = "password" | "bitlocker" | "breakglass";
const kindOf = (a: string): VaultKind => (isBitLocker(a) ? "bitlocker" : isBreakglass(a) ? "breakglass" : "password");
const BREAKGLASS_ACTION = (a: string): string =>
  ({
    exit_kiosk: t("Leave kiosk mode"),
    unenroll: t("Unenroll"),
    reset_passcode: t("Reset the passcode"),
    exit_lost_mode: t("Leave lost mode"),
    bypass_signin_factor: t("Skip the sign-in factor"),
  })[a] ?? a;

interface ViewRequestRow {
  id: string;
  account: string;
  counter?: number;
  reason: string;
  requested_by: string;
  requested_at: string;
  expires_at: string;
  status: "pending" | "approved" | "denied" | "used";
  decided_by?: string;
}

const ACCOUNT_LABEL = (a: string, label?: string) =>
  isBitLocker(a)
    ? t("Drive {v1}", { v1: label ?? a.slice(10) })
    : isBreakglass(a)
      ? BREAKGLASS_ACTION(a.slice(11))
      : a === "builtin"
      ? t("Built-in administrator")
      : a === "android_reset_token"
        ? t("Passcode reset token (Android)")
        : a;

function when(t?: string) {
  return t ? new Date(t).toLocaleString() : "—";
}

export function CredentialVault({ deviceId, kind = "password" }: { deviceId: string; kind?: VaultKind }) {
  const bl = kind === "bitlocker";
  const bg = kind === "breakglass";
  const secret = bl ? "recovery key" : bg ? "break-glass code" : "password";
  const [data, setData] = useState<{ accounts: VaultAccount[]; versions: VaultVersion[] } | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [asking, setAsking] = useState<{ account: string; counter?: number } | null>(null);
  const [shown, setShown] = useState<Revealed | null>(null);
  const [requests, setRequests] = useState<ViewRequestRow[]>([]);

  useEffect(() => {
    api
      .get<{ accounts: VaultAccount[]; versions: VaultVersion[] }>(`/devices/${deviceId}/credentials`)
      .then((d) => setData({ ...d, accounts: d.accounts.filter((a) => kindOf(a.account) === kind) }))
      .catch((e: Error) => setMsg(e.message));
    // Four-eyes requests for this device (empty unless approval is required on this server).
    api
      .get<ViewRequestRow[]>(`/credential-requests?device_id=${deviceId}&open=true`)
      .then(setRequests)
      .catch(() => setRequests([]));
  }, [deviceId, tick]);

  // Hide a shown password after a minute.
  useEffect(() => {
    if (!shown) return;
    const t = setTimeout(() => setShown(null), 60_000);
    return () => clearTimeout(t);
  }, [shown]);

  const checkin = async (account: string) => {
    try {
      await api.post(`/devices/${deviceId}/credentials/${encodeURIComponent(account)}/checkin`);
      setShown(null);
      setMsg(t("Checked in; the device gets a new {secret} at its next sync.", { secret }));
      setTick((t) => t + 1);
    } catch (e) {
      setMsg((e as Error).message);
    }
  };

  const rotate = async (account: string) => {
    const label = data?.accounts.find((a) => a.account === account)?.label;
    if (!confirm(t("Give {v1} a new {secret} now? The current one stops working.", { v1: ACCOUNT_LABEL(account, label), secret }))) return;
    try {
      await api.post(`/devices/${deviceId}/credentials/${encodeURIComponent(account)}/rotate`);
      setMsg(t("Rotation requested; the device does it at its next sync (within seconds if it is online)."));
      setTick((t) => t + 1);
    } catch (e) {
      setMsg((e as Error).message);
    }
  };

  if (!data) return msg ? <p className="error">{msg}</p> : null;
  if (data.accounts.length === 0) {
    if (bg) {
      return (
        <p>
          {tj("No break-glass codes stored. List actions under {field} in the {setting} setting of a policy for this device's group; the device then makes a code for each and stores it here.", {
            field: <em>{t("Actions with a break-glass code")}</em>,
            setting: <em>{t("Offline codes and break-glass codes")}</em>,
          })}
        </p>
      );
    }
    return bl ? (
      <p>
        {tj("No recovery keys stored. Add the {setting} setting to a policy for this device's group; drives that BitLocker encrypts then appear here.", { setting: <em>{t("BitLocker recovery keys")}</em> })}
      </p>
    ) : (
      <p>
        {tj("No managed accounts. Add the {setting} setting to a policy for this device's group.", { setting: <em>{t("Rotating local admin password")}</em> })}
      </p>
    );
  }
  const keyId = (a: VaultAccount) => data.versions.find((v) => v.account === a.account && v.counter === a.current_counter)?.key_id;
  return (
    <>
      {data.accounts.map((a) => (
        <div key={a.account} className="vault-account">
          <h3>{ACCOUNT_LABEL(a.account, a.label)}</h3>
          {a.state === "rollback" && (
            <p className="error" role="alert">
              {t("Restored from an earlier state (snapshot or backup) on {when}: the device holds version {version}. Its {secret} is below; the device gets a new one at its next sync.", { when: when(a.rollback_detected_at), version: a.rollback_counter, secret })}
            </p>
          )}
          {a.state === "ok" && a.rollback_detected_at && (
            <p className="note">
              {t("Restored from an earlier state on {when} (it had version {version}); rotated since.", { when: when(a.rollback_detected_at), version: a.rollback_counter })}
            </p>
          )}
          {a.state === "unknown" && (
            <p className="error" role="alert">
              {t("The device holds a {secret} version the vault doesn't know (server restored from a backup, or the agent lost its state). It is being rotated.", { secret })}
            </p>
          )}
          <dl>
            <dt>{t("Current version")}</dt>
            <dd>{a.current_counter ?? "none yet"}</dd>
            {bl && (
              <>
                <dt>{t("Recovery key ID")}</dt>
                <dd className="mono">{keyId(a) ?? "—"}</dd>
              </>
            )}
            <dt>{t("Last rotated")}</dt>
            <dd>{when(a.rotated_at)}</dd>
            <dt>{t("Last viewed")}</dt>
            <dd>{a.last_viewed_at ? `${when(a.last_viewed_at)} by ${a.last_viewed_by}` : "—"}</dd>
            {a.rotate_after && (
              <>
                <dt>{t("Rotates after")}</dt>
                <dd>{when(a.rotate_after)}</dd>
              </>
            )}
            {a.checked_out_by && a.checked_out_until && new Date(a.checked_out_until) > new Date() && (
              <>
                <dt>{t("Checked out")}</dt>
                <dd>
                  {t("by {who} until {when}", { who: a.checked_out_by, when: when(a.checked_out_until) })}
                </dd>
              </>
            )}
            {a.rotate_requested_at && (
              <>
                <dt>{t("Rotation requested")}</dt>
                <dd>{when(a.rotate_requested_at)}</dd>
              </>
            )}
          </dl>
          <div className="buttons">
            <button
              disabled={a.current_counter == null}
              onClick={() => setAsking({ account: a.account, counter: a.state === "rollback" ? a.rollback_counter : undefined })}
            >
              {t("Show {secret}", { secret })}
              {a.state === "rollback" ? ` (version ${a.rollback_counter})` : ""}
            </button>
            <button onClick={() => rotate(a.account)}>{t("Rotate now")}</button>
            {a.checked_out_by && a.checked_out_until && new Date(a.checked_out_until) > new Date() && (
              <button onClick={() => checkin(a.account)}>{t("Check in")}</button>
            )}
          </div>
          {shown?.account === a.account && (
            <div className="note">
              <p>
                {t("Version {version}, set {when}", { version: shown.counter, when: when(shown.set_at) })}
                {shown.rotate_after ? `; replaced after ${when(shown.rotate_after)}` : ""}.
              </p>
              <p className="code mono" aria-label={secret}>
                {bg ? (shown.password.match(/.{1,5}/g) ?? []).join("-") : shown.password}
              </p>
              {bg && <p className="hint">{t("Works once, on this device only, with no network and whatever its clock says. The device makes a new one at its next contact.")}</p>}
              <button onClick={() => navigator.clipboard?.writeText(shown.password)}>{t("Copy")}</button>{" "}
              <button onClick={() => setShown(null)}>{t("Hide")}</button>
            </div>
          )}
          {asking?.account === a.account && (
            <StepUp
              secret={secret}
              deviceId={deviceId}
              account={a.account}
              counter={asking.counter}
              requestId={requests.find((r) => r.account === a.account && r.status === "approved")?.id}
              onRequested={() => {
                setAsking(null);
                setMsg(t("Approval requested. A second admin approves it on this page; then click Show password again within an hour."));
                setTick((t) => t + 1);
              }}
              onDone={(r) => {
                setAsking(null);
                setShown(r);
                setTick((t) => t + 1);
              }}
              onCancel={() => setAsking(null)}
            />
          )}
          {requests
            .filter((r) => r.account === a.account)
            .map((r) => (
              <Approval key={r.id} r={r} onDone={() => setTick((t) => t + 1)} />
            ))}
          <details>
            <summary>{t("History")}</summary>
            <table>
              <thead>
                <tr>
                  <th>{t("Version")}</th>
                  {bl && <th>{t("Key ID")}</th>}
                  <th>{t("Status")}</th>
                  <th>{t("Why")}</th>
                  <th>{t("Stored")}</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {data.versions
                  .filter((v) => v.account === a.account)
                  .map((v) => (
                    <tr key={v.id}>
                      <td>
                        {v.counter}
                        {v.counter === a.current_counter ? " (current)" : ""}
                        {v.counter === a.rollback_counter ? " (restored device)" : ""}
                      </td>
                      {bl && <td className="mono small-text">{v.key_id ?? "—"}</td>}
                      <td className={v.status === "failed" ? "failed" : ""}>{STATUS[v.status] ?? v.status}</td>
                      <td>{REASON[v.reason] ?? v.reason}</td>
                      <td>{when(v.created_at)}</td>
                      <td>
                        {v.status !== "failed" && (
                          <button onClick={() => setAsking({ account: a.account, counter: v.counter })}>{t("Show")}</button>
                        )}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </details>
        </div>
      ))}
      {msg && <p className="note">{msg}</p>}
    </>
  );
}

/** Reason plus a fresh second factor, then the password. */
function StepUp({
  secret,
  deviceId,
  account,
  counter,
  requestId,
  onRequested,
  onDone,
  onCancel,
}: {
  secret: string;
  deviceId: string;
  account: string;
  counter?: number;
  requestId?: string;
  onRequested: () => void;
  onDone: (r: Revealed) => void;
  onCancel: () => void;
}) {
  const [reason, setReason] = useState("");
  const [code, setCode] = useState("");
  const [kind, setKind] = useState("totp");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [needsApproval, setNeedsApproval] = useState(false);
  // Checkout mode: keep the password for a set time; rotated at check-in or when the time is up.
  const [checkout, setCheckout] = useState(0);

  const view = async (second_factor: { kind: string; code: string; challenge?: string }) => {
    setBusy(true);
    setErr(null);
    try {
      const r = await api.post<Revealed>(`/devices/${deviceId}/credentials/${encodeURIComponent(account)}/view`, {
        counter,
        reason,
        second_factor,
        request_id: requestId,
        checkout_minutes: checkout > 0 && counter === undefined ? checkout : undefined,
      });
      onDone(r);
    } catch (e) {
      if (e instanceof ApiError && e.code === "approval_required") setNeedsApproval(true);
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  // Single sign-on users confirm at their identity provider in a new window, then come back.
  const [ssoOpened, setSsoOpened] = useState(false);

  const withKey = async () => {
    try {
      const s = await api.post<{ challenge?: string; webauthn?: unknown; oidc_url?: string }>("/me/step-up");
      if (s.oidc_url) {
        window.open(s.oidc_url, "mydm-step-up", "width=520,height=680");
        setSsoOpened(true);
        setErr(null);
        return;
      }
      if (!s.challenge || !s.webauthn) {
        setErr(t("Your account has no security key; use your authenticator app."));
        return;
      }
      await view({ kind: "webauthn", code: await getAssertion(s.webauthn), challenge: s.challenge });
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  return (
    <form
      className="note"
      onSubmit={(e) => {
        e.preventDefault();
        void view({ kind, code });
      }}
    >
      <p>{t("Showing a {secret} is audited with your name and the reason. Confirm it is you with your second factor.", { secret })}</p>
      <input placeholder={t("Reason or ticket number")} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} required minLength={3} autoFocus />
      <select value={kind} onChange={(e) => setKind(e.target.value)}>
        <option value="totp">{t("authenticator app")}</option>
        <option value="hotp">{t("hardware token (HOTP)")}</option>
      </select>
      {counter === undefined && (
        <select value={checkout} onChange={(e) => setCheckout(Number(e.target.value))} aria-label={t("Checkout")}>
          <option value={0}>{t("just show it")}</option>
          <option value={60}>{t("check out for 1 hour")}</option>
          <option value={240}>{t("check out for 4 hours")}</option>
          <option value={480}>{t("check out for 8 hours")}</option>
          <option value={1440}>{t("check out for 24 hours")}</option>
        </select>
      )}
      <input placeholder={t("6-digit code")} value={code} inputMode="numeric" autoComplete="one-time-code" onChange={(e) => setCode(e.target.value.trim())} maxLength={10} />
      <button type="submit" disabled={busy || reason.trim().length < 3 || code.length < 6}>
        {t("Show {secret}", { secret })}
      </button>
      <button type="button" disabled={busy || reason.trim().length < 3} onClick={withKey}>
        {t("Use security key or single sign-on")}
      </button>
      {ssoOpened && (
        <button type="button" disabled={busy || reason.trim().length < 3} onClick={() => void view({ kind: "oidc", code: "" })}>
          {t("I've confirmed it: show {secret}", { secret })}
        </button>
      )}
      <button type="button" onClick={onCancel}>
        {t("Cancel")}
      </button>
      {err && <p className="error">{err}</p>}
      {needsApproval && (
        <button
          type="button"
          disabled={reason.trim().length < 3}
          onClick={async () => {
            try {
              await api.post(`/devices/${deviceId}/credentials/${encodeURIComponent(account)}/requests`, { counter, reason });
              onRequested();
            } catch (e) {
              setErr((e as Error).message);
            }
          }}
        >
          {t("Ask a second admin to approve")}
        </button>
      )}
    </form>
  );
}

/** A four-eyes request: shown to everyone who may view; another admin approves with their own code. */
function Approval({ r, onDone }: { r: ViewRequestRow; onDone: () => void }) {
  const [code, setCode] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const decide = async (approve: boolean) => {
    try {
      await api.post(`/credential-requests/${r.id}/${approve ? "approve" : "deny"}`, approve ? { second_factor: { kind: "totp", code } } : {});
      onDone();
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  return (
    <div className="note">
      <p>
        {r.status === "approved"
          ? t("Approved by {decided_by} for {requested_by}; usable until {v3}.", { decided_by: r.decided_by, requested_by: r.requested_by, v3: when(r.expires_at) })
          : `${r.requested_by} asks to see version ${r.counter ?? "current"}: “${r.reason}” (${when(r.requested_at)}).`}
      </p>
      {r.status === "pending" && (
        <>
          <input placeholder={t("Your 6-digit code")} value={code} inputMode="numeric" autoComplete="one-time-code" onChange={(e) => setCode(e.target.value.trim())} maxLength={10} />
          <button disabled={code.length < 6} onClick={() => decide(true)}>
            {t("Approve")}
          </button>{" "}
          <button onClick={() => decide(false)}>{t("Deny")}</button>
          {err && <p className="error">{err}</p>}
        </>
      )}
    </div>
  );
}

interface KeyMatch {
  device_id: string;
  hostname?: string;
  serial?: string;
  device_status: string;
  account: string;
  label?: string;
  counter: number;
  key_id: string;
  status: string;
  current: boolean;
  created_at: string;
}

/** Find a BitLocker recovery key by the key ID the PC's recovery screen shows (first 8 characters
 * are enough). Lists the device, drive and version, never the key; opening the device shows it. */
export function RecoveryKeySearch({ go }: { go: (route: string) => void }) {
  const [q, setQ] = useState("");
  const [rows, setRows] = useState<KeyMatch[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const find = async () => {
    setErr(null);
    try {
      const r = await api.get<{ keys: KeyMatch[] }>(`/recovery-keys?key_id=${encodeURIComponent(q.trim())}`);
      setRows(r.keys);
    } catch (e) {
      setRows(null);
      setErr((e as Error).message);
    }
  };
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        void find();
      }}
    >
      <p className="hint">{t("Type the key ID from the BitLocker recovery screen (the first 8 characters are enough).")}</p>
      <div className="row">
        <input className="mono" placeholder={t("Key ID, e.g. 1A2B3C4D")} value={q} onChange={(e) => setQ(e.target.value)} maxLength={38} aria-label={t("Recovery key ID")} />
        <button type="submit" disabled={q.trim().replace(/[{}]/g, "").length < 8}>
          {t("Find")}
        </button>
      </div>
      {err && <p className="error">{err}</p>}
      {rows && rows.length === 0 && <p className="note">{t("No stored recovery key has this ID.")}</p>}
      {rows && rows.length > 0 && (
        <Paged rows={rows} list="recoveryKeySearch">
{(page) => (
<table>
          <thead>
            <tr>
              <th>{t("Device")}</th>
              <th>{t("Drive")}</th>
              <th>{t("Key ID")}</th>
              <th>{t("Version")}</th>
              <th>{t("Stored")}</th>
            </tr>
          </thead>
          <tbody>
            {page.map((k) => (
              <tr key={`${k.device_id}/${k.account}/${k.counter}`} className="click" onClick={() => go(`device/${k.device_id}`)}>
                <td>
                  <strong>
                    <ObjLink kind="device" id={k.device_id}>
                      {k.hostname ?? k.device_id.slice(0, 8)}
                    </ObjLink>
                  </strong>
                  {k.serial && <div className="muted small-text mono">{k.serial}</div>}
                  {k.device_status === "retired" && <div className="muted small-text">{t("retired")}</div>}
                </td>
                <td>{k.label ?? "—"}</td>
                <td className="mono small-text">{k.key_id}</td>
                <td>
                  {k.counter}
                  {k.current ? " (current)" : ""}
                </td>
                <td className="small-text">{when(k.created_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
)}
</Paged>
      )}
    </form>
  );
}
