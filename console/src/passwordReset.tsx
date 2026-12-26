// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Remote password reset on the device page (docs/contracts/v1.md §40): the device's own accounts,
// "Reset password" with a reason and a fresh second factor (and the account's sign-in factors with
// it), a second admin's approval for administrator accounts, and what became of each reset. The
// temporary password is in the answer once; it is kept only in this component until it is closed.

import { KeyRound } from "lucide-react";
import { useState, type ReactNode } from "react";
import { api } from "./api";
import { fmtDateTime, t, tj } from "./i18n";
import { fail, type Flash, Msg, useLoad } from "./pages";
import { Empty, Note, Section, Status } from "./ui";
import { getAssertion } from "./webauthn";

export interface Account {
  name: string;
  full_name?: string;
  source: string;
  admin: boolean;
  enabled: boolean;
  must_change: boolean;
  needs_approval: boolean;
  refusal?: string | null;
}

interface Reset {
  id: string;
  account?: string | null;
  reason: string;
  reset_factors: boolean;
  status: string;
  requested_by: string;
  requested_at: string;
  expires_at?: string | null;
  decided_by?: string | null;
  finished_at?: string | null;
  detail?: string | null;
}

interface Data {
  supported: boolean;
  accounts: Account[];
  directory_accounts: string[];
  resets: Reset[];
}

export type Factor = { kind: string; code: string; challenge?: string };

/** Why an account can't be reset here, and where to go instead. */
export function refusalText(refusal: string): string {
  const texts: Record<string, string> = {
    vault: t("Managed by the credential vault: rotate its password there."),
    kiosk: t("A kiosk's own account: it has no password."),
    microsoft: t("Signs in with a Microsoft account: reset the password at Microsoft."),
    disabled: t("The account is disabled."),
    no_password: t("Signing in with a password is off for this account."),
    cannot_change: t("The account may not change its own password."),
  };
  return texts[refusal] ?? t("Can't be reset here.");
}

/** A reset's state in words. */
export function resetState(status: string): string {
  const texts: Record<string, string> = {
    awaiting_approval: t("Waiting for a second admin"),
    approved: t("Approved, not sent yet"),
    denied: t("Denied"),
    lapsed: t("Not used in time"),
    sent: t("Waiting for the device"),
    not_delivered: t("The device didn't come online in time"),
    set: t("Set on the device"),
    changed: t("Changed by the person"),
    expired: t("Ran out unused"),
    failed: t("Failed"),
    replaced: t("Replaced by a newer reset"),
  };
  return texts[status] ?? status;
}

const TONE: Record<string, string> = { awaiting_approval: "pending", approved: "pending", sent: "pending", set: "pending", changed: "done", denied: "rejected", failed: "failed", not_delivered: "failed", lapsed: "expired", expired: "expired" };

/** The admin's own fresh second factor, by code, security key or single sign-on; `children` are
 * the fields above it. */
export function Confirm({ action, ready = true, onConfirm, onCancel, children }: { action: string; ready?: boolean; onConfirm: (f: Factor) => Promise<void>; onCancel: () => void; children?: ReactNode }) {
  const [kind, setKind] = useState("totp");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [sso, setSso] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    setMsg(null);
    try {
      await f();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const withKey = () =>
    run(async () => {
      const s = await api.post<{ challenge?: string; webauthn?: unknown; oidc_url?: string }>("/me/step-up");
      if (s.oidc_url) {
        window.open(s.oidc_url, "mydm-step-up", "width=520,height=680");
        setSso(true);
      } else if (!s.challenge || !s.webauthn) {
        setMsg({ error: t("Your account has no security key; use your authenticator app.") });
      } else {
        await onConfirm({ kind: "webauthn", code: await getAssertion(s.webauthn), challenge: s.challenge });
      }
    });
  return (
    <form
      className="note step-up"
      onSubmit={(e) => {
        e.preventDefault();
        void run(() => onConfirm({ kind, code }));
      }}
    >
      <Msg msg={msg} />
      {children}
      <select aria-label={t("Second factor")} value={kind} onChange={(e) => setKind(e.target.value)}>
        <option value="totp">{t("authenticator app")}</option>
        <option value="hotp">{t("hardware token (HOTP)")}</option>
      </select>
      <input placeholder={t("6-digit code")} value={code} inputMode="numeric" autoComplete="one-time-code" onChange={(e) => setCode(e.target.value.trim())} maxLength={10} />
      <button type="submit" className="danger" disabled={busy || !ready || code.length < 6}>
        {action}
      </button>
      <button type="button" disabled={busy || !ready} onClick={() => void withKey()}>
        {t("Use security key or single sign-on")}
      </button>
      {sso && (
        <button type="button" disabled={busy || !ready} onClick={() => void run(() => onConfirm({ kind: "oidc", code: "" }))}>
          {t("I've confirmed it: continue")}
        </button>
      )}
      <button type="button" onClick={onCancel}>
        {t("Cancel")}
      </button>
    </form>
  );
}

type Doing = { what: "reset"; account?: Account } | { what: "send" | "approve"; reset: Reset };

/** Device page: local accounts and their password resets. */
export function DevicePasswordReset({ deviceId, platform, canReset, canResetFactors }: { deviceId: string; platform: string; canReset: boolean; canResetFactors: boolean }) {
  const [d, err, reload] = useLoad<Data>(`/devices/${deviceId}/password-resets`);
  const [doing, setDoing] = useState<Doing | null>(null);
  const [reason, setReason] = useState("");
  const [factors, setFactors] = useState(false);
  const [shown, setShown] = useState<{ account: string; password: string } | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const android = platform === "android";
  const url = `/devices/${deviceId}/password-resets`;

  if (err || !d) return err ? <Note tone="bad">{err}</Note> : null;
  if (android && !d.supported)
    return (
      <Section title={t("Passcode reset")} icon={KeyRound}>
        <Empty icon={KeyRound}>{t("This phone's passcode can't be reset from here.")}</Empty>
      </Section>
    );

  const start = (x: Doing) => {
    setDoing(x);
    setReason("");
    setFactors(false);
    setShown(null);
    setMsg(null);
  };
  const send = async (body: Record<string, unknown>) => {
    const r = await api.post<{ reset: Reset; password?: string | null }>(url, body);
    setDoing(null);
    if (r.password) setShown({ account: r.reset.account ?? "", password: r.password });
    else if (r.reset.status === "awaiting_approval") setMsg(t("Asked. A second admin approves it on this page; then you send it here."));
    else setMsg(t("Sent. The phone removes its passcode at its next contact."));
    reload();
  };
  const ask = async (a: Account) => {
    try {
      await send({ account: a.name, reason, reset_factors: factors });
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const deny = async (r: Reset) => {
    try {
      await api.post(`${url}/${r.id}/deny`, {});
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };

  const form = () => {
    if (!doing) return null;
    if (doing.what !== "reset") {
      const r = doing.reset;
      const approve = doing.what === "approve";
      return (
        <Confirm
          action={approve ? t("Approve") : t("Reset password")}
          onCancel={() => setDoing(null)}
          onConfirm={async (second_factor) => {
            if (approve) {
              await api.post(`${url}/${r.id}/approve`, { second_factor });
              setDoing(null);
              reload();
            } else await send({ request_id: r.id, second_factor });
          }}
        >
          <p>{approve ? t("{who} asks to reset the administrator account {account}: {reason}", { who: r.requested_by, account: r.account ?? "", reason: r.reason }) : t("Send the approved reset of {account}. The temporary password is shown once.", { account: r.account ?? "" })}</p>
        </Confirm>
      );
    }
    const a = doing.account;
    const fields = (
      <>
        <p>
          {a
            ? t("{account} gets a temporary password that you read out to the person. They must choose their own at the next sign-in on this device. Check that you are speaking to the right person first.", { account: a.name })
            : t("The phone's passcode is removed and the person sets a new one. Until then anyone holding the phone can open it.")}
        </p>
        {a && <p>{t("Passwords saved in Windows and files encrypted with the old password can't be opened after a reset; on Linux the login keyring keeps the old password.")}</p>}
        {a?.source === "mydm" && <p>{t("This changes the password on this device only. The person's MyDM password stays; reset it under Device users.")}</p>}
        <input aria-label={t("Reason or ticket number")} placeholder={t("Reason or ticket number")} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} autoFocus />
        {a && canResetFactors && (
          <label className="check">
            <input type="checkbox" checked={factors} onChange={(e) => setFactors(e.target.checked)} /> {t("Also reset the person's sign-in factors and recovery codes")}
          </label>
        )}
      </>
    );
    if (a?.needs_approval) {
      return (
        <div className="note">
          {fields}
          <p>{t("This is an administrator account: a second admin has to approve the reset first.")}</p>
          <button disabled={reason.trim().length < 3} onClick={() => void ask(a)}>
            {t("Ask a second admin to approve")}
          </button>
          <button onClick={() => setDoing(null)}>{t("Cancel")}</button>
        </div>
      );
    }
    return (
      <Confirm action={a ? t("Reset password") : t("Remove passcode")} ready={reason.trim().length >= 3} onCancel={() => setDoing(null)} onConfirm={(second_factor) => send({ account: a?.name, reason, reset_factors: factors, second_factor })}>
        {fields}
      </Confirm>
    );
  };

  return (
    <Section
      title={android ? t("Passcode reset") : t("Local accounts")}
      icon={KeyRound}
      actions={
        android &&
        canReset && (
          <button className="danger" onClick={() => start({ what: "reset" })}>
            {t("Reset passcode")}
          </button>
        )
      }
    >
      <Msg msg={msg} />
      {shown && (
        <div className="note note-ok">
          <p>{tj("Temporary password of {account}: {password}", { account: <strong>{shown.account}</strong>, password: <strong className="mono">{shown.password}</strong> })}</p>
          <p>{t("It is shown only now and stored nowhere. It works once the device has received it (see below), and must be changed at the next sign-in.")}</p>
          <button onClick={() => setShown(null)}>{t("Done, hide it")}</button>
        </div>
      )}
      {form()}
      {!android && !d.supported && <p className="muted">{t("This device's agent hasn't reported its accounts yet. Agents of this release and later do; until then, use the vault's administrator password.")}</p>}
      {!android && d.supported && (
        <>
          {d.accounts.length === 0 && <Empty icon={KeyRound}>{t("No local accounts of people on this device.")}</Empty>}
          {d.accounts.length > 0 && (
            <table>
              <thead>
                <tr>
                  <th>{t("Account")}</th>
                  <th>{t("Type")}</th>
                  <th>{t("Password")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {d.accounts.map((a) => (
                  <tr key={a.name}>
                    <td>
                      <span className="mono">{a.name}</span>
                      {a.full_name && <div className="muted small-text">{a.full_name}</div>}
                    </td>
                    <td>
                      {a.admin ? t("Administrator") : t("Standard user")}
                      {a.source === "mydm" && <div className="muted small-text">{t("made by MyDM sign-in")}</div>}
                    </td>
                    <td>{a.refusal ? refusalText(a.refusal) : a.must_change ? t("Must be changed at the next sign-in") : "—"}</td>
                    <td>
                      {canReset && !a.refusal && (
                        <button onClick={() => start({ what: "reset", account: a })}>
                          <KeyRound aria-hidden="true" />
                          {t("Reset password")}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <p className="muted">
            {d.directory_accounts.length > 0
              ? t("Directory accounts ({accounts}) have their password at the identity provider: reset it there.", { accounts: d.directory_accounts.join(", ") })
              : t("Domain, Entra ID and other directory accounts have their password at the identity provider: reset it there.")}
          </p>
        </>
      )}
      {d.resets.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("When")}</th>
              {!android && <th>{t("Account")}</th>}
              <th>{t("State")}</th>
              <th>{t("Requested by")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {d.resets.map((r) => (
              <tr key={r.id}>
                <td>{fmtDateTime(r.requested_at)}</td>
                {!android && <td className="mono">{r.account}</td>}
                <td>
                  <Status value={TONE[r.status] ?? r.status} label={android && r.status === "set" ? t("Passcode removed") : resetState(r.status)} />
                  {r.status === "failed" && r.detail && <div className="muted small-text">{r.detail}</div>}
                </td>
                <td>
                  {r.requested_by}
                  <div className="muted small-text">{r.reason}</div>
                  {r.decided_by && <div className="muted small-text">{t("Decided by {who}", { who: r.decided_by })}</div>}
                </td>
                <td>
                  {canReset && r.status === "awaiting_approval" && (
                    <>
                      <button onClick={() => start({ what: "approve", reset: r })}>{t("Approve")}</button> <button onClick={() => void deny(r)}>{t("Deny")}</button>
                    </>
                  )}
                  {canReset && r.status === "approved" && <button onClick={() => start({ what: "send", reset: r })}>{t("Send now")}</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}
