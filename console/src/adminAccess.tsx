// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Temporary admin rights (PLAN.md "Temporary admin rights"; docs/contracts/v1.md §18): the queue of
// users' requests with approve, deny and revoke, and on a Windows or Linux device page its requests
// and a form to grant rights to an account directly. The device decides when rights start and end;
// these actions send it signed commands, and the status follows what it reports.

import { useState, type FormEvent } from "react";
import { ShieldCheck, ShieldPlus } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, Empty, Note, Section, Status } from "./ui";
import { fmtDateTime, t, tj, tn } from "./i18n";
import { usePaged } from "./readable";
import { DeviceAccountPicker } from "./knownPicker";

export interface AdminRequestRow {
  id: string;
  device_id: string;
  hostname?: string;
  account_id?: string;
  account_name: string;
  minutes: number;
  reason?: string;
  requested_at: string;
  request_expires_at?: string;
  status: string;
  approval?: string;
  requested_by: string;
  decided_by?: string;
  decided_at?: string;
  decision_note?: string;
  approved_minutes?: number;
  granted_at?: string;
  expires_at?: string;
  removed_at?: string;
  removed_reason?: string;
  detail?: string;
  revoke_command_id?: string;
  /** Linux: a command queued with the request, run once as root on approval; Windows: a program
   * the user's tray opens with the Windows prompt on approval. */
  command?: QueuedCommand;
  /** The approval must name this for the command to run. */
  command_digest?: string;
  /** Windows: programs the agent started from the administrator prompt during the grant. */
  launches?: Launch[];
  /** Two-admin approval: the first approval while the request waits for a second admin. */
  first_approved_by?: string;
  first_minutes?: number;
}

/** A program started from the Windows administrator prompt's Ask IT tile during a grant. */
export interface Launch {
  id: string;
  argv: string[];
  program_sha256?: string;
  state: string;
  started_at?: string;
  detail?: string;
}

const DURATIONS = [15, 30, 60, 120, 240, 480, 1440];

export function minutesLabel(m: number): string {
  if (m < 60) return tn(m, "{n} minute", "{n} minutes");
  const h = Math.floor(m / 60);
  const r = m % 60;
  if (r) return t("{h} h {m} min", { h, m: r });
  return tn(h, "{n} hour", "{n} hours");
}

function when(v?: string) {
  return fmtDateTime(v);
}

const REMOVED: Record<string, string> = {
  expired: t("time ran out"),
  revoked: t("revoked by an admin"),
  ended: t("given back by the user"),
  policy: t("setting removed from the policy"),
  unenroll: t("device unenrolled"),
};

/** What happened, in one line, for the status column. */
export function outcome(r: AdminRequestRow): string {
  switch (r.status) {
    case "pending":
      if (r.first_approved_by)
        return t("Approved for {duration} by {first}; waiting for a second admin", { duration: minutesLabel(r.first_minutes ?? r.minutes), first: r.first_approved_by });
      return r.request_expires_at
        ? t("Asked for {duration}; expires {when}", { duration: minutesLabel(r.minutes), when: when(r.request_expires_at) })
        : t("Asked for {duration}", { duration: minutesLabel(r.minutes) });
    case "approved":
      return t("Approved for {duration} by {decided_by}; waiting for the device", { duration: minutesLabel(r.approved_minutes ?? r.minutes), decided_by: r.decided_by });
    case "granted":
      {
      const until = when(r.expires_at);
      const s = r.approval === "auto" ? t("Granted at once by the policy; until {until}", { until }) : t("Approved by {decided_by}; until {until}", { decided_by: r.decided_by, until });
      return r.revoke_command_id ? t("{status} (revoke sent)", { status: s }) : s;
    }
    case "removed":
      return t("Ended {when}: {why}", { when: when(r.removed_at), why: REMOVED[r.removed_reason ?? ""] ?? r.removed_reason ?? "" });
    case "denied":
      return r.decision_note
        ? t("Denied by {decided_by}: “{note}”", { decided_by: r.decided_by, note: r.decision_note })
        : t("Denied by {decided_by}", { decided_by: r.decided_by });
    case "failed":
      return t("Not granted: {why}", { why: r.detail ?? t("the device couldn't") });
    case "cancelled":
      return t("Withdrawn");
    case "expired":
      return t("Nobody answered before the request expired");
    default:
      return r.status;
  }
}

export interface QueuedCommand {
  argv: string[];
  cwd?: string;
  program_sha256?: string;
  state: string;
  exit_code?: number;
  output_tail?: string;
  detail?: string;
  launch?: boolean;
  /** "uac_prompt": asked from the Windows administrator prompt; the agent starts it as the user. */
  via?: string;
}

/** What the approver approves along with the rights. */
function commandHeading(c: QueuedCommand): string {
  if (c.via === "uac_prompt") return t("Asked from the Windows administrator prompt. MyDM starts this program as the user, with admin rights, when approved:");
  return c.launch ? t("Opens with the Windows administrator prompt when approved:") : t("Runs as root when approved:");
}

/** The command as a shell would show it. */
export function commandLine(argv: string[]): string {
  return argv.map((a) => (/^[A-Za-z0-9_./=:,+@%\\-]+$/.test(a) ? a : `'${a.replace(/'/g, "'\\''")}'`)).join(" ");
}

/** What the approver approves along with the rights, and how it went. */
function CommandInfo({ c }: { c: QueuedCommand }) {
  return (
    <div className="small-text">
      <div>
        <strong>{commandHeading(c)}</strong>
      </div>
      <code>{commandLine(c.argv)}</code> {/* i18n-ignore */}
      {c.cwd && <div className="muted">{t("in {dir}", { dir: c.cwd })}</div>}
      {c.program_sha256 && <div className="muted mono">SHA-256 {c.program_sha256.slice(0, 16)}…</div>}
      <div>
        <Status value={c.state === "done" ? "done" : c.state === "queued" || c.state === "running" ? "pending" : "failed"} label={c.state} />
        {c.exit_code !== undefined && c.exit_code !== null && <span className="muted"> {t("exit {code}", { code: c.exit_code })}</span>}
      </div>
      {c.output_tail && <pre className="small-text">{c.output_tail.split("\n").slice(-8).join("\n")}</pre>}
      {c.detail && <div className="muted">{c.detail}</div>}
    </div>
  );
}

function Decide({ r, onDone }: { r: AdminRequestRow; onDone: (m: Flash) => void }) {
  const [minutes, setMinutes] = useState(r.minutes);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const act = async (what: "approve" | "deny") => {
    setBusy(true);
    try {
      const after = await api.post<AdminRequestRow>(
        `/admin-access/${r.id}/${what}`,
        what === "approve" ? { minutes, note: note || undefined, command_digest: r.command_digest } : { note: note || undefined },
      );
      // Two-admin approval: the first approval keeps the request waiting.
      if (what === "approve" && after?.status === "pending") {
        onDone(t("Your approval is recorded. A second admin must approve before {account_name} gets admin rights.", { account_name: r.account_name }));
        return;
      }
      onDone(what === "approve" ? t("Approved: {account_name} gets admin rights for {v2}.", { account_name: r.account_name, v2: minutesLabel(minutes) }) : t("Denied {account_name}'s request.", { account_name: r.account_name }));
    } catch (e) {
      onDone(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const choices = Array.from(new Set([...DURATIONS, r.minutes])).sort((a, b) => a - b);
  return (
    <div className="row">
      <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} aria-label={t("How long")}>
        {choices.map((m) => (
          <option key={m} value={m}>
            {minutesLabel(m)}
            {m === r.minutes ? " (asked)" : ""}
          </option>
        ))}
      </select>
      <input placeholder={t("Note to the user (optional)")} value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
      <button disabled={busy} onClick={() => act("approve")}>
        {r.first_approved_by ? t("Give the second approval") : t("Approve")}
      </button>
      <button disabled={busy} onClick={() => act("deny")}>
        {t("Deny")}
      </button>
    </div>
  );
}

function RequestTable({ rows, showDevice, go, onChange }: { rows: AdminRequestRow[]; showDevice: boolean; go?: (r: string) => void; onChange: (m: Flash) => void }) {
  const revoke = async (r: AdminRequestRow) => {
    try {
      await api.post(`/admin-access/${r.id}/revoke`);
      onChange(t("Revoke sent: {account_name} loses admin rights as soon as the device gets it.", { account_name: r.account_name }));
    } catch (e) {
      onChange(fail(e));
    }
  };
  const paged = usePaged(rows, showDevice ? "adminRequests" : "deviceAdminRequests");
  return (
    <>
    <table>
      <thead>
        <tr>
          {showDevice && <th>{t("Device")}</th>}
          <th>{t("Account")}</th>
          <th>{t("Reason")}</th>
          <th>{t("Asked")}</th>
          <th>{t("State")}</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        {paged.page.map((r) => (
          <tr key={r.id}>
            {showDevice && (
              <td>
                {go ? (
                  <InnerLink href={`#/device/${r.device_id}`}>
                    {r.hostname ?? r.device_id.slice(0, 8)}
                  </InnerLink>
                ) : (
                  (r.hostname ?? r.device_id.slice(0, 8))
                )}
              </td>
            )}
            <td>
              <strong>{r.account_name}</strong>
              {r.requested_by.startsWith("device:") ? null : <div className="muted small-text">{t("granted from the console by {who}", { who: r.requested_by })}</div>}
            </td>
            <td>
              {r.reason ?? <span className="muted">—</span>}
              {r.command && <CommandInfo c={r.command} />}
              {(r.launches ?? []).length > 0 && (
                <div className="small-text">
                  <strong>{t("Started from the administrator prompt during the grant:")}</strong>
                  {(r.launches ?? []).map((l) => (
                    <div key={l.id}>
                      <code>{commandLine(l.argv)}</code> {/* i18n-ignore */}
                      <Status value={l.state === "done" ? "done" : l.state === "queued" || l.state === "running" ? "pending" : "failed"} label={l.state} />
                      {l.detail && <span className="muted"> {l.detail}</span>}
                    </div>
                  ))}
                </div>
              )}
            </td>
            <td className="small-text">{when(r.requested_at)}</td>
            <td>
              <Status value={r.status === "granted" ? "active" : r.status === "removed" ? "done" : r.status} label={r.status === "granted" ? t("Admin now") : undefined} />
              <div className="muted small-text">{outcome(r)}</div>
            </td>
            <td>
              {r.status === "pending" && <Decide r={r} onDone={onChange} />}
              {(r.status === "granted" || r.status === "approved") && !r.revoke_command_id && <button onClick={() => revoke(r)}>{t("Revoke now")}</button>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
    {paged.pager}
    </>
  );
}

/** The Admin rights page: every device's requests, pending ones first. */
export function AdminRights({ go }: { go: (r: string) => void }) {
  const [open, setOpen] = useState(true);
  const [rows, err, reload] = useLoad<AdminRequestRow[]>(`/admin-access?open=${open}&limit=200`, [open]);
  const [msg, setMsg] = useState<Flash>(null);
  const pending = rows?.filter((r) => r.status === "pending").length ?? 0;
  return (
    <Section
      title={pending ? t("Requests ({pending} waiting)", { pending }) : t("Requests")}
      icon={ShieldCheck}
      actions={
        <label className="inline">
          <input type="checkbox" checked={!open} onChange={(e) => setOpen(!e.target.checked)} /> {t("Show finished requests")}
        </label>
      }
    >
      <p className="hint">
        {tj("Users ask from the MyDM tray app or with {command}. Turn the feature on with the {setting} setting in a policy; accounts and groups listed there get rights without asking you. Rights end by themselves when the time is up, also offline.", {
          command: <code>mydm-agent admin request</code>, // i18n-ignore
          setting: <strong>{t("Temporary admin rights")}</strong>,
        })}
      </p>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {rows && rows.length === 0 && <Empty icon={ShieldCheck}>{open ? t("No open requests or grants.") : t("No requests yet.")}</Empty>}
      {rows && rows.length > 0 && (
        <RequestTable
          rows={rows}
          showDevice
          go={go}
          onChange={(m) => {
            setMsg(m);
            reload();
          }}
        />
      )}
    </Section>
  );
}

/** On a Windows or Linux device page: its requests, and granting rights to an account. */
export function DeviceAdminRights({ deviceId, platform }: { deviceId: string; platform: string }) {
  const [rows, err, reload] = useLoad<AdminRequestRow[]>(`/admin-access?device_id=${deviceId}&limit=20`);
  const [msg, setMsg] = useState<Flash>(null);
  const [account, setAccount] = useState("");
  const [minutes, setMinutes] = useState(60);
  const [reason, setReason] = useState("");
  const grant = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await api.post(`/devices/${deviceId}/admin-access`, { account: account.trim(), minutes, reason: reason || undefined });
      setMsg(t("Sent: {v1} gets admin rights for {v2} when the device receives it.", { v1: account.trim(), v2: minutesLabel(minutes) }));
      setAccount("");
      setReason("");
      reload();
    } catch (er) {
      setMsg(fail(er));
    }
  };
  return (
    <>
      <p className="hint">
        {tj("The device needs the {setting} setting in its policy.", { setting: <strong>{t("Temporary admin rights")}</strong> })}{" "}
        {platform === "windows"
          ? t("The account joins the local Administrators group and is taken out again when the time is up.")
          : t("The account gets a sudo rule and is taken out of it again when the time is up.")}
      </p>
      <form className="row" onSubmit={grant}>
        <DeviceAccountPicker deviceId={deviceId} label={t("Account")} placeholder={platform === "windows" ? t("Account, e.g. CONTOSO\\ann or AzureAD\\AnnLee") : t("User name")} value={account} onChange={setAccount} />
        <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} aria-label={t("How long")}>
          {DURATIONS.map((m) => (
            <option key={m} value={m}>
              {minutesLabel(m)}
            </option>
          ))}
        </select>
        <input placeholder={t("Reason (audit log)")} value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} />
        <button type="submit" disabled={!account.trim()}>
          <ShieldPlus size={16} aria-hidden="true" /> {t("Grant admin rights")}
        </button>
      </form>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {rows && rows.length > 0 && (
        <RequestTable
          rows={rows}
          showDevice={false}
          onChange={(m) => {
            setMsg(m);
            reload();
          }}
        />
      )}
    </>
  );
}
