// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Devices > Removal requests: people ask on their device to take it out of management (only where a
// policy has the setting "Removal requests"). Approving queues the same signed unenroll command as
// the device page's Unenroll. docs/design/removal-requests.md.
import { useState } from "react";
import { Check, Inbox, Undo2, X } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, useServerPage, type Flash } from "./pages";
import { Empty, Note, Section, Status } from "./ui";
import { fmtDateTime, t } from "./i18n";
import { unenrollParams, type SettingsChoice } from "./unenroll";
import { useKeptFlag } from "./place";

export type RemovalRequest = {
  id: string;
  device_id: string;
  hostname?: string | null;
  platform: string;
  management_mode?: string | null;
  owner?: string | null;
  user_name?: string | null;
  reason?: string | null;
  state: string;
  automatic: boolean;
  note?: string | null;
  requested_at: string;
  decided_at?: string | null;
  decided_by?: string | null;
};

type Page = { items: RemovalRequest[]; total: number };

/** A state in plain words; one this console doesn't know is shown as it is. */
export function stateLabel(state: string): string {
  switch (state) {
    case "pending":
      return t("pending");
    case "withdrawn":
      return t("withdrawn");
    case "declined":
      return t("declined");
    case "approved":
      return t("approved, waiting for the device");
    case "cancelled":
      return t("cancelled");
    case "completed":
      return t("device left");
    case "failed":
      return t("failed");
    case "closed":
      return t("closed");
    default:
      return state;
  }
}

/** The status colour of a state (`Status` values). */
export function stateTone(state: string): string {
  if (state === "completed") return "done";
  if (state === "failed" || state === "declined") return "failed";
  return state === "pending" || state === "approved" ? "pending" : "expired";
}

/** The approve call's body: the unenroll options that differ from the defaults, and the note. */
export function approvalBody(platform: string, settings: SettingsChoice, removeAgent: boolean, note: string): Record<string, unknown> {
  const desktop = platform === "windows" || platform === "linux";
  const body = unenrollParams(desktop ? settings : "remove", removeAgent, desktop);
  const n = note.trim();
  return n ? { ...body, note: n } : body;
}

/** Approve, decline or cancel one request. */
function Decide({ r, done }: { r: RemovalRequest; done: (m: Flash) => void }) {
  const [note, setNote] = useState("");
  const [settings, setSettings] = useState<SettingsChoice>("remove");
  const [removeAgent, setRemoveAgent] = useState(true);
  const [busy, setBusy] = useState(false);
  const desktop = r.platform === "windows" || r.platform === "linux";
  const name = r.hostname ?? r.device_id.slice(0, 8);

  const send = async (what: "approve" | "decline" | "cancel", body: Record<string, unknown>, said: string) => {
    setBusy(true);
    try {
      await api.post(`/removal-requests/${r.id}/${what}`, body);
      done(said);
    } catch (e) {
      done(fail(e));
    } finally {
      setBusy(false);
    }
  };

  if (r.state === "approved") {
    return (
      <button className="secondary" disabled={busy} onClick={() => send("cancel", {}, t("Approval for {name} taken back; the device stays managed.", { name }))}>
        <Undo2 size={16} aria-hidden="true" /> {t("Take approval back")}
      </button>
    );
  }
  if (r.state !== "pending") return null;
  return (
    <div className="stack">
      {desktop && (
        <>
          <label>
            {t("Security settings applied by the MDM")}
            <select value={settings} onChange={(e) => setSettings(e.target.value as SettingsChoice)}>
              <option value="remove">{t("Remove them")}</option>
              <option value="keep">{t("Keep the security hardening on the device")}</option>
            </select>
          </label>
          <label>
            <input type="checkbox" checked={removeAgent} onChange={(e) => setRemoveAgent(e.target.checked)} /> {t("Also remove the agent")}
          </label>
        </>
      )}
      <input value={note} onChange={(e) => setNote(e.target.value)} placeholder={t("Note for the user (optional)")} aria-label={t("Note for the user (optional)")} maxLength={500} />
      <div className="row">
        <button
          className="danger"
          disabled={busy}
          onClick={() =>
            window.confirm(t("Take {name} out of management? It leaves at its next sync, after a notice to the person.", { name })) &&
            send("approve", approvalBody(r.platform, settings, removeAgent, note), t("Approved: {name} leaves management at its next sync.", { name }))
          }
        >
          <Check size={16} aria-hidden="true" /> {t("Approve")}
        </button>
        <button className="secondary" disabled={busy} onClick={() => send("decline", note.trim() ? { note: note.trim() } : {}, t("Declined the request for {name}.", { name }))}>
          <X size={16} aria-hidden="true" /> {t("Decline")}
        </button>
      </div>
    </div>
  );
}

function What({ r }: { r: RemovalRequest }) {
  return (
    <>
      <Status value={stateTone(r.state)} label={stateLabel(r.state)} />
      {r.decided_at && (
        <div className="muted small-text">
          {r.automatic ? t("by policy") : r.decided_by} · {fmtDateTime(r.decided_at)}
        </div>
      )}
      {r.note && <div className="muted small-text">{r.note}</div>}
    </>
  );
}

/** Devices > Removal requests. */
export function RemovalRequestsPage({ go, canDecide }: { go: (r: string) => void; canDecide: boolean }) {
  const [finished, setFinished] = useKeptFlag("removalRequests.finished");
  const { rows, err, reload, pager } = useServerPage<RemovalRequest>(`/removal-requests${finished ? "" : "?state=pending"}`, "removalRequests");
  const [msg, setMsg] = useState<Flash>(null);
  return (
    <Section
      title={t("Removal requests")}
      icon={Inbox}
      actions={
        <label className="inline">
          <input type="checkbox" checked={finished} onChange={(e) => setFinished(e.target.checked)} /> {t("Show decided requests")}
        </label>
      }
    >
      <p className="hint">{t("People ask on their device to take it out of management, where a policy has the setting Removal requests. Approving sends the same signed command as Unenroll on the device page; the person sees a notice first.")}</p>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {rows && rows.length === 0 && <Empty icon={Inbox}>{t("No requests waiting.")}</Empty>}
      {rows && rows.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Device")}</th>
              <th>{t("Reason")}</th>
              <th>{t("State")}</th>
              {canDecide && <th></th>}
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td>
                  <a href={`#/device/${r.device_id}`} onClick={(e) => (e.preventDefault(), go(`device/${r.device_id}`))}>
                    {r.hostname ?? r.device_id.slice(0, 8)}
                  </a>
                  {r.owner && <div className="muted small-text">{t("Owner: {name}", { name: r.owner })}</div>}
                  {r.user_name && <div className="muted small-text">{t("Asked by {name}", { name: r.user_name })}</div>}
                  <div className="muted small-text">{fmtDateTime(r.requested_at)}</div>
                </td>
                <td style={{ whiteSpace: "pre-wrap" }}>{r.reason ?? <span className="muted">—</span>}</td>
                <td>
                  <What r={r} />
                </td>
                {canDecide && (
                  <td>
                    <Decide r={r} done={(m) => (setMsg(m), reload())} />
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {pager}
    </Section>
  );
}

/** At the top of a device's page while a request is open. */
export function DeviceRemovalRequest({ deviceId, canDecide, onChange }: { deviceId: string; canDecide: boolean; onChange: () => void }) {
  const [page, , reload] = useLoad<Page>(`/removal-requests?device_id=${deviceId}&limit=1`, [deviceId]);
  const [msg, setMsg] = useState<Flash>(null);
  const r = page?.items[0];
  const open = r && (r.state === "pending" || r.state === "approved");
  if (!open && !msg) return null;
  return (
    <Section title={t("Removal request")} icon={Inbox}>
      <Msg msg={msg} />
      {open && (
        <>
          <p style={{ whiteSpace: "pre-wrap" }}>{r.reason}</p>
          <p className="muted small-text">
            {r.user_name && <>{t("Asked by {name}", { name: r.user_name })} · </>}
            {fmtDateTime(r.requested_at)}
          </p>
          <What r={r} />
          {canDecide && <Decide r={r} done={(m) => (setMsg(m), reload(), onChange())} />}
        </>
      )}
    </Section>
  );
}
