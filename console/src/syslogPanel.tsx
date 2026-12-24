// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Log forwarding on the Settings page, under its settings (docs/design/syslog-and-siem-forwarding.md;
// mdm-api/src/syslog.rs: GET /api/v1/syslog, POST /api/v1/syslog/test and /resend): whether the audit
// log reaches the log server, a test message, and sending older entries.

import { useEffect, useState } from "react";
import { RefreshCw, Send } from "lucide-react";
import { api } from "./api";
import { Note, Section, Status } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";

export interface Forwarding {
  enabled: boolean;
  started_at?: string | null;
  sent_total: number;
  last_sent_at?: string | null;
  waiting: number;
  last_error?: string | null;
  error_since?: string | null;
}

/** Forwarding in one status: its value for the pill's color (ui.tsx TONES) and its words. */
export function forwardingState(f: Forwarding): { value: string; text: string } {
  if (!f.enabled) return { value: "exempt", text: t("Off") };
  if (f.last_error) return { value: "failed", text: t("Not reaching the log server") };
  if (!f.started_at) return { value: "pending", text: t("Starting") };
  return { value: "active", text: t("Sending") };
}

/** What to warn about with this connection, or null. */
export function transportWarning(transport: unknown): string | null {
  if (transport === "tcp") return t("Without TLS, anyone on the network path can read the audit log on its way.");
  if (transport === "udp") return t("With UDP, anyone on the network path can read the audit log on its way, and lost entries go unnoticed.");
  return null;
}

export function SyslogPanel({ canSend, address, transport }: { canSend: boolean; address: unknown; transport: unknown }) {
  const [f, setF] = useState<Forwarding | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [since, setSince] = useState("");
  const load = () =>
    api
      .get<Forwarding>("/syslog")
      .then(setF)
      .catch((x) => setMsg({ ok: false, text: (x as Error).message }));
  useEffect(() => {
    load();
  }, [address, transport]);
  const run = async (work: () => Promise<{ ok: boolean; text: string }>) => {
    setBusy(true);
    setMsg(null);
    try {
      setMsg(await work());
      await load();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  const test = () =>
    run(async () => {
      const r = await api.post<{ ok: boolean; error?: string | null; confirmed: boolean }>("/syslog/test", {});
      if (!r.ok) return { ok: false, text: t("The test message could not be sent: {error}", { error: r.error ?? "" }) };
      return { ok: true, text: r.confirmed ? t("The log server took the test message.") : t("The test message was sent. UDP doesn't tell whether it arrived: look for it on the log server.") };
    });
  const resend = () =>
    run(async () => {
      const r = await api.post<{ entries: number }>("/syslog/resend", { since: new Date(since).toISOString() });
      return { ok: true, text: tn(r.entries, "{n} entry is being sent.", "{n} entries are being sent.") };
    });
  const state = f && forwardingState(f);
  const warning = transportWarning(transport);
  return (
    <Section
      title={t("Forwarding")}
      icon={Send}
      actions={
        <>
          <button className="secondary" onClick={load}>
            <RefreshCw size={14} aria-hidden="true" /> {t("Refresh")}
          </button>
          {canSend && (
            <button disabled={busy || !address} onClick={test}>
              <Send size={16} aria-hidden="true" /> {t("Send a test message")}
            </button>
          )}
        </>
      }
    >
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
      {warning && !!address && <Note tone="info">{warning}</Note>}
      {!f || !state ? (
        <p className="muted">{t("Loading…")}</p>
      ) : (
        <>
          {f.last_error && (
            <Note tone="bad">
              {f.last_error}
              {f.error_since && ` (${t("since {time}", { time: fmtDateTime(f.error_since) })})`}
            </Note>
          )}
          <dl className="kv">
            <dt>{t("State")}</dt>
            <dd>
              <Status value={state.value} label={state.text} />
            </dd>
            {f.enabled && (
              <>
                <dt>{t("Entries waiting")}</dt>
                <dd>{f.waiting}</dd>
              </>
            )}
            <dt>{t("Entries sent")}</dt>
            <dd>{f.sent_total}</dd>
            {f.last_sent_at && (
              <>
                <dt>{t("Last sent")}</dt>
                <dd>{fmtDateTime(f.last_sent_at)}</dd>
              </>
            )}
          </dl>
          {canSend && f.enabled && (
            <div className="row">
              <label>
                {t("Send entries again from")}
                <input type="datetime-local" value={since} onChange={(e) => setSince(e.target.value)} />
              </label>
              <button className="secondary" disabled={busy || !since} onClick={resend}>
                {t("Send older entries")}
              </button>
            </div>
          )}
        </>
      )}
    </Section>
  );
}
