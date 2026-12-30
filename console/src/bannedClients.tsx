// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Banned clients on the Settings page, under "Unrecognised traffic and bans" (PLAN.md, "Quiet
// answers to unrecognised traffic"; mdm-api/src/bans.rs: GET /api/v1/blocked-addresses,
// DELETE /api/v1/blocked-addresses/{address}).

import { useEffect, useState } from "react";
import { Ban, RefreshCw } from "lucide-react";
import { api } from "./api";
import { Empty, Note, Section } from "./ui";
import { fmtDateTime, t } from "./i18n";
import { Copyable } from "./copyField";

export interface BannedClient {
  address: string;
  strikes: number;
  reason: string;
  banned_until?: string | null;
  first_seen: string;
  last_strike_at: string;
  lifted_at?: string | null;
  lifted_by?: string | null;
  banned: boolean;
}

/** Plain-language reason for a ban. */
export function banReason(reason: string): string {
  switch (reason) {
    case "login":
      return t("Too many failed sign-ins");
    case "enroll":
      return t("Too many failed enrollments");
    case "probe":
      return t("Unrecognised requests");
    default:
      return reason;
  }
}

export function BannedClients({ canEdit }: { canEdit: boolean }) {
  const [rows, setRows] = useState<BannedClient[] | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const load = () =>
    api
      .get<{ items: BannedClient[] }>("/blocked-addresses")
      .then((r) => setRows(r.items))
      .catch((x) => setMsg({ ok: false, text: (x as Error).message }));
  useEffect(() => {
    load();
  }, []);
  const unban = async (address: string) => {
    if (!window.confirm(t("Unban {address}? Its strikes are forgotten too.", { address }))) return;
    setBusy(address);
    setMsg(null);
    try {
      await api.del(`/blocked-addresses/${encodeURIComponent(address)}`);
      setMsg({ ok: true, text: t("{address} can reach the server again.", { address }) });
      await load();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(null);
  };
  const banned = rows?.filter((r) => r.banned) ?? [];
  const past = rows?.filter((r) => !r.banned) ?? [];
  return (
    <Section
      title={t("Banned clients")}
      icon={Ban}
      actions={
        <button className="secondary" onClick={load}>
          <RefreshCw size={14} /> {t("Refresh")}
        </button>
      }
    >
      <p className="hint">{t("Addresses that went over a sign-in or enrollment limit or kept sending unrecognised requests. A banned address gets no answer from the server. IPv6 addresses are banned per /64 network.")}</p>
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
      {rows === null ? (
        <p className="muted">{t("Loading…")}</p>
      ) : !rows.length ? (
        <Empty icon={Ban}>{t("No address has been banned.")}</Empty>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Address")}</th>
              <th>{t("Reason")}</th>
              <th>{t("Bans")}</th>
              <th>{t("Banned until")}</th>
              <th>{t("Last strike")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {[...banned, ...past].map((r) => (
              <tr key={r.address}>
                <td>
                  <code>
                    <Copyable quiet="touch" value={r.address} what={t("Address")} />
                  </code>
                </td>
                <td>{banReason(r.reason)}</td>
                <td>{r.strikes}</td>
                <td>{r.banned && r.banned_until ? fmtDateTime(r.banned_until) : r.lifted_at ? t("unbanned by {who}", { who: r.lifted_by ?? "" }) : t("ended")}</td>
                <td>{fmtDateTime(r.last_strike_at)}</td>
                <td>
                  {canEdit && r.banned && (
                    <button className="secondary" disabled={busy === r.address} onClick={() => unban(r.address)}>
                      {t("Unban")}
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
