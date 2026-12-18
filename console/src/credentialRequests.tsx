// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Password views to approve (#/credential-requests): the four-eyes requests of the credential
// vault (MDM_VAULT_APPROVAL=required) waiting for a second admin, on devices in the caller's
// groups, from GET /api/v1/credential-requests: the same requests the home page counts. Each row
// opens the device's passwords section, where the second admin approves with their own code.
import { CircleCheck, KeyRound } from "lucide-react";
import { useLoad } from "./pages";
import { InnerLink, Empty, Note, Section } from "./ui";
import { fmtDateTime, t } from "./i18n";

export interface CredentialRequest {
  id: string;
  device_id: string;
  /** The device's name (older servers leave it out). */
  hostname?: string | null;
  account: string;
  reason: string;
  requested_by: string;
  requested_at: string;
  expires_at: string;
  status: string;
}

/** Only requests still waiting for a decision (the list also carries approved, unused ones). */
export function waitingRequests(rows: CredentialRequest[]): CredentialRequest[] {
  return rows.filter((r) => r.status === "pending");
}

export function CredentialRequestsPage() {
  const [rows, err] = useLoad<CredentialRequest[]>("/credential-requests?open=true");
  if (err) return <Note tone="bad">{err}</Note>;
  if (!rows) return <p className="muted">{t("Loading…")}</p>;
  const waiting = waitingRequests(rows);
  return (
    <Section title={t("Password views to approve")} icon={KeyRound}>
      <p className="hint">{t("Viewing a device's admin password needs a second admin. Open the device to approve or deny with your own code; nobody approves their own request.")}</p>
      {waiting.length === 0 ? (
        <Empty icon={CircleCheck}>{t("No password view is waiting.")}</Empty>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Device")}</th>
              <th>{t("Account")}</th>
              <th>{t("Asked by")}</th>
              <th>{t("Reason")}</th>
              <th>{t("Asked")}</th>
              <th>{t("Ends")}</th>
            </tr>
          </thead>
          <tbody>
            {waiting.map((r) => (
              <tr key={r.id}>
                <td>
                  <InnerLink href={`#/device/${r.device_id}/passwords`}>{r.hostname || t("Open device")}</InnerLink>
                </td>
                <td className="mono">{r.account}</td>
                <td>{r.requested_by}</td>
                <td>{r.reason}</td>
                <td>{fmtDateTime(r.requested_at)}</td>
                <td>{fmtDateTime(r.expires_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}
