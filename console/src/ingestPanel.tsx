// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Device reports waiting to be applied, under Server sizing on the Settings page
// (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: ingest
// queue"; mdm-api/src/ingest.rs): how many wait and since when, and the ones that could not be
// applied, with Retry.

import { useEffect, useState } from "react";
import { Inbox, RefreshCw, RotateCcw } from "lucide-react";
import { api } from "./api";
import { InnerLink, Note, Section } from "./ui";
import { fmtDateTime, fmtNumber, t, tn } from "./i18n";

export interface IngestFailed {
  id: number;
  device_id: string;
  hostname?: string | null;
  serial?: string | null;
  kind: string;
  received_at: string;
  failed_at: string;
  error?: string | null;
}

export interface IngestState {
  max_waiting: number;
  waiting: number;
  oldest?: string | null;
  retrying: number;
  failed: number;
  failed_items: IngestFailed[];
}

/** Minutes the oldest report may wait before the panel warns. */
const SLOW_MINUTES = 10;

/** What the admin should be warned about, or null when the queue keeps up. */
export function ingestWarning(s: IngestState, now = Date.now()): string | null {
  if (s.max_waiting > 0 && s.waiting >= s.max_waiting) return t("The queue is full: devices are told to come back later.");
  // Entries waiting for another try keep their arrival time, so they alone are no sign of a slow server.
  if (s.waiting > s.retrying && s.oldest && now - new Date(s.oldest).getTime() > SLOW_MINUTES * 60_000)
    return t("The server is behind: the oldest report has waited since {when}.", { when: fmtDateTime(s.oldest) });
  return null;
}

export function ingestKind(kind: string): string {
  switch (kind) {
    case "inventory":
      return t("Inventory");
    case "report":
      return t("Report");
    case "compliance_results":
      return t("Compliance results");
    case "acks":
      return t("Command results");
    default:
      return kind;
  }
}

export function IngestPanel({ canEdit }: { canEdit: boolean }) {
  const [state, setState] = useState<IngestState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = () =>
    api
      .get<IngestState>("/ingest")
      .then((s) => {
        setState(s);
        setError(null);
      })
      .catch((x) => setError((x as Error).message));
  useEffect(() => {
    load();
  }, []);
  const retry = async (id: number) => {
    try {
      await api.post(`/ingest/${id}/retry`, {});
      load();
    } catch (x) {
      setError((x as Error).message);
    }
  };
  const warning = state && ingestWarning(state);
  return (
    <Section
      title={t("Device reports waiting")}
      icon={Inbox}
      actions={
        <button className="secondary" onClick={load}>
          <RefreshCw size={14} /> {t("Refresh")}
        </button>
      }
    >
      <p className="hint">{t("While many devices report at once, their reports are kept here and applied in the order they arrived.")}</p>
      {error && <Note tone="bad">{error}</Note>}
      {warning && <Note tone="bad">{warning}</Note>}
      {state === null ? (
        !error && <p className="muted">{t("Loading…")}</p>
      ) : (
        <>
          <p>
            {state.waiting === 0
              ? t("No reports are waiting.")
              : tn(state.waiting, "{n} report is waiting, the oldest since {when}.", "{n} reports are waiting, the oldest since {when}.", { n: fmtNumber(state.waiting), when: fmtDateTime(state.oldest) })}
            {state.retrying > 0 && ` ${tn(state.retrying, "{n} of them had an error and is tried again.", "{n} of them had an error and are tried again.", { n: fmtNumber(state.retrying) })}`}
          </p>
          {state.max_waiting === 0 && <p className="hint">{t("The queue is off: devices that come while the server is busy are told to come back later.")}</p>}
          {state.failed > 0 && (
            <>
              <h3>{t("Reports that could not be applied")}</h3>
              <p className="hint">{t("They are deleted after 7 days. The device's next report replaces what is missing here.")}</p>
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>{t("Device")}</th>
                      <th>{t("Report")}</th>
                      <th>{t("Arrived")}</th>
                      <th>{t("Error")}</th>
                      {canEdit && <th />}
                    </tr>
                  </thead>
                  <tbody>
                    {state.failed_items.map((f) => (
                      <tr key={f.id}>
                        <td>
                          <InnerLink href={`#/device/${f.device_id}`}>{f.hostname || f.serial || f.device_id}</InnerLink>
                        </td>
                        <td>{ingestKind(f.kind)}</td>
                        <td>{fmtDateTime(f.received_at)}</td>
                        <td>{f.error ?? "—"}</td>
                        {canEdit && (
                          <td>
                            <button className="secondary" onClick={() => retry(f.id)}>
                              <RotateCcw size={14} aria-hidden="true" /> {t("Retry")}
                            </button>
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </>
      )}
    </Section>
  );
}
