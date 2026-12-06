// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Backups on the Settings page, under the backup settings (docs/design/backup-upgrade-and-rollback.md;
// mdm-api/src/backups.rs: GET /api/v1/backups, POST /api/v1/backups/run): whether backups are set
// up, a warning when they are off, failed or overdue, the recent runs and Run now.

import { useEffect, useState } from "react";
import { Archive, Play, RefreshCw } from "lucide-react";
import { api } from "./api";
import { formatBytes } from "./readable";
import { Empty, Note, Section, Status } from "./ui";
import { fmtDateTime, t } from "./i18n";

export interface BackupRun {
  backup_id: string;
  actor: string;
  started_at: string;
  finished_at?: string | null;
  status: string;
  size_bytes?: number | null;
  verified_at?: string | null;
  detail?: { error?: string; verify_error?: string | null; base?: boolean; wal_files?: number } | null;
}

export interface BackupState {
  configured: boolean;
  problem?: string | null;
  target?: string | null;
  kids?: string[] | null;
  wal_archive?: string | null;
  items: BackupRun[];
}

/** Hours after the last good backup before the panel warns (a nightly run plus slack). */
const OVERDUE_HOURS = 36;

/** What the admin should be warned about, or null when backups look healthy. */
export function backupWarning(s: BackupState, now = Date.now()): string | null {
  if (!s.configured) return t("Backups are off: set MDM_BACKUP_RECIPIENTS (and MDM_BACKUP_DIR) on the server to turn them on.");
  const last = s.items.find((r) => r.status !== "running" && r.status !== "skipped");
  if (last?.status === "failed") return t("The last backup failed: {error}", { error: last.detail?.error ?? "" });
  if (last?.status === "unverified") return t("The last backup could not be restored into a scratch database: {error}", { error: last.detail?.verify_error ?? "" });
  const good = s.items.find((r) => r.status === "done");
  if (!good) return t("No backup has been taken yet.");
  if (now - new Date(good.finished_at ?? good.started_at).getTime() > OVERDUE_HOURS * 3600_000)
    return t("The last good backup is more than {hours} hours old.", { hours: OVERDUE_HOURS });
  return null;
}

function statusLabel(s: string): string {
  switch (s) {
    case "done":
      return t("Done");
    case "running":
      return t("Running");
    case "failed":
      return t("Failed");
    case "unverified":
      return t("Not restorable");
    case "skipped":
      return t("Skipped");
    default:
      return s;
  }
}

export function BackupsPanel({ canRun }: { canRun: boolean }) {
  const [state, setState] = useState<BackupState | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const load = () =>
    api
      .get<BackupState>("/backups")
      .then(setState)
      .catch((x) => setMsg({ ok: false, text: (x as Error).message }));
  useEffect(() => {
    load();
  }, []);
  const runNow = async () => {
    setBusy(true);
    setMsg(null);
    try {
      await api.post("/backups/run", {});
      setMsg({ ok: true, text: t("Backup started. It runs in the background; refresh to see it finish.") });
      setTimeout(load, 1500);
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  const warning = state && backupWarning(state);
  return (
    <Section
      title={t("Backups")}
      icon={Archive}
      actions={
        <>
          <button className="secondary" onClick={load}>
            <RefreshCw size={14} /> {t("Refresh")}
          </button>
          {canRun && state?.configured && (
            <button disabled={busy} onClick={runNow}>
              <Play size={16} aria-hidden="true" /> {t("Run now")}
            </button>
          )}
        </>
      }
    >
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
      {warning && <Note tone="bad">{warning}</Note>}
      {state?.configured && (
        <p className="hint">
          {t("Encrypted to {kids}, written to {target}.", { kids: (state.kids ?? []).join(", "), target: state.target ?? "" })}{" "}
          {state.wal_archive ? t("WAL archiving is on: restores can go to any minute since the last base backup.") : t("WAL archiving is off: restores go back to a nightly copy.")}
        </p>
      )}
      {state === null ? (
        <p className="muted">{t("Loading…")}</p>
      ) : state.items.length === 0 ? (
        <Empty icon={Archive}>{t("No backups yet.")}</Empty>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Backup")}</th>
              <th>{t("Status")}</th>
              <th>{t("Size")}</th>
              <th>{t("Restore checked")}</th>
              <th>{t("Started by")}</th>
            </tr>
          </thead>
          <tbody>
            {state.items.slice(0, 30).map((r) => (
              <tr key={`${r.backup_id}-${r.started_at}`}>
                <td>
                  {fmtDateTime(r.started_at)}
                  {r.detail?.base ? ` · ${t("base backup")}` : ""}
                </td>
                <td>
                  <Status value={r.status === "done" ? "done" : r.status === "running" || r.status === "skipped" ? "pending" : "failed"} label={statusLabel(r.status)} />
                </td>
                <td>{r.size_bytes != null ? formatBytes(r.size_bytes) : "—"}</td>
                <td>{fmtDateTime(r.verified_at)}</td>
                <td className="mono">{r.actor}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}
