// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Storage on the Settings page, under the storage budget settings
// (docs/design/storage-limits-and-logging-controls.md; mdm-api/src/storage.rs: GET /api/v1/storage,
// POST /api/v1/storage/check): the content volume, what the MDM holds against its budget, unused
// files, the database's largest tables, a warning when the budget is reached and Check now.

import { useEffect, useState } from "react";
import { HardDrive, Play, RefreshCw } from "lucide-react";
import { api } from "./api";
import { formatBytes } from "./readable";
import { Note, Section } from "./ui";
import { fmtDateTime, t } from "./i18n";

export interface StorageCheck {
  at: string;
  actor: string;
  mode: string;
  volume?: { total_bytes: number; free_bytes: number } | null;
  budget?: { limit_bytes: number; start_bytes: number; stop_bytes: number; min_free_bytes: number } | null;
  content_bytes: number;
  content_files: number;
  unused_bytes: number;
  unused_files: number;
  over: boolean;
  still_over: boolean;
  low_space: boolean;
  planned_files: number;
  planned_bytes: number;
  deleted_files: number;
  deleted_bytes: number;
  database?: { bytes: number; tables: { name: string; bytes: number }[] } | null;
}

/** What the admin should be warned about, worst first; empty when storage looks healthy. */
export function storageWarnings(c: StorageCheck): { tone: "bad" | "info"; text: string }[] {
  const out: { tone: "bad" | "info"; text: string }[] = [];
  if (!c.volume) {
    out.push({ tone: "info", text: t("The content volume could not be measured (no content store, or its disk is not visible to the server).") });
    return out;
  }
  if (c.low_space)
    out.push({ tone: "bad", text: t("Free space on the content volume is below the minimum of {min}.", { min: formatBytes(c.budget?.min_free_bytes ?? 0) }) });
  if (c.still_over)
    out.push({ tone: "bad", text: t("Files in use alone pass the storage budget. Nothing in use is deleted: raise the budget, add disk space or remove old app versions and updates.") });
  else if (c.over && c.mode === "report")
    out.push({ tone: "info", text: t("The storage budget is reached. Deleting {files} unused files ({size}) would bring it back under the stop mark; set the mode to delete unused files, or run the nightly cleanup with deletion on.", { files: c.planned_files, size: formatBytes(c.planned_bytes) }) });
  return out;
}

/** Share of the budget used, 0–100 (above 100 when over the limit). */
export function budgetPercent(c: StorageCheck): number | null {
  const limit = c.budget?.limit_bytes;
  if (!limit) return null;
  return Math.round((c.content_bytes / limit) * 100);
}

export function StoragePanel({ canRun }: { canRun: boolean }) {
  const [check, setCheck] = useState<StorageCheck | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const load = () =>
    api
      .get<StorageCheck>("/storage")
      .then(setCheck)
      .catch((x) => setMsg({ ok: false, text: (x as Error).message }));
  useEffect(() => {
    load();
  }, []);
  const checkNow = async () => {
    setBusy(true);
    setMsg(null);
    try {
      const c = await api.post<StorageCheck>("/storage/check", {});
      setCheck(c);
      if (c.deleted_files > 0) setMsg({ ok: true, text: t("Deleted {files} unused files ({size}).", { files: c.deleted_files, size: formatBytes(c.deleted_bytes) }) });
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  const pct = check && budgetPercent(check);
  const b = check?.budget;
  return (
    <Section
      title={t("Storage")}
      icon={HardDrive}
      actions={
        <>
          <button className="secondary" onClick={load}>
            <RefreshCw size={14} /> {t("Refresh")}
          </button>
          {canRun && (
            <button disabled={busy} onClick={checkNow}>
              <Play size={16} aria-hidden="true" /> {t("Check now")}
            </button>
          )}
        </>
      }
    >
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
      {check === null ? (
        <p className="muted">{t("Loading…")}</p>
      ) : (
        <>
          {storageWarnings(check).map((w) => (
            <Note key={w.text} tone={w.tone}>
              {w.text}
            </Note>
          ))}
          {b && pct !== null && (
            <div className="storage-meter" role="img" aria-label={t("{used} of a {limit} budget", { used: formatBytes(check.content_bytes), limit: formatBytes(b.limit_bytes) })}>
              <div className="storage-track">
                <div className={`storage-fill${check.over ? " over" : ""}`} style={{ width: `${Math.min(pct, 100)}%` }} />
                <div className="storage-mark" style={{ left: `${(b.start_bytes / b.limit_bytes) * 100}%` }} title={t("Start mark")} />
                <div className="storage-mark stop" style={{ left: `${(b.stop_bytes / b.limit_bytes) * 100}%` }} title={t("Stop mark")} />
              </div>
              <span>
                {t("{used} of {limit} ({percent}%)", { used: formatBytes(check.content_bytes), limit: formatBytes(b.limit_bytes), percent: pct })}
              </span>
            </div>
          )}
          <dl className="kv">
            {check.volume && (
              <>
                <dt>{t("Content volume")}</dt>
                <dd>{t("{free} free of {total}", { free: formatBytes(check.volume.free_bytes), total: formatBytes(check.volume.total_bytes) })}</dd>
              </>
            )}
            <dt>{t("Content store")}</dt>
            <dd>{t("{files} files, {size}", { files: check.content_files, size: formatBytes(check.content_bytes) })}</dd>
            <dt>{t("Unused files")}</dt>
            <dd>{t("{files} files, {size}", { files: check.unused_files, size: formatBytes(check.unused_bytes) })}</dd>
            {check.database && (
              <>
                <dt>{t("Database")}</dt>
                <dd>{formatBytes(check.database.bytes)}</dd>
              </>
            )}
            <dt>{t("Last check")}</dt>
            <dd>
              {fmtDateTime(check.at)} <span className="mono">{check.actor}</span>
            </dd>
          </dl>
          {check.database && check.database.tables.length > 0 && (
            <table>
              <thead>
                <tr>
                  <th>{t("Largest tables")}</th>
                  <th>{t("Size")}</th>
                </tr>
              </thead>
              <tbody>
                {check.database.tables.map((r) => (
                  <tr key={r.name}>
                    <td className="mono">{r.name}</td>
                    <td>{formatBytes(r.bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </Section>
  );
}
