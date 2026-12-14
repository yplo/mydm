// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/**
 * Microsoft's offline catalog of Windows updates (wsusscn2.cab) on the Apps page: downloaded and
 * imported by the server when an admin asks or on a schedule, with its progress, last result and
 * next run, or uploaded by hand where the server can't reach Microsoft.
 */

import { useEffect, useRef, useState } from "react";
import { Download } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { can, type Me } from "./access";
import { bytesLabel } from "./appUpdates";
import { t, tn } from "./i18n";
import { Note } from "./ui";

/** `GET /api/v1/os-updates/catalog-sync`. */
export interface CatalogSync {
  status: string;
  started_by?: string | null;
  requested_by?: string | null;
  progress_done?: number | null;
  progress_total?: number | null;
  last_result?: string | null;
  last_error?: string | null;
  last_finished_at?: string | null;
  last_updates?: number | null;
  mode: string;
  interval_days: number;
  next_run?: string | null;
  waiting_for_windows_device: boolean;
  staging_running: boolean;
  /** PCs use the organization's own WSUS server: MyDM doesn't take in the catalog. */
  own_wsus?: boolean;
}

const when = (v: string) => new Date(v).toLocaleString();

/** What a run does now, with how far it is in percent where that is known; null when none runs. */
export function runState(s: CatalogSync): { text: string; percent?: number } | null {
  const { progress_done: done, progress_total: total } = s;
  const percent = done != null && total ? Math.min(100, Math.round((100 * done) / total)) : undefined;
  switch (s.status) {
    case "idle":
      return null;
    case "queued":
      return { text: t("Waiting for the download to start…") };
    case "downloading":
      return {
        percent,
        text: done == null ? t("Asking Microsoft for the catalog…") : total ? t("Downloading: {done} of {total}", { done: bytesLabel(done), total: bytesLabel(total) }) : t("Downloading {size}", { size: bytesLabel(done) }),
      };
    case "verifying":
      return { text: t("Checking Microsoft's signature…") };
    case "importing":
      return total ? { percent, text: t("Importing: {done} of {total} updates", { done: done ?? 0, total }) } : { text: t("Reading the catalog…") };
    default:
      return { text: t("Downloaded, the import starts in a moment…") };
  }
}

/** How the last run ended. */
export function lastResult(s: CatalogSync): string | null {
  if (!s.last_result || !s.last_finished_at) return null;
  const at = when(s.last_finished_at);
  if (s.last_result === "failed") return t("Failed on {when}: {error}", { when: at, error: s.last_error ?? "" });
  if (s.last_result === "unchanged") return t("{when}: Microsoft had no newer catalog.", { when: at });
  return t("{when}: new catalog imported, {n} updates.", { when: at, n: s.last_updates ?? 0 });
}

/** When the schedule runs next, in words. */
export function nextRun(s: CatalogSync, now = new Date()): string {
  if (s.mode !== "automatic") return t("Only when you start it.");
  if (s.waiting_for_windows_device) return t("Once a Windows device is enrolled or a catalog is imported.");
  if (!s.next_run) return "—";
  return new Date(s.next_run) <= new Date(now.getTime() + 60_000) ? t("Within a minute.") : when(s.next_run);
}

/** The schedule as the picker's value: days, or "manual". */
export const scheduleValue = (s: CatalogSync) => (s.mode === "automatic" ? String(s.interval_days) : "manual");

/** The picker's choices; an interval set on the Settings page is among them. */
export function scheduleChoices(s: CatalogSync): [string, string][] {
  const days = [1, 7, 14, 30];
  if (!days.includes(s.interval_days)) days.push(s.interval_days);
  const label = (n: number) => (n === 1 ? t("Every day") : n === 7 ? t("Every week") : tn(n, "Every {n} day", "Every {n} days"));
  return [...days.sort((a, b) => a - b).map((n): [string, string] => [String(n), label(n)]), ["manual", t("Only when I start it")]];
}

export function WindowsCatalog({ onDone, inSettings = false }: { onDone: () => void; inSettings?: boolean }) {
  const [sync, syncError, reloadSync] = useLoad<CatalogSync>("/os-updates/catalog-sync");
  const [catalogs, , reloadCatalogs] = useLoad<{ items: { sha256: string; imported_at: string; updates: number }[]; importing: boolean }>("/os-updates/catalogs");
  const [upload, setUpload] = useState<"idle" | "upload" | "import">("idle");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const [me] = useLoad<Me>("/me");
  const canStart = can(me, "app.update.approve");
  const canSchedule = can(me, "setting.edit");
  const run = sync && runState(sync);

  // While something runs, look every two seconds; otherwise now and then, for scheduled runs.
  const running = !!run || upload === "import" || !!catalogs?.importing;
  useEffect(() => {
    const timer = setInterval(() => {
      reloadSync();
      reloadCatalogs();
    }, running ? 2000 : 30_000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running]);
  // A newer import, by whoever: the product list changed.
  const last = catalogs?.items[0];
  const seen = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (!catalogs) return;
    const now = last?.imported_at ?? "";
    if (seen.current !== undefined && seen.current !== now) {
      setUpload("idle");
      onDone();
    }
    seen.current = now;
  }, [catalogs, last?.imported_at, onDone]);

  const act = async (f: () => Promise<unknown>) => {
    setMsg(null);
    setBusy(true);
    try {
      await f();
    } catch (e) {
      setMsg(fail(e));
    }
    setBusy(false);
    reloadSync();
  };
  const schedule = (v: string) => act(() => api.patch("/settings", { values: v === "manual" ? { "os_catalog.mode": "manual" } : { "os_catalog.mode": "automatic", "os_catalog.interval_days": Number(v) } }));
  const send = async (file?: File) => {
    if (!file) return;
    setMsg(null);
    setUpload("upload");
    try {
      const b = await api.upload<{ sha256: string }>("/content", file);
      await api.post("/os-updates/import", { catalog_sha256: b.sha256 });
      setUpload("import");
      reloadCatalogs();
    } catch (e) {
      setUpload("idle");
      setMsg(fail(e));
    }
  };
  const result = sync && lastResult(sync);
  return (
    <div className="wsus-import">
      {!inSettings && <h3>{t("Windows update catalog")}</h3>}
      <p className="hint">{t("Microsoft's offline catalog of Windows updates (wsusscn2.cab, about 700 MB). MyDM downloads it from Microsoft, checks Microsoft's signature and imports it. An unchanged catalog isn't downloaded again.")}</p>
      {!inSettings && (
        <p className="hint">
          <a href="#/settings/windows_update">{t("Choose where PCs get updates: MyDM or your own WSUS server")}</a>
        </p>
      )}
      {sync?.own_wsus && <Note>{t("PCs get Windows updates from your own WSUS server, so you download the catalog and approve updates there, not in MyDM.")}</Note>}
      {sync && !sync.staging_running && !sync.own_wsus && (
        <Note>{t("No staging service is running, so this server can't download from the internet. Upload the file below instead, or connect staging.")}</Note>
      )}
      {sync && (
        <dl className="kv">
          {!inSettings && (
            <div>
              <dt>{t("Schedule")}</dt>
              <dd>
                <select aria-label={t("Schedule")} value={scheduleValue(sync)} disabled={!canSchedule || busy} onChange={(e) => void schedule(e.target.value)}>
                  {scheduleChoices(sync).map(([v, label]) => (
                    <option key={v} value={v}>
                      {label}
                    </option>
                  ))}
                </select>
              </dd>
            </div>
          )}
          <div>
            <dt>{t("Next download")}</dt>
            <dd>{nextRun(sync)}</dd>
          </div>
          {result && (
            <div>
              <dt>{t("Last download")}</dt>
              <dd className={sync.last_result === "failed" ? "bad-text" : undefined}>{result}</dd>
            </div>
          )}
          {last && (
            <div>
              <dt>{t("Catalog in use")}</dt>
              <dd>{t("Imported {when}, {n} updates.", { when: when(last.imported_at), n: last.updates })}</dd>
            </div>
          )}
        </dl>
      )}
      <p>
        <button className="primary" disabled={!sync || !!run || busy || !canStart || sync.own_wsus} onClick={() => void act(() => api.post("/os-updates/catalog-sync", {}))}>
          <Download size={14} aria-hidden="true" /> {t("Download and import now")}
        </button>
      </p>
      {run && (
        <div className="refresh-progress" role="status">
          <progress max={100} value={run.percent} aria-label={t("Import progress")} />
          <span className="muted">{run.text}</span>
        </div>
      )}
      <details>
        <summary>{t("Upload the file instead")}</summary>
        <p className="hint">{t("For a server without internet access: get the file on another PC from Microsoft (go.microsoft.com/fwlink/?LinkId=76054), then upload it here.")}</p>
        <label className="field">
          <span className="label">{last ? t("Import a newer catalog") : t("Import the catalog")}</span>
          <input type="file" accept=".cab" disabled={upload !== "idle" || !!run || !canStart || !!sync?.own_wsus} onChange={(e) => void send(e.target.files?.[0])} />
        </label>
      </details>
      {upload !== "idle" && (
        <div className="refresh-progress" role="status">
          <progress aria-label={t("Import progress")} />
          <span className="muted">{upload === "upload" ? t("Uploading the catalog…") : t("Reading the catalog in the background…")}</span>
        </div>
      )}
      <Msg msg={msg ?? (syncError ? { error: syncError } : null)} />
    </div>
  );
}
