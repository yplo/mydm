// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/**
 * The files of approved Windows updates, under the Windows update catalog: whether staging
 * downloads them from Microsoft, the space they take, and the files still missing with their
 * progress or the reason they failed (`/api/v1/os-updates/file-downloads`).
 */

import { useEffect, useState } from "react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { can, type Me } from "./access";
import { bytesLabel } from "./appUpdates";
import { Pager } from "./pager";
import { fmtDateTime, t, tn } from "./i18n";
import { Note } from "./ui";
import { useKeptOffset, useLastPage } from "./place";

export interface UpdateFile {
  digest: string;
  name: string;
  update_id: string;
  kb?: string | null;
  title?: string | null;
  status: string;
  progress_done?: number | null;
  progress_total?: number | null;
  last_error?: string | null;
  next_try_at?: string | null;
}

/** `GET /api/v1/os-updates/file-downloads`. */
export interface FileDownloads {
  enabled: boolean;
  own_wsus: boolean;
  staging_running: boolean;
  held_bytes: number;
  max_bytes: number;
  full: boolean;
  total: number;
  failed: number;
  items: UpdateFile[];
}

/** What happens with a file now, in words. */
export function fileState(f: UpdateFile, d: Pick<FileDownloads, "enabled" | "full">, now = new Date()): string {
  if (f.status === "downloading") {
    const { progress_done: done, progress_total: total } = f;
    if (done == null) return t("Downloading");
    return total ? t("Downloading: {done} of {total}", { done: bytesLabel(done), total: bytesLabel(total) }) : t("Downloading {size}", { size: bytesLabel(done) });
  }
  if (f.status === "failed") {
    const error = f.last_error ?? "";
    const next = f.next_try_at ? new Date(f.next_try_at) : null;
    return d.enabled && next && next > now ? t("Failed: {error}. Next try {when}.", { error, when: fmtDateTime(next) }) : t("Failed: {error}", { error });
  }
  if (!d.enabled) return t("Missing");
  return d.full ? t("Waiting for room") : t("Waiting");
}

const PAGE = 25;

export function UpdateFiles({ me, inSettings }: { me: Me | null; inSettings: boolean }) {
  const [offset, setOffset] = useKeptOffset("updateFiles", PAGE);
  const [d, error, reload] = useLoad<FileDownloads>(`/os-updates/file-downloads?limit=${PAGE}&offset=${offset}`, [offset]);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const running = !!d?.items.some((f) => f.status === "downloading");
  useEffect(() => {
    const timer = setInterval(reload, running ? 2000 : 30_000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running, offset]);
  // The page is gone once its files are there.
  useLastPage(d?.total, offset, PAGE, setOffset);

  const act = async (f: () => Promise<unknown>) => {
    setMsg(null);
    setBusy(true);
    try {
      await f();
    } catch (e) {
      setMsg(fail(e));
    }
    setBusy(false);
    reload();
  };
  // With an own WSUS server the page above says why nothing is taken in.
  if (d?.own_wsus) return null;
  return (
    <section>
      <h4>{t("Files of approved updates")}</h4>
      <p className="hint">{t("PCs install approved updates from files on this server. MyDM can download them from Microsoft and check each one against Microsoft's signed catalog. One monthly update for Windows is often 1 GB or more.")}</p>
      {d && !inSettings && (
        <label className="check">
          <input
            type="checkbox"
            checked={d.enabled}
            disabled={busy || !can(me, "setting.edit")}
            onChange={(e) => {
              const on = e.target.checked;
              void act(() => api.patch("/settings", { values: { "os_catalog.download_files": on } }));
            }}
          />{" "}
          {t("Download the files of approved updates")}
        </label>
      )}
      {d && (
        <p>
          {t("{used} of {limit} used.", { used: bytesLabel(d.held_bytes), limit: bytesLabel(d.max_bytes) })}{" "}
          {d.total === 0 ? t("Every approved update has its files.") : tn(d.total, "{n} file is missing.", "{n} files are missing.")}
        </p>
      )}
      {d?.enabled && d.full && d.total > 0 && <Note>{t("The space for update files is used up, so nothing more is downloaded. Raise the limit in the settings, or remove files no longer used under Storage and cleanup.")}</Note>}
      {!!d?.items.length && (
        <>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>{t("Update")}</th>
                  <th>{t("File")}</th>
                  <th>{t("Status")}</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((f) => (
                  <tr key={f.digest}>
                    <td>{f.title ?? f.kb ?? f.update_id}</td>
                    <td>{f.name}</td>
                    <td className={f.status === "failed" ? "bad-text" : undefined}>{fileState(f, d)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager offset={offset} limit={PAGE} total={d.total} onOffset={setOffset} />
        </>
      )}
      {d?.enabled && d.failed > 0 && (
        <p>
          <button disabled={busy || !can(me, "app.update.approve")} onClick={() => void act(() => api.post("/os-updates/file-downloads", {}))}>
            {t("Try the failed files again now")}
          </button>
        </p>
      )}
      <Msg msg={msg ?? (error ? { error } : null)} />
    </section>
  );
}
