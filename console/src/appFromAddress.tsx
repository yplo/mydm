// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Apps from an address (docs/design/app-lifecycle-and-internal-app-store.md, "Apps from an address"):
// staging downloads an installer from a public https address, this section shows its progress and
// what the file is, and the admin adds it, which is the same as uploading it.
import { useEffect, useState } from "react";
import { Download, Link2, Plus, X } from "lucide-react";
import { api } from "./api";
import { bytesLabel, scanLine, type ScanResult } from "./appUpdates";
import { fmtDateTime, t } from "./i18n";
import { DesktopPackageResult, fail, Msg, useLoad, type DesktopPackage, type Flash } from "./pages";
import { JsonToggle } from "./readable";
import { Note, Section, Status } from "./ui";

export interface AppDownloadReport {
  sha256: string;
  size: number;
  format: string;
  name?: string | null;
  identifier?: string | null;
  version?: string | null;
  publisher?: string | null;
  architecture?: string | null;
  signature: string;
  signer?: string | null;
  signer_cert?: string | null;
  scans: Omit<ScanResult, "scanned_at">[];
}

export interface AppDownload {
  id: string;
  address: string;
  status: string;
  expected_sha256?: string | null;
  progress_done?: number | null;
  progress_total?: number | null;
  filename?: string | null;
  report?: AppDownloadReport | null;
  notes: string[];
  error?: string | null;
  setting?: Record<string, unknown> | null;
  app_id?: string | null;
  requested_by: string;
  created_at: string;
}

/** Whether staging still works on it. */
export function running(d: Pick<AppDownload, "status">): boolean {
  return d.status === "queued" || d.status === "downloading";
}

/** How far a running download is. */
export function progressOf(d: Pick<AppDownload, "status" | "progress_done" | "progress_total">): { percent?: number; text: string } | null {
  if (d.status === "queued") return { text: t("Waiting for the download to start…") };
  if (d.status !== "downloading") return null;
  const { progress_done: done, progress_total: total } = d;
  if (done && total) return { percent: Math.min(100, Math.round((100 * done) / total)), text: t("Downloading: {done} of {total}", { done: bytesLabel(done), total: bytesLabel(total) }) };
  return { text: t("Downloading {size}", { size: bytesLabel(done ?? 0) }) };
}

/** The status in words; a status of a newer server shows as it is. */
export function statusLabel(status: string): string | undefined {
  const words: Record<string, string> = {
    queued: t("Queued"),
    downloading: t("Downloading"),
    stored: t("Ready to add"),
    added: t("Added"),
    failed: t("Failed"),
    cancelled: t("Cancelled"),
  };
  return words[status];
}

/** Who signed the file, as far as MyDM can tell. */
export function signerText(r: Pick<AppDownloadReport, "signature" | "signer" | "signer_cert">): string {
  if (r.signature === "unsigned") return t("Not signed");
  if (r.signature === "invalid") return t("The signature couldn't be confirmed");
  if (r.signature === "signed" && r.signer) return t("Signed by {signer}, as its certificate says", { signer: r.signer });
  if (r.signature === "signed") return t("Signed, certificate {hash}", { hash: r.signer_cert ?? "?" });
  return t("Not checked for this kind of file");
}

/** What staging found out about the file. */
function ReportTable({ r }: { r: AppDownloadReport }) {
  const rows: [string, string | null | undefined, boolean?][] = [
    [t("Format"), r.format.toUpperCase()],
    [t("Name"), r.name],
    [t("Version"), r.version],
    [t("Publisher"), r.publisher],
    [t("Identifier"), r.identifier, true],
    [t("Architecture"), r.architecture],
    [t("Size"), bytesLabel(r.size)],
    ["SHA-256", r.sha256, true], // i18n-ignore
    [t("Signature"), signerText(r)],
  ];
  return (
    <table>
      <tbody>
        {rows.map(
          ([k, v, mono]) =>
            v && (
              <tr key={k}>
                <th>{k}</th>
                <td className={mono ? "mono" : undefined} style={{ overflowWrap: "anywhere" }}>
                  {v}
                </td>
              </tr>
            ),
        )}
        <tr>
          <th>{t("Malware scan")}</th>
          <td>
            {r.scans.length === 0 && t("Not scanned")}
            {r.scans.map((s) => (
              <div key={s.scanner}>
                {scanLine(s)}
                {s.report_url && (
                  <>
                    {" "}
                    <a href={s.report_url} target="_blank" rel="noreferrer noopener">
                      {t("report")}
                    </a>
                  </>
                )}
              </div>
            ))}
          </td>
        </tr>
      </tbody>
    </table>
  );
}

function Row({ d, reload }: { d: AppDownload; reload: () => void }) {
  const [allUsers, setAllUsers] = useState(true);
  const [noShortcuts, setNoShortcuts] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const [added, setAdded] = useState<DesktopPackage | null>(null);
  const windows = d.report?.format === "msi" || d.report?.format === "exe";
  const act = async (what: () => Promise<void>) => {
    setBusy(true);
    setMsg(null);
    try {
      await what();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
      reload();
    }
  };
  const add = () =>
    act(async () => {
      const r = await api.post<{ desktop?: DesktopPackage | null }>(`/app-downloads/${d.id}/add`, windows ? { scope: allUsers ? "machine" : "package", remove_desktop_shortcuts: noShortcuts } : {});
      setAdded(r.desktop ?? null);
    });
  const cancel = () =>
    act(async () => {
      await api.post(`/app-downloads/${d.id}/cancel`);
    });
  const p = progressOf(d);
  return (
    <div className="app-download">
      <div className="row">
        <Status value={d.status === "stored" ? "ready" : d.status === "added" ? "done" : d.status} label={statusLabel(d.status)} />
        <strong style={{ overflowWrap: "anywhere" }}>{d.report?.name ?? d.filename ?? d.address}</strong>
        <span className="muted small-text">
          {d.requested_by}, {fmtDateTime(d.created_at)}
        </span>
      </div>
      <div className="mono small-text" style={{ overflowWrap: "anywhere" }}>
        {d.address}
      </div>
      {p && (
        <div className="refresh-progress" role="status">
          <progress max={100} value={p.percent} aria-label={t("Download progress")} />
          <span className="muted">{p.text}</span>
        </div>
      )}
      {d.error && <Note tone="bad">{d.error}</Note>}
      {d.status === "stored" && d.notes.map((n) => <Note key={n}>{n}</Note>)}
      {d.report && (d.status === "stored" || d.status === "failed") && <ReportTable r={d.report} />}
      {d.status === "stored" && windows && (
        <>
          <label className="field">
            <span className="label">{t("Install for all users")}</span>
            <input type="checkbox" checked={allUsers} onChange={(e) => setAllUsers(e.target.checked)} />
          </label>
          <label className="field">
            <span className="label">{t("Remove desktop shortcuts")}</span>
            <input type="checkbox" checked={noShortcuts} onChange={(e) => setNoShortcuts(e.target.checked)} />
          </label>
        </>
      )}
      {(running(d) || d.status === "stored") && (
        <div className="row">
          {d.status === "stored" && (
            <button className="primary" disabled={busy} onClick={() => void add()}>
              <Plus size={16} aria-hidden="true" /> {t("Add")}
            </button>
          )}
          <button disabled={busy} onClick={() => void cancel()}>
            <X size={16} aria-hidden="true" /> {d.status === "stored" ? t("Discard") : t("Cancel")}
          </button>
        </div>
      )}
      {added && <DesktopPackageResult res={added} allUsers={allUsers} noShortcuts={noShortcuts} />}
      {!added && d.status === "added" && d.setting && (
        <details>
          <summary>{t("Setting for a policy")}</summary>
          <JsonToggle value={d.setting} name="setting" pageKey="appDownloadSetting" />
        </details>
      )}
      <Msg msg={msg} />
    </div>
  );
}

export function AppFromAddress() {
  const [data, err, reload] = useLoad<{ items: AppDownload[]; staging_running: boolean }>("/app-downloads");
  const [url, setUrl] = useState("");
  const [sha, setSha] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const items = data?.items ?? [];
  const busyDownloads = items.some(running);
  useEffect(() => {
    if (!busyDownloads) return;
    const id = window.setInterval(reload, 2000);
    return () => window.clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [busyDownloads]);
  const start = async () => {
    setBusy(true);
    setMsg(null);
    try {
      await api.post("/app-downloads", { url: url.trim(), sha256: sha.trim() || undefined });
      setUrl("");
      setSha("");
      reload();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Section title={t("From an address")} icon={Link2}>
      <p className="hint">
        {t(
          "MyDM downloads an installer (.msi, .exe, .deb, .rpm or .apk) from a public https address, reads it and shows what it is. When you add it, it is treated like an uploaded file. Newer versions at the address are not picked up: to get those, track the app from a feed.",
        )}
      </p>
      {data && !data.staging_running && <Note>{t("The staging service isn't running beside this server, so nothing is downloaded.")}</Note>}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void start();
        }}
      >
        <label className="field">
          <span className="label">{t("Address of the installer")}</span>
          <input type="url" required maxLength={2000} value={url} placeholder="https://" onChange={(e) => setUrl(e.target.value)} /> {/* i18n-ignore */}
        </label>
        <label className="field">
          <span className="label">
            {t("Expected SHA-256 (optional)")}
            <small className="hint">{t("As the publisher states it. A file with another one is refused.")}</small>
          </span>
          <input className="mono" value={sha} maxLength={80} spellCheck={false} onChange={(e) => setSha(e.target.value)} />
        </label>
        <button className="primary" disabled={busy || !url.trim()}>
          <Download size={16} aria-hidden="true" /> {t("Download the installer")}
        </button>
      </form>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {items.map((d) => (
        <Row key={d.id} d={d} reload={reload} />
      ))}
    </Section>
  );
}
