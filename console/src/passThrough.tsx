// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Pass-through downloads on the Settings page, under the content storage settings
// (docs/design/offline-content.md "Pass-through downloads"; mdm-api/src/pass_through.rs:
// GET /api/v1/content/pass-through, POST /api/v1/content/{sha256}/store): whether pass-through is in
// effect and why, how much lives only at its source, and the items whose source changed or failed,
// each with Store (keep a copy in the content store again; staging fetches and checks it).

import { useEffect, useState } from "react";
import { Archive, CloudDownload, RefreshCw } from "lucide-react";
import { api } from "./api";
import { formatBytes } from "./readable";
import { Note, Section, Status } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";
import type { Feed } from "./appUpdates";

export interface UpstreamItem {
  sha256: string;
  size: number;
  media_type: string;
  filename?: string | null;
  upstream_kind?: string | null;
  upstream_url?: string | null;
  upstream_feed_id?: string | null;
  /** `changed` (the file at the source no longer matches) or `failed` (it could not be fetched). */
  upstream_status?: string | null;
  upstream_error?: string | null;
  upstream_checked_at?: string | null;
  store_requested: boolean;
  created_at: string;
}

export interface PassThroughStatus {
  setting: string;
  auto_below_gb: number;
  cache_gb: number;
  auto_on: boolean;
  free_gb?: number | null;
  changed_at?: string | null;
  active: boolean;
  upstream: number;
  upstream_bytes: number;
  problems: UpstreamItem[];
}

/** One sentence on whether new files are passed through, and why. */
export function passThroughState(s: PassThroughStatus): string {
  if (s.setting === "on") return t("On: new feed packages and driver files are fetched from their source when a device asks, not kept.");
  if (s.active)
    return t("On by itself: the content volume has {free} GB free, below {below} GB. It goes off again once free space is back above that.", {
      free: Math.round(s.free_gb ?? 0),
      below: s.auto_below_gb,
    });
  if (s.auto_below_gb > 0) return t("Off: files are kept in the content store. It goes on by itself below {below} GB free.", { below: s.auto_below_gb });
  return t("Off: files are kept in the content store.");
}

/** What happened at the item's source, in words. */
export function problemText(p: UpstreamItem): string {
  if (p.upstream_status === "changed") return t("Changed at its source");
  if (p.upstream_status === "failed") return t("Could not be fetched");
  return p.upstream_status ?? "";
}

/** The name an admin recognises: the file name, else the start of the hash. */
export function itemName(p: UpstreamItem): string {
  return p.filename || `${p.sha256.slice(0, 12)}…`;
}

export function PassThroughPanel({ canStore }: { canStore: boolean }) {
  const [status, setStatus] = useState<PassThroughStatus | null>(null);
  const [feeds, setFeeds] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const load = () =>
    api
      .get<PassThroughStatus>("/content/pass-through")
      .then(setStatus)
      .catch((x) => setMsg({ ok: false, text: (x as Error).message }));
  useEffect(() => {
    load();
    // Feeds by name, never by id; a role without the feed list still sees the items.
    api
      .get<Feed[]>("/app-feeds")
      .then((list) => setFeeds(Object.fromEntries(list.map((f) => [f.id, f.name]))))
      .catch(() => setFeeds({}));
  }, []);
  const store = async (p: UpstreamItem) => {
    setBusy(p.sha256);
    setMsg(null);
    try {
      await api.post(`/content/${p.sha256}/store`, {});
      setMsg({ ok: true, text: t("Staging will fetch {name} again and keep it once its hash matches.", { name: itemName(p) }) });
      await load();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(null);
  };
  return (
    <Section
      title={t("Pass-through downloads")}
      icon={CloudDownload}
      actions={
        <button className="secondary" onClick={load}>
          <RefreshCw size={14} /> {t("Refresh")}
        </button>
      }
    >
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
      {status === null ? (
        <p className="muted">{t("Loading…")}</p>
      ) : (
        <>
          <p>{passThroughState(status)}</p>
          <dl className="kv">
            <dt>{t("Kept only at their source")}</dt>
            <dd>{tn(status.upstream, "{n} file, {size}", "{n} files, {size}", { size: formatBytes(status.upstream_bytes) })}</dd>
            {status.changed_at && (
              <>
                <dt>{t("Last switched by itself")}</dt>
                <dd>{fmtDateTime(status.changed_at)}</dd>
              </>
            )}
          </dl>
          <h3>{t("Changed upstream")}</h3>
          {status.problems.length === 0 ? (
            <p className="muted">{t("Every file kept at its source still matches.")}</p>
          ) : (
            <>
              <p className="muted">
                {tn(
                  status.problems.length,
                  "{n} file no longer matches or can't be fetched. Devices report its setting pending until it is stored or rolled back.",
                  "{n} files no longer match or can't be fetched. Devices report their settings pending until they are stored or rolled back.",
                )}
              </p>
              <table>
                <thead>
                  <tr>
                    <th>{t("File")}</th>
                    <th>{t("Source")}</th>
                    <th>{t("What happened")}</th>
                    <th>{t("Checked")}</th>
                    <th>{t("Size")}</th>
                    <th aria-label={t("Actions")} />
                  </tr>
                </thead>
                <tbody>
                  {status.problems.map((p) => (
                    <tr key={p.sha256}>
                      <td>
                        <span title={p.sha256}>{itemName(p)}</span>
                      </td>
                      <td>{(p.upstream_feed_id && feeds[p.upstream_feed_id]) || p.upstream_kind || "—"}</td>
                      <td>
                        <Status value={p.upstream_status === "changed" ? "needs_review" : "failed"} label={problemText(p)} />
                        {p.upstream_error && <div className="muted">{p.upstream_error}</div>}
                      </td>
                      <td>{p.upstream_checked_at ? fmtDateTime(p.upstream_checked_at) : "—"}</td>
                      <td>{formatBytes(p.size)}</td>
                      <td>
                        {p.store_requested ? (
                          <span className="muted">{t("Store requested")}</span>
                        ) : (
                          canStore && (
                            <button className="secondary" disabled={busy === p.sha256} onClick={() => store(p)}>
                              <Archive size={14} aria-hidden="true" /> {t("Store")}
                            </button>
                          )
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
        </>
      )}
    </Section>
  );
}
