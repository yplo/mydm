// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Storage on the Settings page, under the storage budget settings
// (docs/design/storage-limits-and-logging-controls.md; mdm-api/src/storage.rs: GET /api/v1/storage,
// POST /api/v1/storage/check): the content volume, what the MDM holds against its budget, unused
// files, the content store by category, the database's largest tables, a warning when the budget is
// reached and Check now.
// DeviceStoragePanel: what each agent holds on its device (GET /api/v1/storage/devices).

import { useEffect, useState } from "react";
import { HardDrive, Laptop, Play, RefreshCw } from "lucide-react";
import { api } from "./api";
import { useServerPage } from "./pages";
import { formatBytes } from "./readable";
import { InnerLink, PlatformIcon, Note, Section, Status } from "./ui";
import { fmtDate, fmtDateTime, t, tn } from "./i18n";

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
  /** The content store by category, largest first (absent from servers before 16 Dec 2026). */
  categories?: { category: string; files: number; bytes: number }[];
  /** When pruning is expected to start (absent from servers before the release after 26.12.22). */
  projection?: StorageProjection | null;
}

export interface StorageProjection {
  state: string;
  /** A day, `YYYY-MM-DD` (state `expected`). */
  on?: string | null;
  /** `budget` or `free_space`: what is reached first. */
  limit?: string | null;
  growth_bytes_per_day?: number | null;
  days_measured: number;
}

/** When the budget is expected to be reached, in words; null when there is nothing to say. */
export function projectionText(p: StorageProjection | null | undefined): string | null {
  switch (p?.state) {
    case "measuring":
      return t("Not known yet: the server needs about a week of measurements");
    case "reached":
      return t("Reached now");
    case "not_soon":
      return t("Not within a year at the present growth");
    case "expected": {
      if (!p.on) return null;
      // Midnight here, not in UTC, or the day before shows west of Greenwich.
      const date = fmtDate(`${p.on}T00:00:00`);
      return p.limit === "free_space" ? t("Around {date}, when free space falls below the minimum", { date }) : t("Around {date}, when the start mark is reached", { date });
    }
    default:
      return null;
  }
}

/** What the store grows by a day, in words; null while it isn't known. */
export function growthText(p: StorageProjection | null | undefined): string | null {
  const g = p?.growth_bytes_per_day;
  if (g == null) return null;
  if (g > 0) return t("{size} a day over the last {days} days measured", { size: formatBytes(g), days: p!.days_measured });
  return t("Not growing over the last {days} days measured", { days: p!.days_measured });
}

/** A content category in words (mdm_db::cleanup::content_by_category). */
export function categoryLabel(c: string): string {
  switch (c) {
    case "apps":
      return t("Apps");
    case "windows_updates":
      return t("Windows updates");
    case "update_catalogs":
      return t("Windows update catalogs");
    case "drivers":
      return t("Drivers");
    case "agent_packages":
      return t("Agent packages");
    case "boot_images":
      return t("Boot images");
    case "templates":
      return t("Administrative Templates");
    case "scripts":
      return t("Scripts");
    case "images":
      return t("Web app icons");
    case "other":
      return t("Other files");
    default:
      return c;
  }
}

/** A category's share of the content store, in whole percent. */
export function categoryShare(bytes: number, total: number): number {
  return total > 0 ? Math.round((bytes / total) * 100) : 0;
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
  const expected = projectionText(check?.projection);
  const growth = growthText(check?.projection);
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
            {growth && (
              <>
                <dt>{t("Growth")}</dt>
                <dd>{growth}</dd>
              </>
            )}
            {expected && (
              <>
                <dt>{t("Budget expected to be reached")}</dt>
                <dd>{expected}</dd>
              </>
            )}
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
          {check.categories && check.categories.length > 0 && (
            <table>
              <thead>
                <tr>
                  <th>{t("Content by category")}</th>
                  <th>{t("Files")}</th>
                  <th>{t("Size")}</th>
                  <th>{t("Share")}</th>
                </tr>
              </thead>
              <tbody>
                {check.categories.map((r) => (
                  <tr key={r.category}>
                    <td>{categoryLabel(r.category)}</td>
                    <td>{r.files}</td>
                    <td>{formatBytes(r.bytes)}</td>
                    <td>{categoryShare(r.bytes, check.content_bytes)} %</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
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

export interface DeviceStorage {
  device_id: string;
  hostname?: string | null;
  platform: string;
  checked_at?: string | null;
  own_bytes: number;
  cache_bytes: number;
  log_bytes: number;
  free_bytes?: number | null;
  limit_bytes?: number | null;
  freed_bytes: number;
  still_over: boolean;
  low_space: boolean;
}

export interface DevicesStorage {
  devices: number;
  reporting: number;
  not_reporting: number;
  low_space: number;
  still_over: number;
  own_bytes: number;
  cache_bytes: number;
  log_bytes: number;
  items: DeviceStorage[];
}

/** The state shown for one device: low space, over its budget, or fine. */
export function deviceStorageState(d: DeviceStorage): { value: string; text: string } {
  if (d.low_space) return { value: "error", text: t("Low disk space") };
  if (d.still_over) return { value: "stale", text: t("Over budget") };
  return { value: "compliant", text: t("Within budget") };
}

/** What each agent holds on its device, as the agents report it; low space and over budget first. */
export function DeviceStoragePanel() {
  const { data, err, reload, pager } = useServerPage<DeviceStorage, DevicesStorage>("/storage/devices", "deviceStorage", (d) => d.reporting);
  return (
    <Section
      title={t("Storage on devices")}
      icon={Laptop}
      actions={
        <button className="secondary" onClick={reload}>
          <RefreshCw size={14} /> {t("Refresh")}
        </button>
      }
    >
      {err && <Note tone="bad">{err}</Note>}
      {data === null ? (
        !err && <p className="muted">{t("Loading…")}</p>
      ) : (
        <>
          <p className="muted">
            {t("What the MyDM agent keeps on each device (downloaded installers, logs and its own state), as each agent reported it at its last storage check. The agent's budget and log limits are set by the setting Agent logs and storage budget.")}
          </p>
          {data.low_space > 0 && <Note tone="bad">{tn(data.low_space, "{n} device is low on disk space.", "{n} devices are low on disk space.")}</Note>}
          {data.still_over > 0 && (
            <Note tone="info">{tn(data.still_over, "{n} device is over its agent budget with nothing left the agent may delete.", "{n} devices are over their agent budget with nothing left the agent may delete.")}</Note>
          )}
          <dl className="kv">
            <dt>{t("Reporting")}</dt>
            <dd>{t("{reporting} of {devices} devices", { reporting: data.reporting, devices: data.devices })}</dd>
            {data.not_reporting > 0 && (
              <>
                <dt>{t("Not reporting")}</dt>
                <dd>{t("{n} devices (agents without the storage check, or not checked yet)", { n: data.not_reporting })}</dd>
              </>
            )}
            <dt>{t("Held by agents")}</dt>
            <dd>{t("{total} (installers {cache}, logs {logs})", { total: formatBytes(data.own_bytes), cache: formatBytes(data.cache_bytes), logs: formatBytes(data.log_bytes) })}</dd>
          </dl>
          {data.items.length > 0 && (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("Device")}</th>
                    <th>{t("Held by the agent")}</th>
                    <th>{t("Installers")}</th>
                    <th>{t("Logs")}</th>
                    <th>{t("Free space")}</th>
                    <th>{t("Budget")}</th>
                    <th>{t("State")}</th>
                    <th>{t("Last check")}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((d) => {
                    const st = deviceStorageState(d);
                    return (
                      <tr key={d.device_id}>
                        <td>
                          <PlatformIcon platform={d.platform} size={14} /> <InnerLink href={`#/device/${d.device_id}`}>{d.hostname ?? d.device_id.slice(0, 8)}</InnerLink>
                        </td>
                        <td>{formatBytes(d.own_bytes)}</td>
                        <td>{formatBytes(d.cache_bytes)}</td>
                        <td>{formatBytes(d.log_bytes)}</td>
                        <td>{d.free_bytes == null ? "—" : formatBytes(d.free_bytes)}</td>
                        <td>{d.limit_bytes == null ? "—" : formatBytes(d.limit_bytes)}</td>
                        <td>
                          <Status value={st.value} label={st.text} />
                        </td>
                        <td>{d.checked_at ? fmtDateTime(d.checked_at) : "—"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          {data.reporting > 0 && pager}
        </>
      )}
    </Section>
  );
}
