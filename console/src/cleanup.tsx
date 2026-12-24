// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Nightly cleanup on the Settings page: recent runs, a preview of what a run would do now and
// Run now (mdm-api/src/cleanup.rs; GET /api/v1/cleanup, GET /cleanup/preview, POST /cleanup/run).

import { useEffect, useState } from "react";
import { Eye, History, Play } from "lucide-react";
import { api } from "./api";
import { formatBytes } from "./readable";
import { Empty, Note, Section } from "./ui";
import { t, tn } from "./i18n";

interface Revoke {
  approval_id: string;
  update_id: string;
  group_id?: string | null;
  replaced_by: string;
}
interface OldVersion {
  source_id: string;
  version: string;
  approved_at?: string | null;
}
interface Blob {
  sha256: string;
  size: number;
  filename?: string | null;
  created_at: string;
}
interface Plan {
  revoke: Revoke[];
  retire: OldVersion[];
  drivers?: { update_id: string; title: string; file_sha256: string; file_size?: number | null }[];
  files: Blob[];
  file_bytes: number;
  delete_files: boolean;
  agent_packages?: { sha256: string; flavour: string; version: string; size: number }[];
  agent_bytes?: number;
}
interface Summary {
  revoked?: number;
  retired?: number;
  unused_files?: number;
  unused_bytes?: number;
  deleted_files?: number;
  deleted_bytes?: number;
  kept_in_use?: number;
  agent_packages_removed?: number;
  agent_package_bytes?: number;
}
interface Run {
  id: string;
  started_at: string;
  finished_at?: string | null;
  triggered_by: string;
  deleted_files: boolean;
  summary: Summary;
}

/** Rows shown per list in the preview. */
const SHOW = 50;

function when(v?: string | null) {
  return v ? new Date(v).toLocaleString() : "—";
}

function More({ total }: { total: number }) {
  return total > SHOW ? <p className="hint">{t("and {n} more", { n: total - SHOW })}</p> : null;
}

export function CleanupReport({ canRun }: { canRun: boolean }) {
  const [runs, setRuns] = useState<Run[] | null>(null);
  const [plan, setPlan] = useState<Plan | null>(null);
  const [names, setNames] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const load = () =>
    api
      .get<{ items: Run[] }>("/cleanup")
      .then((r) => setRuns(r.items))
      .catch((x) => setMsg({ ok: false, text: (x as Error).message }));
  useEffect(() => {
    load();
  }, []);
  const preview = async () => {
    setBusy(true);
    setMsg(null);
    try {
      setPlan(await api.get<Plan>("/cleanup/preview"));
      // App names for the versions list; without app permissions the IDs stay.
      api
        .get<{ id: string; name: string }[]>("/app-updates/sources")
        .then((s) => setNames(Object.fromEntries(s.map((x) => [x.id, x.name]))))
        .catch(() => undefined);
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  const runNow = async () => {
    if (!window.confirm(t("Run the cleanup now? Replaced update approvals are revoked and old app versions retired; replaced agent packages are deleted if Remove replaced packages is on, unused files only if Delete unused files is on."))) return;
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.post<{ summary: Summary }>("/cleanup/run");
      const s = r.summary;
      setMsg({
        ok: true,
        text: t("Cleanup done: {revoked} approvals revoked, {retired} app versions retired, {packages} agent packages and {deleted} files deleted.", {
          revoked: s.revoked ?? 0,
          retired: s.retired ?? 0,
          packages: s.agent_packages_removed ?? 0,
          deleted: s.deleted_files ?? 0,
        }),
      });
      setPlan(null);
      load();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  return (
    <Section
      title={t("Cleanup report")}
      icon={History}
      actions={
        <>
          <button disabled={busy} onClick={preview}>
            <Eye size={16} aria-hidden="true" /> {t("Preview")}
          </button>
          {canRun && (
            <button disabled={busy} onClick={runNow}>
              <Play size={16} aria-hidden="true" /> {t("Run now")}
            </button>
          )}
        </>
      }
    >
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
      {plan && (
        <>
          <h3>{t("A run now would")}</h3>
          <ul>
            <li>{tn(plan.revoke.length, "revoke {n} replaced update approval", "revoke {n} replaced update approvals")}</li>
            <li>{tn(plan.retire.length, "retire {n} old app version", "retire {n} old app versions")}</li>
            {(plan.drivers?.length ?? 0) > 0 && <li>{tn(plan.drivers?.length ?? 0, "release the file of {n} driver no group needs", "release the files of {n} drivers no group needs")}</li>}
            {(plan.agent_packages?.length ?? 0) > 0 && (
              <li>{tn(plan.agent_packages?.length ?? 0, "delete {n} replaced agent package ({size})", "delete {n} replaced agent packages ({size})", { size: formatBytes(plan.agent_bytes ?? 0) })}</li>
            )}
            <li>
              {plan.delete_files
                ? tn(plan.files.length, "delete {n} unused file ({size})", "delete {n} unused files ({size})", { size: formatBytes(plan.file_bytes) })
                : tn(plan.files.length, "list {n} unused file ({size}) without deleting it", "list {n} unused files ({size}) without deleting them", { size: formatBytes(plan.file_bytes) })}
            </li>
          </ul>
          {plan.revoke.length > 0 && (
            <table>
              <thead>
                <tr>
                  <th>{t("Update")}</th>
                  <th>{t("Replaced by")}</th>
                </tr>
              </thead>
              <tbody>
                {plan.revoke.slice(0, SHOW).map((r) => (
                  <tr key={r.approval_id}>
                    <td className="mono">{r.update_id}</td>
                    <td className="mono">{r.replaced_by}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <More total={plan.revoke.length} />
          {plan.retire.length > 0 && (
            <table>
              <thead>
                <tr>
                  <th>{t("App")}</th>
                  <th>{t("Version")}</th>
                  <th>{t("Approved")}</th>
                </tr>
              </thead>
              <tbody>
                {plan.retire.slice(0, SHOW).map((v) => (
                  <tr key={`${v.source_id}/${v.version}`}>
                    <td>{names[v.source_id] ?? <span className="mono">{v.source_id.slice(0, 8)}</span>}</td>
                    <td>{v.version}</td>
                    <td>{when(v.approved_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <More total={plan.retire.length} />
          {!!plan.agent_packages?.length && (
            <table>
              <thead>
                <tr>
                  <th>{t("Agent package")}</th>
                  <th>{t("Version")}</th>
                  <th>{t("Size")}</th>
                </tr>
              </thead>
              <tbody>
                {plan.agent_packages.slice(0, SHOW).map((p) => (
                  <tr key={p.sha256}>
                    <td>{p.flavour}</td>
                    <td>{p.version}</td>
                    <td>{formatBytes(p.size)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <More total={plan.agent_packages?.length ?? 0} />
          {plan.files.length > 0 && (
            <table>
              <thead>
                <tr>
                  <th>{t("File")}</th>
                  <th>{t("Size")}</th>
                  <th>{t("Uploaded")}</th>
                </tr>
              </thead>
              <tbody>
                {plan.files.slice(0, SHOW).map((b) => (
                  <tr key={b.sha256}>
                    <td>
                      {b.filename ?? ""} <span className="mono muted">{b.sha256.slice(0, 12)}</span>
                    </td>
                    <td>{formatBytes(b.size)}</td>
                    <td>{when(b.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <More total={plan.files.length} />
        </>
      )}
      <h3>{t("Recent runs")}</h3>
      {runs?.length === 0 && <Empty icon={History}>{t("The cleanup hasn't run yet.")}</Empty>}
      {runs && runs.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Started")}</th>
              <th>{t("By")}</th>
              <th>{t("Approvals revoked")}</th>
              <th>{t("App versions retired")}</th>
              <th>{t("Agent packages deleted")}</th>
              <th>{t("Unused files")}</th>
              <th>{t("Files deleted")}</th>
            </tr>
          </thead>
          <tbody>
            {runs.map((r) => (
              <tr key={r.id}>
                <td>{when(r.started_at)}</td>
                <td>{r.triggered_by}</td>
                <td>{r.finished_at ? r.summary.revoked ?? 0 : t("running")}</td>
                <td>{r.summary.retired ?? "—"}</td>
                <td>
                  {r.summary.agent_packages_removed ?? "—"}
                  {r.summary.agent_package_bytes ? ` (${formatBytes(r.summary.agent_package_bytes)})` : ""}
                </td>
                <td>
                  {r.summary.unused_files ?? "—"}
                  {r.summary.unused_bytes ? ` (${formatBytes(r.summary.unused_bytes)})` : ""}
                </td>
                <td>{r.deleted_files ? `${r.summary.deleted_files ?? 0}${r.summary.deleted_bytes ? ` (${formatBytes(r.summary.deleted_bytes)})` : ""}` : t("off")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}
