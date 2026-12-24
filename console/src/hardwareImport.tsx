// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Network boot → Hardware: registering machines from a CSV file (hardwareCsv.ts reads it). The
// list is checked first and shown; nothing is registered before the admin confirms, since each
// machine is erased at its next network boot.

import { useState } from "react";
import { FileUp, Plus } from "lucide-react";
import { api } from "./api";
import { machinesFromCsv, type MachineRow } from "./hardwareCsv";
import { fail, Msg, type Flash } from "./pages";
import { Note } from "./ui";
import { t, tn } from "./i18n";

interface ImportResult {
  registered: number;
  existing: number;
  enrolled: number;
  invalid: number;
  rows: { row: number; result: string; error?: string | null }[];
}

/** Why a row registers nothing, in words; null for one that does. */
export function rowProblem(r: ImportResult["rows"][number], row: MachineRow): string | null {
  switch (r.result) {
    case "registered":
      return null;
    case "exists":
      return t("Already registered");
    case "enrolled":
      return t("An enrolled device runs on it: use Reinstall on its page");
    default:
      return row.unknownProfile ? t("No single boot profile is named {name}", { name: row.unknownProfile }) : (r.error ?? r.result);
  }
}

export function HardwareImport({ profiles, onDone }: { profiles: { id: string; name: string }[]; onDone: () => void }) {
  const [fallback, setFallback] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  const [pending, setPending] = useState<{ rows: MachineRow[]; check: ImportResult } | null>(null);
  const [busy, setBusy] = useState(false);

  const send = (rows: MachineRow[], dry_run: boolean) => api.post<ImportResult>("/boot/hosts/import", { machines: rows.map((r) => r.machine), dry_run });

  const choose = async (file: File) => {
    setPending(null);
    setMsg(null);
    let rows: MachineRow[];
    try {
      rows = machinesFromCsv(await file.text(), profiles, fallback);
    } catch {
      setMsg({ error: t("The file needs a serial, uuid or mac column. The first row must name the columns, e.g. serial,mac,profile,hostname.") });
      return;
    }
    if (rows.length === 0) {
      setMsg({ error: t("The file has no machines.") });
      return;
    }
    try {
      setPending({ rows, check: await send(rows, true) });
    } catch (e) {
      setMsg(fail(e));
    }
  };

  const register = async () => {
    if (!pending) return;
    setBusy(true);
    try {
      const r = await send(pending.rows, false);
      setPending(null);
      setMsg(tn(r.registered, "Registered {n} machine. It installs at its next network boot.", "Registered {n} machines. Each installs at its next network boot."));
      onDone();
    } catch (e) {
      setMsg(fail(e));
    }
    setBusy(false);
  };

  const problems = pending?.check.rows.flatMap((r) => {
    const row = pending.rows[r.row];
    const why = rowProblem(r, row);
    return why === null ? [] : [{ row, line: r.row, why }];
  });

  return (
    <>
      <h3>{t("Import from a CSV file")}</h3>
      <p className="hint">
        {t("The first row names the columns: serial, uuid or mac (at least one of them; several MAC addresses separated by ;), profile (a boot profile's name) and hostname. Machines that are already registered, or run an enrolled device, are left as they are. The list is checked and shown first.")}
      </p>
      <div className="row">
        <select aria-label={t("Boot profile for rows that name none")} value={fallback} onChange={(e) => setFallback(e.target.value)}>
          <option value="">{t("Boot profile for rows that name none")}</option>
          {profiles.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
        <label className="button">
          <FileUp aria-hidden="true" />
          {t("Choose CSV file")}
          <input
            type="file"
            accept=".csv,text/csv"
            hidden
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = "";
              if (f) choose(f);
            }}
          />
        </label>
      </div>
      {pending && (
        <>
          <Note>
            {t("Check: {registered} to register, {existing} already registered, {enrolled} enrolled, {invalid} not valid.", {
              registered: pending.check.registered,
              existing: pending.check.existing,
              enrolled: pending.check.enrolled,
              invalid: pending.check.invalid,
            })}
          </Note>
          {problems && problems.length > 0 && (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("Row")}</th>
                    <th>{t("Machine")}</th>
                    <th>{t("Left out because")}</th>
                  </tr>
                </thead>
                <tbody>
                  {problems.map((p) => (
                    <tr key={p.line}>
                      <td>{p.line + 1}</td>
                      <td className="mono">{[p.row.machine.serial, p.row.machine.smbios_uuid, ...p.row.machine.macs].filter(Boolean).join(", ") || "—"}</td>
                      <td>{p.why}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {pending.check.registered > 0 && <Note tone="bad">{t("Each of these machines is erased and installed at its next network boot, with nobody at the keyboard.")}</Note>}
          <div className="row">
            <button className="primary" disabled={busy || pending.check.registered === 0} onClick={register}>
              <Plus aria-hidden="true" />
              {tn(pending.check.registered, "Register {n} machine", "Register {n} machines")}
            </button>
            <button onClick={() => setPending(null)}>{t("Cancel")}</button>
          </div>
        </>
      )}
      <Msg msg={msg} />
    </>
  );
}
