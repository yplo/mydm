// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** Ransomware protection (docs/design/ransomware-protection.md): the Ransomware page with what
 * devices stopped or reported, the same list on a device's page, and the warning on every page
 * while incidents are open. */
import { useEffect, useState } from "react";
import { FileWarning, RefreshCw, Unplug } from "lucide-react";
import { api } from "./api";
import { fmtDateTime, t, tn } from "./i18n";
import { InnerLink, Empty, Note, Section, Status } from "./ui";
import { useKept } from "./place";

export interface Incident {
  verdict: string;
  action: string;
  detail?: string | null;
  blocked: boolean;
  isolated: boolean;
  points: number;
  signs: string[];
  files: number;
  folders: number;
  destroyed: number;
  ending?: string | null;
  examples: string[];
  cpu_percent: number;
  took_ms: number;
  program: {
    path?: string | null;
    file_name?: string | null;
    sha256?: string | null;
    publisher?: string | null;
    package?: string | null;
  };
  script?: string | null;
  parent?: string | null;
  user?: string | null;
}

export interface IncidentRow {
  id: string;
  device_id: string;
  hostname?: string | null;
  platform: string;
  at: string;
  incident: Incident;
  status: string;
  resolution?: string | null;
  note?: string | null;
  resolved_at?: string | null;
  resolved_by?: string | null;
}

interface Answer {
  items: IncidentRow[];
  open: number;
}

const PAGE = 50;
// The page, a device's list and the warning show the same state.
const CHANGED = "mydm-ransomware";
const err = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Why the agent thought so, in words; a sign this console doesn't know is shown as sent. */
export function signText(sign: string): string {
  const m: Record<string, string> = {
    content_destroyed: t("File contents were replaced by scrambled data"),
    decoy_changed: t("A decoy file was changed"),
    new_ending: t("Files got the same new ending"),
    note_in_folders: t("The same message was left in many folders"),
    many_folders: t("Many folders in a short time"),
    high_cpu: t("High CPU use while writing"),
    user_writable_program: t("The program is in a folder the person can write to"),
  };
  return m[sign] ?? sign.replace(/_/g, " ");
}

/** What the agent did about it. */
export function actionText(i: Pick<Incident, "action" | "blocked" | "isolated">): string {
  const done =
    i.action === "stopped"
      ? i.blocked
        ? t("Ended and blocked")
        : t("Ended")
      : i.action === "reported"
        ? t("Only reported")
        : t("Not stopped");
  return i.isolated ? t("{done}; device cut off from the network", { done }) : done;
}

export function resolutionText(r?: string | null): string {
  const m: Record<string, string> = { malicious: t("Ransomware"), false_alarm: t("False alarm"), test: t("Test") };
  return r ? (m[r] ?? r) : "";
}

/** The program's name for a heading: the script where an interpreter ran one. */
export function programName(i: Pick<Incident, "program" | "script">): string {
  const path = i.script ?? i.program.path ?? i.program.file_name ?? t("Unknown program");
  return path.split(/[\\/]/).pop() || path;
}

function One({ row, showDevice, canManage, done }: { row: IncidentRow; showDevice: boolean; canManage: boolean; done: (msg: string) => void }) {
  const i = row.incident;
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const base = `/devices/${row.device_id}/ransomware`;
  const act = async (f: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    try {
      await f();
      done(ok);
    } catch (e) {
      done(err(e));
    } finally {
      setBusy(false);
    }
  };
  const resolve = (resolution: string) => act(() => api.post(`${base}/incidents/${row.id}/resolve`, { resolution, note: note.trim() || null }), t("Resolved."));
  const command = (body: Record<string, unknown>, ok: string) => act(() => api.post(`${base}/actions`, body), ok);
  const facts: [string, string | null | undefined][] = [
    [t("Files changed"), String(i.files)],
    [t("Files destroyed"), String(i.destroyed)],
    [t("Folders"), String(i.folders)],
    [t("Program"), i.program.path ?? i.program.file_name],
    [t("Script"), i.script],
    [t("Publisher"), i.program.publisher ?? i.program.package],
    ["SHA-256", i.program.sha256],
    [t("Started by"), i.parent],
    [t("Account"), i.user],
    [t("CPU"), i.cpu_percent ? `${i.cpu_percent}%` : null],
    [t("New ending"), i.ending],
    [t("Note"), row.note],
  ];
  return (
    <details className="incident" open={row.status === "open"}>
      <summary>
        <strong>{programName(i)}</strong> · {showDevice && <InnerLink href={`#/device/${row.device_id}/ransomware`}>{row.hostname ?? row.device_id.slice(0, 8)}</InnerLink>} {fmtDateTime(row.at)}{" "}
        {row.status === "open" ? <Status value={i.action === "stopped" ? "warning" : "failed"} label={actionText(i)} /> : <Status value="resolved" label={resolutionText(row.resolution)} />}
      </summary>
      {row.status !== "open" && <p>{actionText(i)}</p>}
      {i.verdict === "fast_writer" && <p>{t("It wrote many files very fast with high CPU use, but the files look intact. A backup or a converter does that too.")}</p>}
      {i.detail && <Note tone="bad">{i.detail}</Note>}
      <ul>
        {i.signs.map((s) => (
          <li key={s}>{signText(s)}</li>
        ))}
      </ul>
      <dl className="kv">
        {facts.map(
          ([k, v]) =>
            v && (
              <div key={k}>
                <dt>{k}</dt>
                <dd className="wrap">{v}</dd>
              </div>
            ),
        )}
      </dl>
      {i.examples.length > 0 && (
        <details>
          <summary>{t("Files it changed (examples)")}</summary>
          <ul className="wrap">
            {i.examples.map((e) => (
              <li key={e}>{e}</li>
            ))}
          </ul>
        </details>
      )}
      {canManage && (
        <>
          {row.status === "open" ? (
            <>
              <label>
                {t("Note")} <input maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} />
              </label>
              <div className="buttons">
                <button disabled={busy} onClick={() => resolve("malicious")}>
                  {t("It was ransomware")}
                </button>
                <button disabled={busy} onClick={() => resolve("false_alarm")}>
                  {t("False alarm")}
                </button>
                <button disabled={busy} onClick={() => resolve("test")}>
                  {t("It was a test")}
                </button>
              </div>
            </>
          ) : (
            <p className="muted">
              {t("Resolved by {who}, {when}.", { who: row.resolved_by ?? "—", when: row.resolved_at ? fmtDateTime(row.resolved_at) : "—" })}{" "}
              <button disabled={busy} onClick={() => act(() => api.post(`${base}/incidents/${row.id}/reopen`, {}), t("Open again."))}>
                {t("Reopen")}
              </button>
            </p>
          )}
          <div className="buttons">
            {i.program.sha256 && (
              <button
                disabled={busy}
                onClick={() =>
                  confirm(t("Let {program} run again on this device? Ransomware protection then leaves it alone there, even if it destroys files.", { program: programName(i) })) &&
                  command({ action: "release", sha256: i.program.sha256 }, t("The device releases the program at its next sync."))
                }
              >
                {t("Release program")}
              </button>
            )}
            <button
              className="danger"
              disabled={busy}
              onClick={() =>
                confirm(t("Cut this device off from the network for up to 4 hours? Only the MyDM server stays reachable.")) &&
                command({ action: "isolate", minutes: 240 }, t("The device cuts itself off at its next sync."))
              }
            >
              <Unplug aria-hidden="true" />
              {t("Cut off from the network")}
            </button>
            <button disabled={busy} onClick={() => command({ action: "reconnect" }, t("The device reconnects at its next sync."))}>
              {t("Reconnect")}
            </button>
          </div>
        </>
      )}
    </details>
  );
}

/** The list, of one device or of all. */
export function RansomwareIncidents({ deviceId, canManage }: { deviceId?: string; canManage: boolean }) {
  const [rows, setRows] = useState<IncidentRow[] | null>(null);
  const [more, setMore] = useState(false);
  const [shown, setShown] = useKept("incidents.status", deviceId ? "all" : "open", ["open", "resolved", "all"]);
  const status = shown === "all" ? "" : shown;
  const setStatus = (v: string) => setShown((v || "all") as typeof shown);
  const [msg, setMsg] = useState<string | null>(null);
  const load = (before?: string) => {
    const q = new URLSearchParams({ limit: String(PAGE) });
    if (status) q.set("status", status);
    if (deviceId) q.set("device_id", deviceId);
    if (before) q.set("before", before);
    api
      .get<Answer>(`/ransomware/incidents?${q}`)
      .then((a) => {
        setRows((had) => (before && had ? [...had, ...a.items] : a.items));
        setMore(a.items.length === PAGE);
      })
      .catch((e) => setMsg(err(e)));
  };
  useEffect(() => load(), [status, deviceId]);
  const done = (m: string) => {
    setMsg(m);
    load();
    window.dispatchEvent(new Event(CHANGED));
  };
  return (
    <>
      <div className="buttons">
        <select aria-label={t("Which incidents")} value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="open">{t("Open")}</option>
          <option value="resolved">{t("Resolved")}</option>
          <option value="">{t("All")}</option>
        </select>
        <button onClick={() => load()}>
          <RefreshCw aria-hidden="true" />
          {t("Reload")}
        </button>
      </div>
      {msg && <Note>{msg}</Note>}
      {rows?.length === 0 && <Empty icon={FileWarning}>{status === "open" ? t("No open incidents.") : t("No incidents.")}</Empty>}
      {rows?.map((r) => <One key={`${r.device_id}/${r.id}`} row={r} showDevice={!deviceId} canManage={canManage} done={done} />)}
      {more && rows && <button onClick={() => load(rows[rows.length - 1].at)}>{t("Show more")}</button>}
    </>
  );
}

export function RansomwarePage({ canManage }: { canManage: boolean }) {
  return (
    <Section title={t("Incidents")} icon={FileWarning}>
      <p className="hint">{t("Programs that destroyed many files in a short time. A policy with the setting Ransomware protection turns this on. Restore lost files from a backup: the protection limits the damage, it can't undo it.")}</p>
      <RansomwareIncidents canManage={canManage} />
    </Section>
  );
}

/** On every page while somebody still has to look at an incident. */
export function RansomwareWarning({ route }: { route: string }) {
  const [open, setOpen] = useState(0);
  useEffect(() => {
    let live = true;
    const load = () =>
      api.get<Answer>("/ransomware/incidents?status=open&limit=1").then(
        (a) => live && setOpen(a.open),
        () => undefined,
      );
    void load();
    const every = window.setInterval(load, 60_000);
    window.addEventListener(CHANGED, load);
    return () => {
      live = false;
      window.clearInterval(every);
      window.removeEventListener(CHANGED, load);
    };
  }, [route]);
  if (open === 0 || route.startsWith("ransomware")) return null;
  return (
    <Note tone="bad">
      <strong>{tn(open, "A device reported possible ransomware", "{n} open reports of possible ransomware")}</strong> <a href="#/ransomware">{t("Look at them")}</a>
    </Note>
  );
}
