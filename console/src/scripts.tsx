// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Remote scripts (docs/design/remote-commands-and-scripts.md): the script library with versions and
// second-admin approval, running a script or a free command on a device or a group, run history
// with output, the Scripts section of a device page and the script picker of the policy form
// (x-editor "script" in mdm.script@1).

import { Fragment, useState, type FormEvent } from "react";
import { CheckCircle2, FileCode, History, Play, Plus, SquareTerminal, XCircle } from "lucide-react";
import { api, ApiError, type Group } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, PlatformIcon, platformLabel, Empty, Note, ObjLink, Section, Status } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";
import { usePaged } from "./readable";

export interface Script {
  id: string;
  name: string;
  description: string;
  kind: string;
  platform: string;
  created_by: string;
  created_at: string;
  archived_at?: string | null;
  latest_version?: number | null;
  approved_version?: number | null;
}

export interface ScriptVersion {
  script_id: string;
  version: number;
  sha256: string;
  size: number;
  interpreter: string;
  run_as: string;
  timeout_secs: number;
  output_limit_bytes: number;
  args: string[];
  note: string;
  secret_hints: string[];
  created_by: string;
  created_at: string;
  status: string;
  approved_by?: string | null;
  approved_at?: string | null;
  rejected_by?: string | null;
  decision_note?: string | null;
}

export interface ScriptRun {
  run_id: string;
  device_id: string;
  script_id: string;
  script_version: number;
  trigger: string;
  job_id?: string | null;
  args: string[];
  run_as: string;
  user_name?: string | null;
  state: string;
  requested_by?: string | null;
  queued_at: string;
  started_at?: string | null;
  finished_at?: string | null;
  exit_code?: number | null;
  stdout_bytes?: number | null;
  stderr_bytes?: number | null;
  stdout_truncated: boolean;
  stderr_truncated: boolean;
  detail?: string | null;
  script_name?: string | null;
  device_name?: string | null;
}

interface RunAnswer {
  job_id?: string | null;
  runs: { run_id: string; device_id: string }[];
  skipped: { device_id: string; reason: string }[];
  status?: string;
}

type Go = (route: string) => void;

/** The permissions the pages below look at (the server checks again on every request). */
export interface ScriptPerms {
  view: boolean;
  edit: boolean;
  run: boolean;
  adhoc: boolean;
  approve: boolean;
  output: boolean;
}

const PLATFORMS = ["windows", "linux", "freebsd"];
const INTERPRETERS: Record<string, string[]> = {
  windows: ["powershell", "pwsh", "cmd", "python3"],
  linux: ["sh", "bash", "python3", "pwsh"],
  freebsd: ["sh", "bash", "python3"],
};
const INTERPRETER_LABEL: Record<string, string> = {
  powershell: "Windows PowerShell", // i18n-ignore
  pwsh: "PowerShell 7", // i18n-ignore
  cmd: "cmd.exe",
  sh: "sh",
  bash: "bash",
  python3: "Python 3", // i18n-ignore
};

function runStateTone(s: string): string {
  if (s === "succeeded") return "done";
  if (s === "queued" || s === "sent" || s === "running" || s === "pending_approval") return "pending";
  if (s === "cancelled" || s === "skipped" || s === "expired") return "retired";
  return "failed";
}

const STATE_LABEL: Record<string, string> = {
  pending_approval: t("Waiting for approval"),
  queued: t("Queued"),
  sent: t("Sent"),
  running: t("Running"),
  succeeded: t("Succeeded"),
  failed: t("Failed"),
  timed_out: t("Timed out"),
  cancelled: t("Cancelled"),
  skipped: t("Skipped"),
  expired: t("Expired"),
  rejected: t("Rejected"),
  unsupported: t("Not supported"),
  unknown: t("Unknown"),
};

const TRIGGER_LABEL: Record<string, string> = {
  manual: t("On demand"),
  once: t("Once"),
  startup: t("At startup"),
  login: t("At sign-in"),
  schedule: t("Schedule"),
};

function durationOf(r: ScriptRun): string | null {
  if (!r.started_at || !r.finished_at) return null;
  const s = Math.max(0, Math.round((Date.parse(r.finished_at) - Date.parse(r.started_at)) / 1000));
  return s < 60 ? tn(s, "{n} second", "{n} seconds") : t("{m} min {s} s", { m: Math.floor(s / 60), s: s % 60 });
}

/** What happened, in one line. */
export function runSummary(r: ScriptRun): string {
  const parts: string[] = [];
  if (r.exit_code !== null && r.exit_code !== undefined) parts.push(t("exit {code}", { code: r.exit_code }));
  const d = durationOf(r);
  if (d) parts.push(d);
  if (r.user_name) parts.push(t("as {user}", { user: r.user_name }));
  if (r.detail) parts.push(r.detail);
  return parts.join(" · ");
}

/** The fields of a script version: body, interpreter, run-as context, limits and arguments. */
interface Draft {
  body: string;
  interpreter: string;
  run_as: string;
  timeout_secs: number;
  output_kib: number;
  args: string;
  note: string;
}

function emptyDraft(platform: string): Draft {
  return { body: "", interpreter: INTERPRETERS[platform]?.[0] ?? "sh", run_as: "system", timeout_secs: 600, output_kib: 64, args: "", note: "" };
}

function draftBody(d: Draft, confirm: boolean) {
  return {
    body: d.body,
    interpreter: d.interpreter,
    run_as: d.run_as,
    timeout_secs: d.timeout_secs,
    output_limit_bytes: d.output_kib * 1024,
    args: d.args.split("\n").map((a) => a.trim()).filter(Boolean),
    note: d.note || undefined,
    confirm_secrets: confirm || undefined,
  };
}

/** A save the server refused because the body looks like it holds a password or key (409). */
function secretWarning(e: unknown): boolean {
  return e instanceof ApiError && e.status === 409 && /secret|password|key|token/i.test(e.message);
}

function DraftFields({ platform, d, set, withNote = true }: { platform: string; d: Draft; set: (d: Draft) => void; withNote?: boolean }) {
  return (
    <>
      <div className="row">
        <label className="stacked">
          <span className="label">{t("Interpreter")}</span>
          <select value={d.interpreter} onChange={(e) => set({ ...d, interpreter: e.target.value })}>
            {(INTERPRETERS[platform] ?? []).map((i) => (
              <option key={i} value={i}>
                {INTERPRETER_LABEL[i] ?? i}
              </option>
            ))}
          </select>
        </label>
        <label className="stacked">
          <span className="label">{t("Runs as")}</span>
          <select value={d.run_as} onChange={(e) => set({ ...d, run_as: e.target.value })}>
            <option value="system">{platform === "windows" ? t("SYSTEM") : t("root")}</option>
            <option value="user">{t("Each signed-in user")}</option>
          </select>
        </label>
        <label className="stacked">
          <span className="label">{t("Time limit (seconds)")}</span>
          <input type="number" min={10} max={86400} value={d.timeout_secs} onChange={(e) => set({ ...d, timeout_secs: Number(e.target.value) })} />
        </label>
        <label className="stacked">
          <span className="label">{t("Output kept per stream (KiB)")}</span>
          <input type="number" min={1} max={1024} value={d.output_kib} onChange={(e) => set({ ...d, output_kib: Number(e.target.value) })} />
        </label>
      </div>
      <label className="field">
        <span className="label">{t("Script")}</span>
        <textarea className="mono" rows={12} spellCheck={false} value={d.body} onChange={(e) => set({ ...d, body: e.target.value })} />
      </label>
      <label className="field">
        <span className="label">
          {t("Arguments")}
          <small className="hint">{t("One per line. Never put passwords or keys here: arguments and scripts are visible to admins and on the device.")}</small>
        </span>
        <textarea className="mono" rows={2} value={d.args} onChange={(e) => set({ ...d, args: e.target.value })} />
      </label>
      {withNote && <input placeholder={t("What changed (shown to the approver)")} value={d.note} maxLength={2000} onChange={(e) => set({ ...d, note: e.target.value })} />}
    </>
  );
}

/** Ask once more when the server thinks the body holds a secret. */
function SecretConfirm({ show, onConfirm }: { show: boolean; onConfirm: () => void }) {
  if (!show) return null;
  return (
    <Note tone="bad">
      {t("This script looks like it contains a password, key or token. Scripts are stored and sent to devices as they are, and admins can read them. Remove the secret, or save anyway.")}{" "}
      <button type="button" onClick={onConfirm}>
        {t("Save anyway")}
      </button>
    </Note>
  );
}

/** New library script. */
function NewScript({ onDone }: { onDone: (id: string) => void }) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [platform, setPlatform] = useState("windows");
  const [d, setD] = useState<Draft>(emptyDraft("windows"));
  const [msg, setMsg] = useState<Flash>(null);
  const [secret, setSecret] = useState(false);
  const save = async (confirm: boolean) => {
    try {
      const r = await api.post<{ script: Script; version: ScriptVersion }>("/scripts", { name: name.trim(), description, platform, ...draftBody(d, confirm) });
      setSecret(false);
      onDone(r.script.id);
    } catch (e) {
      if (secretWarning(e)) setSecret(true);
      else setMsg(fail(e));
    }
  };
  return (
    <form
      className="stack"
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        save(false);
      }}
    >
      <div className="row">
        <input placeholder={t("Name")} value={name} maxLength={200} onChange={(e) => setName(e.target.value)} />
        <select
          value={platform}
          aria-label={t("Platform")}
          onChange={(e) => {
            setPlatform(e.target.value);
            setD({ ...d, interpreter: INTERPRETERS[e.target.value][0] });
          }}
        >
          {PLATFORMS.map((p) => (
            <option key={p} value={p}>
              {platformLabel(p)}
            </option>
          ))}
        </select>
      </div>
      <input placeholder={t("Description (optional)")} value={description} maxLength={2000} onChange={(e) => setDescription(e.target.value)} />
      <DraftFields platform={platform} d={d} set={setD} withNote={false} />
      <SecretConfirm show={secret} onConfirm={() => save(true)} />
      <Msg msg={msg} />
      <div>
        <button className="primary" type="submit" disabled={!name.trim() || !d.body.trim()}>
          <Plus size={16} aria-hidden="true" /> {t("Add script")}
        </button>
      </div>
    </form>
  );
}

/** Pick one device or one group to run on. */
function TargetPicker({ value, onChange, fixedDevice }: { value: { device_id?: string; group_id?: string }; onChange: (v: { device_id?: string; group_id?: string }) => void; fixedDevice?: string }) {
  const [groups] = useLoad<Group[]>(fixedDevice ? null : "/device-groups");
  if (fixedDevice) return null;
  return (
    <div className="row">
      <select value={value.group_id ?? ""} aria-label={t("Group")} onChange={(e) => onChange(e.target.value ? { group_id: e.target.value } : {})}>
        <option value="">{t("Run on a device (enter its ID) or pick a group…")}</option>
        {(groups ?? []).map((g) => (
          <option key={g.id} value={g.id}>
            {g.name}
          </option>
        ))}
      </select>
      {!value.group_id && <input className="mono" placeholder={t("Device ID")} value={value.device_id ?? ""} onChange={(e) => onChange({ device_id: e.target.value.trim() || undefined })} />}
    </div>
  );
}

function runMessage(r: RunAnswer): string {
  const sent = tn(r.runs.length, "Sent to {n} device.", "Sent to {n} devices.");
  const skipped = r.skipped.length ? " " + tn(r.skipped.length, "{n} device skipped (other platform or not supported).", "{n} devices skipped (other platform or not supported).") : "";
  const wait = r.status === "pending_approval" ? " " + t("It runs once a second admin approves it.") : "";
  return sent + skipped + wait;
}

/** Run an approved library script now, on a device or a group. */
export function RunScriptForm({ script, deviceId, onDone }: { script?: Script; deviceId?: string; onDone: () => void }) {
  const [scripts] = useLoad<{ items: Script[] }>(script ? null : "/scripts");
  const [pick, setPick] = useState(script?.id ?? "");
  const [target, setTarget] = useState<{ device_id?: string; group_id?: string }>(deviceId ? { device_id: deviceId } : {});
  const [args, setArgs] = useState("");
  const [whenAllowed, setWhenAllowed] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const chosen = script ?? scripts?.items.find((s) => s.id === pick);
  const runnable = (scripts?.items ?? []).filter((s) => s.approved_version);
  const go = async (e: FormEvent) => {
    e.preventDefault();
    if (!chosen) return;
    try {
      const a = args.split("\n").map((x) => x.trim()).filter(Boolean);
      const r = await api.post<RunAnswer>(`/scripts/${chosen.id}/run`, { ...target, args: a.length ? a : undefined, when: whenAllowed ? "allowed" : "now" });
      setMsg(runMessage(r));
      onDone();
    } catch (er) {
      setMsg(fail(er));
    }
  };
  return (
    <form className="stack" onSubmit={go}>
      {!script && (
        <select value={pick} aria-label={t("Script")} onChange={(e) => setPick(e.target.value)}>
          <option value="">{t("Pick an approved script…")}</option>
          {runnable.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name} ({platformLabel(s.platform)}, v{s.approved_version})
            </option>
          ))}
        </select>
      )}
      <TargetPicker value={target} onChange={setTarget} fixedDevice={deviceId} />
      <textarea className="mono" rows={2} placeholder={t("Arguments, one per line (empty: the version's own)")} value={args} onChange={(e) => setArgs(e.target.value)} />
      <label className="check">
        <input type="checkbox" checked={whenAllowed} onChange={(e) => setWhenAllowed(e.target.checked)} /> {t("Wait for the device's allowed hours")}
      </label>
      <Msg msg={msg} />
      <div>
        <button className="primary" type="submit" disabled={!chosen || !chosen.approved_version || (!target.device_id && !target.group_id)}>
          <Play size={16} aria-hidden="true" /> {t("Run now")}
        </button>
      </div>
    </form>
  );
}

/** Type a command and run it once (kept as a one-off script; needs `script.run_adhoc`). */
export function RunCommandForm({ deviceId, platform, onDone }: { deviceId?: string; platform?: string; onDone: () => void }) {
  const [plat, setPlat] = useState(platform ?? "windows");
  const [d, setD] = useState<Draft>({ ...emptyDraft(platform ?? "windows"), timeout_secs: 300 });
  const [target, setTarget] = useState<{ device_id?: string; group_id?: string }>(deviceId ? { device_id: deviceId } : {});
  const [msg, setMsg] = useState<Flash>(null);
  const [secret, setSecret] = useState(false);
  const send = async (confirm: boolean) => {
    const path = target.group_id ? `/device-groups/${target.group_id}/run-command` : `/devices/${target.device_id}/run-command`;
    try {
      const r = await api.post<RunAnswer>(path, draftBody(d, confirm));
      setSecret(false);
      setMsg(runMessage(r));
      setD({ ...d, body: "" });
      onDone();
    } catch (e) {
      if (secretWarning(e)) setSecret(true);
      else setMsg(fail(e));
    }
  };
  return (
    <form
      className="stack"
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        send(false);
      }}
    >
      <p className="hint">{t("A free command runs once and is kept with its output in the run history. Group runs reach only devices of the interpreter's platform.")}</p>
      {!platform && (
        <select
          value={plat}
          aria-label={t("Platform")}
          onChange={(e) => {
            setPlat(e.target.value);
            setD({ ...d, interpreter: INTERPRETERS[e.target.value][0] });
          }}
        >
          {PLATFORMS.map((p) => (
            <option key={p} value={p}>
              {platformLabel(p)}
            </option>
          ))}
        </select>
      )}
      <TargetPicker value={target} onChange={setTarget} fixedDevice={deviceId} />
      <DraftFields platform={plat} d={d} set={setD} withNote={false} />
      <SecretConfirm show={secret} onConfirm={() => send(true)} />
      <Msg msg={msg} />
      <div>
        <button className="primary" type="submit" disabled={!d.body.trim() || (!target.device_id && !target.group_id)}>
          <SquareTerminal size={16} aria-hidden="true" /> {t("Run command")}
        </button>
      </div>
    </form>
  );
}

/** One run's output, fetched when opened (each view is audited). */
function RunOutput({ runId }: { runId: string }) {
  const [r, err] = useLoad<{ run: ScriptRun; stdout?: string | null; stderr?: string | null; output?: string }>(`/scripts/runs/${runId}`);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!r) return null;
  if (r.stdout === undefined && r.output === undefined) return <p className="hint">{t("Your role can't see script output.")}</p>;
  if (r.output) return <p className="hint">{t("No output was kept for this run.")}</p>;
  return (
    <div className="stack">
      {r.stdout ? (
        <>
          <strong>{t("Output")}</strong>
          <pre className="small-text">{r.stdout}</pre>
        </>
      ) : null}
      {r.stderr ? (
        <>
          <strong>{t("Errors")}</strong>
          <pre className="small-text">{r.stderr}</pre>
        </>
      ) : null}
      {!r.stdout && !r.stderr && <p className="hint">{t("The script printed nothing.")}</p>}
      {(r.run.stdout_truncated || r.run.stderr_truncated) && <p className="hint">{t("The output was cut to the run's limit: the start and the last 4 KiB are kept.")}</p>}
    </div>
  );
}

/** Run history for a device, a script or everything. */
export function RunsTable({ query, go, showDevice = true, showScript = true, canOutput, canCancel, reloadKey = 0 }: { query: string; go?: Go; showDevice?: boolean; showScript?: boolean; canOutput: boolean; canCancel: boolean; reloadKey?: number }) {
  const [data, err, reload] = useLoad<{ items: ScriptRun[]; counts?: Record<string, number> | null }>(`/scripts/runs?limit=200${query}`, [reloadKey]);
  const [open, setOpen] = useState<string | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const paged = usePaged(data?.items, "scriptRuns");
  const cancel = async (r: ScriptRun) => {
    try {
      await api.post(`/scripts/runs/${r.run_id}/cancel`);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  if (err) return <Note tone="bad">{err}</Note>;
  if (data && data.items.length === 0) return <Empty icon={History}>{t("No script runs yet.")}</Empty>;
  return (
    <>
      <Msg msg={msg} />
      <table>
        <thead>
          <tr>
            {showDevice && <th>{t("Device")}</th>}
            {showScript && <th>{t("Script")}</th>}
            <th>{t("Trigger")}</th>
            <th>{t("Queued")}</th>
            <th>{t("State")}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {paged.page.map((r) => (
            <Fragment key={r.run_id}>
              <tr>
                {showDevice && (
                  <td>
                    {go ? (
                      <InnerLink href={`#/device/${r.device_id}`}>
                        {r.device_name ?? r.device_id.slice(0, 8)}
                      </InnerLink>
                    ) : (
                      (r.device_name ?? r.device_id.slice(0, 8))
                    )}
                  </td>
                )}
                {showScript && (
                  <td>
                    {go ? (
                      <InnerLink href={`#/script/${r.script_id}`}>
                        {r.script_name ?? r.script_id.slice(0, 8)}
                      </InnerLink>
                    ) : (
                      r.script_name
                    )}{" "}
                    <span className="muted small-text">v{r.script_version}</span>
                  </td>
                )}
                <td>
                  {TRIGGER_LABEL[r.trigger] ?? r.trigger}
                  {r.requested_by && <div className="muted small-text">{r.requested_by}</div>}
                </td>
                <td className="small-text">{fmtDateTime(r.queued_at)}</td>
                <td>
                  <Status value={runStateTone(r.state)} label={STATE_LABEL[r.state] ?? r.state} />
                  <div className="muted small-text">{runSummary(r)}</div>
                </td>
                <td>
                  {canOutput && r.finished_at && (
                    <button type="button" onClick={() => setOpen(open === r.run_id ? null : r.run_id)}>
                      {open === r.run_id ? t("Hide output") : t("Show output")}
                    </button>
                  )}
                  {canCancel && r.state === "pending_approval" && (
                    <button type="button" onClick={() => cancel(r)}>
                      {t("Cancel")}
                    </button>
                  )}
                </td>
              </tr>
              {open === r.run_id && (
                <tr>
                  <td colSpan={6}>
                    <RunOutput runId={r.run_id} />
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
      {paged.pager}
    </>
  );
}

function VersionStatus({ v }: { v: ScriptVersion }) {
  const label: Record<string, string> = {
    pending_approval: t("Waiting for approval"),
    approved: t("Approved"),
    rejected: t("Rejected"),
    retired: t("Replaced"),
  };
  const tone = v.status === "approved" ? "active" : v.status === "pending_approval" ? "pending" : v.status === "rejected" ? "failed" : "retired";
  return <Status value={tone} label={label[v.status] ?? v.status} />;
}

/** Versions waiting for a second admin, with approve and reject. */
function Approvals({ onChange }: { onChange: () => void }) {
  const [data, err, reload] = useLoad<{ items: { script: Script; version: ScriptVersion }[] }>("/scripts/pending-approvals");
  const [msg, setMsg] = useState<Flash>(null);
  const [body, setBody] = useState<Record<string, string>>({});
  const decide = async (s: Script, v: ScriptVersion, ok: boolean) => {
    try {
      const r = await api.post<{ runs_sent: number }>(`/scripts/${s.id}/versions/${v.version}/${ok ? "approve" : "reject"}`);
      setMsg(ok ? t("Approved {name} version {version}.", { name: s.name, version: v.version }) + (r.runs_sent ? " " + tn(r.runs_sent, "{n} waiting run sent.", "{n} waiting runs sent.") : "") : t("Rejected {name} version {version}.", { name: s.name, version: v.version }));
      reload();
      onChange();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const show = async (s: Script, v: ScriptVersion) => {
    const key = `${s.id}/${v.version}`;
    try {
      const r = await api.get<{ body: string }>(`/scripts/${s.id}/versions/${v.version}`);
      setBody({ ...body, [key]: r.body });
    } catch (e) {
      setMsg(fail(e));
    }
  };
  if (err) return <Note tone="bad">{err}</Note>;
  if (!data || data.items.length === 0) return null;
  return (
    <Section title={t("Waiting for a second admin ({n})", { n: data.items.length })} icon={CheckCircle2}>
      <p className="hint">{t("Read the script before you approve it: once approved it can run as SYSTEM or root on every device in scope. The author can't approve their own script.")}</p>
      <Msg msg={msg} />
      {data.items.map(({ script: s, version: v }) => {
        const key = `${s.id}/${v.version}`;
        return (
          <div key={key} className="script-card stack">
            <div className="row">
              <PlatformIcon platform={s.platform} />
              <strong>{s.kind === "adhoc" ? t("Free command") : s.name}</strong>
              <span className="muted">
                {t("version {version} by {who}, {when}", { version: v.version, who: v.created_by, when: fmtDateTime(v.created_at) })}
              </span>
            </div>
            <div className="muted small-text">
              {INTERPRETER_LABEL[v.interpreter] ?? v.interpreter} · {v.run_as === "user" ? t("each signed-in user") : s.platform === "windows" ? t("SYSTEM") : t("root")}
              {" · SHA-256 " /* i18n-ignore */}
              <span className="mono">{v.sha256.slice(0, 16)}…</span>
            </div>
            {v.note && <div>{v.note}</div>}
            {v.secret_hints.length > 0 && <Note tone="bad">{t("Saved although it looks like it contains a secret.")}</Note>}
            {body[key] !== undefined ? (
              <pre className="small-text">{body[key]}</pre>
            ) : (
              <div>
                <button type="button" onClick={() => show(s, v)}>
                  {t("Show the script")}
                </button>
              </div>
            )}
            <div className="row">
              <button className="primary" type="button" disabled={body[key] === undefined} onClick={() => decide(s, v, true)}>
                <CheckCircle2 size={16} aria-hidden="true" /> {t("Approve")}
              </button>
              <button type="button" onClick={() => decide(s, v, false)}>
                <XCircle size={16} aria-hidden="true" /> {t("Reject")}
              </button>
            </div>
          </div>
        );
      })}
    </Section>
  );
}

/** The Scripts page: approvals, the library, free commands and every run. */
export function ScriptsPage({ go, perms }: { go: Go; perms: ScriptPerms }) {
  const [data, err, reload] = useLoad<{ items: Script[] }>("/scripts");
  const [adding, setAdding] = useState(false);
  const [tick, setTick] = useState(0);
  const paged = usePaged(data?.items, "scripts");
  return (
    <>
      {perms.approve && <Approvals onChange={() => (reload(), setTick(tick + 1))} />}
      <Section
        title={t("Library")}
        icon={FileCode}
        actions={
          perms.edit && (
            <button type="button" onClick={() => setAdding(!adding)}>
              <Plus size={16} aria-hidden="true" /> {adding ? t("Close") : t("New script")}
            </button>
          )
        }
      >
        <p className="hint">{t("Scripts run on Windows, Linux and FreeBSD devices, on demand from here or through a policy (once, at startup, at sign-in or on a schedule). Android devices don't run scripts.")}</p>
        {adding && (
          <NewScript
            onDone={(id) => {
              setAdding(false);
              go(`script/${id}`);
            }}
          />
        )}
        {err && <Note tone="bad">{err}</Note>}
        {data && data.items.length === 0 && <Empty icon={FileCode}>{t("No scripts yet.")}</Empty>}
        {data && data.items.length > 0 && (
          <>
            <table>
              <thead>
                <tr>
                  <th>{t("Name")}</th>
                  <th>{t("Platform")}</th>
                  <th>{t("Version")}</th>
                  <th>{t("Created")}</th>
                </tr>
              </thead>
              <tbody>
                {paged.page.map((s) => (
                  <tr key={s.id} className="click" onClick={() => go(`script/${s.id}`)}>
                    <td>
                      <strong>
                        <ObjLink kind="script" id={s.id}>
                          {s.name}
                        </ObjLink>
                      </strong>
                      {s.description && <div className="muted small-text">{s.description}</div>}
                    </td>
                    <td>
                      <PlatformIcon platform={s.platform} /> {platformLabel(s.platform)}
                    </td>
                    <td>
                      {s.approved_version ? t("v{version} approved", { version: s.approved_version }) : t("none approved yet")}
                      {s.latest_version && s.latest_version !== s.approved_version ? <div className="muted small-text">{t("v{version} waiting", { version: s.latest_version })}</div> : null}
                    </td>
                    <td className="small-text">
                      {fmtDateTime(s.created_at)}
                      <div className="muted">{s.created_by}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {paged.pager}
          </>
        )}
      </Section>
      {perms.run && (
        <Section title={t("Run a script")} icon={Play}>
          <RunScriptForm onDone={() => setTick(tick + 1)} />
        </Section>
      )}
      {perms.adhoc && (
        <Section title={t("Run a command")} icon={SquareTerminal}>
          <RunCommandForm onDone={() => setTick(tick + 1)} />
        </Section>
      )}
      <Section title={t("Run history")} icon={History}>
        <RunsTable query="" go={go} canOutput={perms.output} canCancel={perms.run} reloadKey={tick} />
      </Section>
    </>
  );
}

/** One script: its versions with their bodies, a new version, running it and its runs. */
export function ScriptDetail({ id, go, perms }: { id: string; go: Go; perms: ScriptPerms }) {
  const [data, err, reload] = useLoad<{ script: Script; versions: ScriptVersion[] }>(`/scripts/${id}`);
  const [shown, setShown] = useState<{ version: number; body: string } | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [secret, setSecret] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const [tick, setTick] = useState(0);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!data) return null;
  const s = data.script;
  const open = async (v: ScriptVersion, edit: boolean) => {
    try {
      const r = await api.get<{ body: string }>(`/scripts/${id}/versions/${v.version}`);
      if (edit)
        setDraft({ body: r.body, interpreter: v.interpreter, run_as: v.run_as, timeout_secs: v.timeout_secs, output_kib: Math.max(1, Math.round(v.output_limit_bytes / 1024)), args: (v.args ?? []).join("\n"), note: "" });
      else setShown({ version: v.version, body: r.body });
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const saveVersion = async (confirm: boolean) => {
    if (!draft) return;
    try {
      const v = await api.post<ScriptVersion>(`/scripts/${id}/versions`, draftBody(draft, confirm));
      setDraft(null);
      setSecret(false);
      setMsg(v.status === "pending_approval" ? t("Version {version} saved. It runs once a second admin approves it.", { version: v.version }) : t("Version {version} saved and approved.", { version: v.version }));
      reload();
    } catch (e) {
      if (secretWarning(e)) setSecret(true);
      else setMsg(fail(e));
    }
  };
  const archive = async () => {
    try {
      await api.del(`/scripts/${id}`);
      go("scripts");
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <>
      <Section
        title={
          <>
            <PlatformIcon platform={s.platform} /> {s.kind === "adhoc" ? t("Free command") : s.name}
          </>
        }
        icon={FileCode}
        actions={
          perms.edit &&
          !s.archived_at && (
            <button type="button" onClick={archive}>
              {t("Archive")}
            </button>
          )
        }
      >
        {s.description && <p>{s.description}</p>}
        {s.archived_at && <Note>{t("Archived {when}. Policies that still name it keep their last approved version.", { when: fmtDateTime(s.archived_at) })}</Note>}
        <Msg msg={msg} />
        <table>
          <thead>
            <tr>
              <th>{t("Version")}</th>
              <th>{t("Interpreter")}</th>
              <th>{t("Runs as")}</th>
              <th>{t("Saved")}</th>
              <th>{t("State")}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {data.versions.map((v) => (
              <tr key={v.version}>
                <td>
                  v{v.version}
                  {v.note && <div className="muted small-text">{v.note}</div>}
                </td>
                <td>{INTERPRETER_LABEL[v.interpreter] ?? v.interpreter}</td>
                <td>{v.run_as === "user" ? t("each signed-in user") : s.platform === "windows" ? t("SYSTEM") : t("root")}</td>
                <td className="small-text">
                  {fmtDateTime(v.created_at)}
                  <div className="muted">{v.created_by}</div>
                </td>
                <td>
                  <VersionStatus v={v} />
                  {v.approved_by && <div className="muted small-text">{t("approved by {who}", { who: v.approved_by })}</div>}
                  {v.rejected_by && <div className="muted small-text">{t("rejected by {who}", { who: v.rejected_by })}</div>}
                </td>
                <td>
                  <button type="button" onClick={() => open(v, false)}>
                    {t("Show")}
                  </button>
                  {perms.edit && !s.archived_at && s.kind === "library" && (
                    <button type="button" onClick={() => open(v, true)}>
                      {t("Edit as new version")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {shown && (
          <div className="stack">
            <strong>{t("Version {version}", { version: shown.version })}</strong>
            <pre className="small-text">{shown.body}</pre>
          </div>
        )}
      </Section>
      {draft && (
        <Section title={t("New version")} icon={Plus}>
          <form
            className="stack"
            onSubmit={(e: FormEvent) => {
              e.preventDefault();
              saveVersion(false);
            }}
          >
            <DraftFields platform={s.platform} d={draft} set={setDraft} />
            <SecretConfirm show={secret} onConfirm={() => saveVersion(true)} />
            <div className="row">
              <button className="primary" type="submit" disabled={!draft.body.trim()}>
                {t("Save version")}
              </button>
              <button type="button" onClick={() => setDraft(null)}>
                {t("Cancel")}
              </button>
            </div>
          </form>
        </Section>
      )}
      {perms.run && s.kind === "library" && !s.archived_at && (
        <Section title={t("Run now")} icon={Play}>
          {s.approved_version ? <RunScriptForm script={s} onDone={() => setTick(tick + 1)} /> : <p className="hint">{t("A script runs once one of its versions is approved.")}</p>}
        </Section>
      )}
      <Section title={t("Runs")} icon={History}>
        <RunsTable query={`&script_id=${id}`} go={go} showScript={false} canOutput={perms.output} canCancel={perms.run} reloadKey={tick} />
      </Section>
    </>
  );
}

/** The Scripts section of a Windows, Linux or FreeBSD device page. */
export function DeviceScripts({ deviceId, platform, perms, go }: { deviceId: string; platform: string; perms: ScriptPerms; go?: Go }) {
  const [tick, setTick] = useState(0);
  const [mode, setMode] = useState<"" | "script" | "command">("");
  return (
    <>
      <div className="row">
        {perms.run && (
          <button type="button" onClick={() => setMode(mode === "script" ? "" : "script")}>
            <Play size={16} aria-hidden="true" /> {t("Run a script")}
          </button>
        )}
        {perms.adhoc && (
          <button type="button" onClick={() => setMode(mode === "command" ? "" : "command")}>
            <SquareTerminal size={16} aria-hidden="true" /> {t("Run a command")}
          </button>
        )}
      </div>
      {mode === "script" && <RunScriptForm deviceId={deviceId} onDone={() => setTick(tick + 1)} />}
      {mode === "command" && <RunCommandForm deviceId={deviceId} platform={platform} onDone={() => setTick(tick + 1)} />}
      <RunsTable query={`&device_id=${deviceId}`} go={go} showDevice={false} canOutput={perms.output} canCancel={perms.run} reloadKey={tick} />
    </>
  );
}

/** x-editor "script" (mdm.script@1's `script`): pick a library script; the server fills in the rest at publish. */
export function ScriptPicker({ value, onChange }: { value: unknown; onChange: (v: { id: string; version: number; name: string }) => void }) {
  const [data] = useLoad<{ items: Script[] }>("/scripts");
  const cur = (value && typeof value === "object" ? value : {}) as { id?: string; version?: number; name?: string };
  const runnable = (data?.items ?? []).filter((s) => s.approved_version);
  return (
    <fieldset>
      <legend>{t("Script")}</legend>
      <select
        value={cur.id ?? ""}
        onChange={(e) => {
          const s = runnable.find((x) => x.id === e.target.value);
          if (s) onChange({ id: s.id, version: s.approved_version!, name: s.name });
        }}
      >
        <option value="">{t("Pick an approved script…")}</option>
        {runnable.map((s) => (
          <option key={s.id} value={s.id}>
            {s.name} ({platformLabel(s.platform)}, v{s.approved_version})
          </option>
        ))}
      </select>
      {cur.id && (
        <p className="hint">
          {t("Runs version {version}. Publish the policy again after approving a newer version to move devices to it.", { version: cur.version ?? "?" })}
        </p>
      )}
      {data && runnable.length === 0 && <p className="hint">{t("No approved scripts yet. Add them on the Scripts page.")}</p>}
    </fieldset>
  );
}
