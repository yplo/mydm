// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Staging machines on the Sites page (docs/design/network-edge-and-staging-sites.md, "Remote
// staging: design (phase 2)"): pairing a remote staging machine (its one-time join token shown
// once), its results bundle keys, exporting a signed work bundle, importing a results bundle in
// fixed-size parts (resumable: picking the same file again sends only the missing parts) and the
// log of exchanged bundles. API: /api/v1/staging-machines (mdm-api/src/staging_machines.rs).

import { useEffect, useRef, useState } from "react";
import { Copy, Download, FileUp, KeyRound, Plus, RefreshCw, ServerCog, Trash2, X } from "lucide-react";
import { api, postBlob } from "./api";
import { useLoad } from "./pages";
import { formatBytes } from "./readable";
import { Empty, Note, Section, Status } from "./ui";
import { fmtDateTime, t } from "./i18n";

interface BundleKey {
  kid: string;
  status: string;
  created_at: string;
  activated_at?: string | null;
  retired_at?: string | null;
}

interface Machine {
  id: string;
  name: string;
  status: string;
  join_expires_at?: string | null;
  joined_at?: string | null;
  last_seen_at?: string | null;
  last_results_number: number;
  last_work_number: number;
  version?: string | null;
  keys: BundleKey[];
}

/** What adding a machine (or a new join token) answers: the setup file holds the token. */
interface Added {
  machine: Machine;
  join_token: string;
  join_expires_at?: string;
  setup: Record<string, unknown>;
}

/** Save the setup file (it holds the one-time join token). */
function saveSetup(a: Added) {
  const blob = new Blob([JSON.stringify(a.setup, null, 2)], { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `mydm-staging-${a.machine.name.replace(/[^A-Za-z0-9_-]/g, "-")}.json`;
  link.click();
  URL.revokeObjectURL(link.href);
}

/** The setup file and token of a new machine, shown once, with what to do on the machine. */
function SetupNote({ added }: { added: Added }) {
  return (
    <Note tone="ok">
      {t("Setup file for {name}, offered only now. It holds the one-time join token (valid until {time}): keep it secret.", {
        name: added.machine.name,
        time: fmtDateTime(added.join_expires_at ?? null),
      })}
      <div className="row wrap">
        <button className="primary" onClick={() => saveSetup(added)}>
          <Download size={14} /> {t("Download setup file")}
        </button>
        <button className="secondary" onClick={() => void navigator.clipboard?.writeText(added.join_token)}>
          <Copy size={14} /> {t("Copy join token")}
        </button>
      </div>
      <span className="muted">
        {t("On the staging machine run mdm-staging setup with this file. Connected over HTTPS it pairs by itself; air-gapped it writes a join request file: bring that back and import it on this machine's card.")}
      </span>
    </Note>
  );
}

interface Upload {
  id: string;
  size: number;
  part_size: number;
  parts: number;
  received: number[];
  filename?: string | null;
  expires_at: string;
}

interface ImportSummary {
  taken: Record<string, number>;
  dropped: Record<string, number>;
  ignored: string[];
}

interface Bundle {
  kind: string;
  number: number;
  acknowledged: number;
  created: string;
  at: string;
  kid: string;
  by_actor: string;
  summary: { rows?: Record<string, number>; bytes?: number; files?: number; import?: ImportSummary };
}

/** How a key's status reads, and its tone. */
function keyStatus(s: string) {
  const label: Record<string, string> = {
    next: t("Announced"),
    active: t("Active"),
    retiring: t("Retiring (still accepted)"),
    retired: t("Retired"),
    revoked: t("Revoked"),
  };
  const tone: Record<string, string> = { next: "pending", active: "active", retiring: "pending", retired: "neutral", revoked: "revoked" };
  return <Status value={tone[s] ?? s} label={label[s] ?? s} />;
}

/** Parts up to this size are hashed in the browser before they are sent. */
const HASH_LIMIT = 256 * 1024 * 1024;

/** Part sizes suggested for a new upload (MB); any size from 1 to 4096 MB is accepted. */
const PART_SIZES = ["64", "256", "1024", "4095", "4096"];
const PART_KEY = "mydm.staging.partMb";

/** The SHA-256 of some bytes, in hex. */
async function sha256(data: ArrayBuffer): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** One line per table: "apps 3, feed_packages 120". */
function counts(r?: Record<string, number>) {
  const e = Object.entries(r ?? {}).filter(([, n]) => n > 0);
  return e.length ? e.map(([k, n]) => `${k} ${n}`).join(", ") : "—";
}

function BundleLog({ id }: { id: string }) {
  const [data, err, reload] = useLoad<{ items: Bundle[] }>(`/staging-machines/${id}/bundles`);
  return (
    <>
      <div className="row">
        <h4>{t("Bundles exchanged")}</h4>
        <button className="secondary" onClick={reload}>
          <RefreshCw size={14} /> {t("Refresh")}
        </button>
      </div>
      {err && <Note tone="bad">{err}</Note>}
      {!data ? (
        <p className="muted">{t("Loading…")}</p>
      ) : !data.items.length ? (
        <p className="muted">{t("No bundle yet.")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Bundle")}</th>
              <th>{t("Made")}</th>
              <th>{t("Exported or imported")}</th>
              <th>{t("Rows")}</th>
              <th>{t("Not taken")}</th>
              <th>{t("Signed by")}</th>
            </tr>
          </thead>
          <tbody>
            {data.items.map((b) => (
              <tr key={`${b.kind}-${b.number}`}>
                <td>
                  {b.kind === "work" ? t("Work {n}", { n: String(b.number) }) : t("Results {n}", { n: String(b.number) })}
                  <div className="muted">{t("acknowledges {n}", { n: String(b.acknowledged) })}</div>
                </td>
                <td>{fmtDateTime(b.created)}</td>
                <td>
                  {fmtDateTime(b.at)}
                  <div className="muted">{b.by_actor}</div>
                </td>
                <td>
                  {b.kind === "work" ? counts(b.summary.rows) : counts(b.summary.import?.taken)}
                  {b.summary.files ? <div className="muted">{t("{n} files, {size}", { n: String(b.summary.files), size: formatBytes(b.summary.bytes ?? 0) })}</div> : null}
                </td>
                <td>
                  {b.kind === "results" ? counts(b.summary.import?.dropped) : "—"}
                  {b.summary.import?.ignored?.length ? (
                    <div className="muted">{t("Unknown tables ignored: {list}", { list: b.summary.import.ignored.join(", ") })}</div>
                  ) : null}
                </td>
                <td>
                  <code>{b.kid}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

/** Import a results bundle in fixed-size parts; resumes an unfinished upload of the same file. */
function ResultsImport({ machine, onDone }: { machine: Machine; onDone: (text: string) => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [progress, setProgress] = useState<{ done: number; of: number; bytes: number } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // The part size in MB, remembered in this browser (empty: the server's setting).
  const [partMb, setPartMbState] = useState(() => {
    try {
      return localStorage.getItem(PART_KEY) ?? "";
    } catch {
      return "";
    }
  });
  const setPartMb = (v: string) => {
    setPartMbState(v);
    try {
      if (v) localStorage.setItem(PART_KEY, v);
      else localStorage.removeItem(PART_KEY);
    } catch {
      /* storage blocked: kept for this page only */
    }
  };
  const partOk = partMb === "" || (/^\d+$/.test(partMb) && Number(partMb) >= 1 && Number(partMb) <= 4096);
  const stop = useRef(false);
  const [open] = useLoad<{ items: Upload[] }>(`/staging-machines/${machine.id}/results/uploads`);
  const base = `/staging-machines/${machine.id}/results/uploads`;

  const send = async () => {
    if (!file) return;
    setBusy(true);
    setErr(null);
    stop.current = false;
    try {
      // The same file again (name and size): carry on where it stopped.
      const fresh = await api.get<{ items: Upload[] }>(base);
      let up = fresh.items.find((u) => u.size === file.size && (u.filename ?? "") === file.name);
      if (!up) up = await api.post<Upload>(base, { size: file.size, filename: file.name, ...(partMb ? { part_size: Number(partMb) * 1024 * 1024 } : {}) });
      const have = new Set(up.received);
      let bytes = up.received.reduce((s, n) => s + Math.min(up!.part_size, file.size - n * up!.part_size), 0);
      setProgress({ done: have.size, of: up.parts, bytes });
      for (let n = 0; n < up.parts; n++) {
        if (stop.current) throw new Error(t("Stopped. Pick the same file again to carry on."));
        if (have.has(n)) continue;
        const part = file.slice(n * up.part_size, Math.min(file.size, (n + 1) * up.part_size));
        // The slice is sent straight from the file. Parts up to 256 MB also carry their hash; a
        // larger one (up to 4 GB) isn't read into memory, and the bundle's own checks cover it.
        const headers: Record<string, string> = part.size <= HASH_LIMIT ? { "Mdm-Part-Sha256": await sha256(await part.arrayBuffer()) } : {};
        await api.putRaw(`${base}/${up.id}/parts/${n}`, part, headers);
        have.add(n);
        bytes += part.size;
        setProgress({ done: have.size, of: up.parts, bytes });
      }
      const r = await api.post<{ number: number; summary: { import: ImportSummary; files: number; bytes: number } }>(`${base}/${up.id}/complete`, {});
      onDone(
        t("Results bundle {n} imported: {rows}. {files} files, {size}.", {
          n: String(r.number),
          rows: counts(r.summary.import.taken),
          files: String(r.summary.files),
          size: formatBytes(r.summary.bytes),
        }),
      );
      setFile(null);
      setProgress(null);
    } catch (x) {
      setErr((x as Error).message);
    }
    setBusy(false);
  };

  const cancel = async (u: Upload) => {
    if (!window.confirm(t("Discard the unfinished upload of {name}?", { name: u.filename ?? formatBytes(u.size) }))) return;
    try {
      await api.del(`${base}/${u.id}`);
      onDone(t("Unfinished upload discarded."));
    } catch (x) {
      setErr((x as Error).message);
    }
  };

  return (
    <>
      <h4>{t("Import results")}</h4>
      <p className="hint">
        {t("A results bundle from this machine (mdm-staging --export-results). It is sent in parts, so a broken connection only costs the part in flight: pick the same file again to send the rest. Nothing is taken until every part is there, the bundle's signature verifies against this machine's keys and every file matches.")}
      </p>
      {err && <Note tone="bad">{err}</Note>}
      {open?.items.map((u) => (
        <Note key={u.id}>
          {t("Unfinished upload: {name}, {done} of {of} parts, kept until {time}. Pick the same file to carry on.", {
            name: u.filename ?? formatBytes(u.size),
            done: String(u.received.length),
            of: String(u.parts),
            time: fmtDateTime(u.expires_at),
          })}{" "}
          <button className="secondary" onClick={() => void cancel(u)}>
            <X size={14} /> {t("Discard")}
          </button>
        </Note>
      ))}
      <div className="row wrap">
        <input type="file" accept=".tar" aria-label={t("Results bundle")} disabled={busy} onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        <label>
          {t("Part size (MB)")}{" "}
          <input
            type="number"
            min={1}
            max={4096}
            list="staging-part-sizes"
            placeholder={t("Server setting")}
            value={partMb}
            disabled={busy}
            onChange={(e) => setPartMb(e.target.value.trim())}
          />
          <datalist id="staging-part-sizes">
            {PART_SIZES.map((v) => (
              <option key={v} value={v}>
                {v === "4095" ? t("{size} (largest for FAT32)", { size: formatBytes(4095 * 1024 * 1024) }) : formatBytes(Number(v) * 1024 * 1024)}
              </option>
            ))}
          </datalist>
        </label>
        <button className="primary" disabled={!file || busy || !partOk} onClick={() => void send()}>
          <FileUp size={14} /> {t("Import")}
        </button>
        {busy && (
          <button className="secondary" onClick={() => (stop.current = true)}>
            {t("Stop")}
          </button>
        )}
      </div>
      {!partOk && <Note tone="bad">{t("The part size must be a whole number of MB from 1 to 4096 (4 GB).")}</Note>}
      {progress && (
        <div className="row">
          <progress max={progress.of} value={progress.done} />
          <span className="muted">
            {t("{done} of {of} parts, {size}", { done: String(progress.done), of: String(progress.of), size: formatBytes(progress.bytes) })}
          </span>
        </div>
      )}
    </>
  );
}

function MachineCard({ m, serverVersion, canManage, reload }: { m: Machine; serverVersion?: string; canManage: boolean; reload: () => void }) {
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [added, setAdded] = useState<Added | null>(null);
  const [busy, setBusy] = useState(false);
  const [log, setLog] = useState(0);
  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    setMsg(null);
    try {
      await f();
      reload();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  const exportWork = () =>
    run(async () => {
      const blob = await postBlob(`/staging-machines/${m.id}/work`, {});
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `mydm-work-${m.id}-${m.last_work_number + 1}.tar`;
      a.click();
      URL.revokeObjectURL(a.href);
      setMsg({ ok: true, text: t("Work bundle {n} downloaded. Carry it to the staging machine (mdm-staging --import-work).", { n: String(m.last_work_number + 1) }) });
      setLog((n) => n + 1);
    });
  const revokeKey = (k: BundleKey) =>
    run(async () => {
      if (!window.confirm(t("Revoke key {kid} at once? Results bundles signed with it are refused from now on.", { kid: k.kid }))) return;
      await api.del(`/staging-machines/${m.id}/keys/${encodeURIComponent(k.kid)}`);
    });
  const newToken = () =>
    run(async () => {
      setAdded(await api.post<Added>(`/staging-machines/${m.id}/join-token`, {}));
    });
  const importJoin = (f: File | undefined) =>
    run(async () => {
      if (!f) return;
      let body: unknown;
      try {
        body = JSON.parse(await f.text());
      } catch {
        throw new Error(t("That file isn't a join request."));
      }
      await api.post(`/staging-machines/${m.id}/join`, body);
      setMsg({ ok: true, text: t("{name} is paired.", { name: m.name }) });
    });
  const revoke = () =>
    run(async () => {
      if (!window.confirm(t("Revoke {name}? Its sign-in, certificates and bundle keys stop working at once.", { name: m.name }))) return;
      await api.del(`/staging-machines/${m.id}`);
    });
  const state = m.status === "pending" ? t("Waiting to join") : m.status === "active" ? t("Paired") : t("Revoked");
  return (
    <Section
      title={m.name}
      icon={ServerCog}
      actions={
        canManage &&
        m.status !== "revoked" && (
          <button className="secondary" disabled={busy} onClick={revoke}>
            <Trash2 size={14} /> {t("Revoke")}
          </button>
        )
      }
    >
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
      {added && <SetupNote added={added} />}
      {m.version && serverVersion && m.version !== serverVersion && (
        <Note>
          {t("This machine runs MyDM {version}, the server {server}. Update it like the server (same image); bundles keep working meanwhile.", {
            version: m.version,
            server: serverVersion,
          })}
        </Note>
      )}
      {canManage && m.status === "pending" && (
        <div className="row wrap">
          <button className="secondary" disabled={busy} onClick={newToken}>
            <KeyRound size={14} /> {t("New setup file")}
          </button>
          <label className="button">
            <FileUp size={14} /> {t("Import join request")}
            <input type="file" accept=".json" hidden disabled={busy} onChange={(e) => void importJoin(e.target.files?.[0])} />
          </label>
        </div>
      )}
      <dl className="kv">
        <div>
          <dt>{t("State")}</dt>
          <dd>
            <Status value={m.status} label={state} />
            {m.status === "pending" && m.join_expires_at && <span className="muted"> {t("Join token valid until {time}", { time: fmtDateTime(m.join_expires_at) })}</span>}
          </dd>
        </div>
        <div>
          <dt>{t("Version")}</dt>
          <dd>{m.version ?? "—"}</dd>
        </div>
        <div>
          <dt>{t("Joined")}</dt>
          <dd>{fmtDateTime(m.joined_at ?? null)}</dd>
        </div>
        <div>
          <dt>{t("Last seen")}</dt>
          <dd>{fmtDateTime(m.last_seen_at ?? null)}</dd>
        </div>
        <div>
          <dt>{t("Last work bundle")}</dt>
          <dd>{m.last_work_number || "—"}</dd>
        </div>
        <div>
          <dt>{t("Last results imported")}</dt>
          <dd>{m.last_results_number || "—"}</dd>
        </div>
      </dl>
      <h4>{t("Bundle keys")}</h4>
      {!m.keys.length ? (
        <p className="muted">{t("None yet: the machine registers its first key when it joins.")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Key")}</th>
              <th>{t("State")}</th>
              <th>{t("Added")}</th>
              <th>{t("Active since")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {m.keys.map((k) => (
              <tr key={k.kid}>
                <td>
                  <code>{k.kid}</code>
                </td>
                <td>{keyStatus(k.status)}</td>
                <td>{fmtDateTime(k.created_at)}</td>
                <td>{fmtDateTime(k.activated_at ?? null)}</td>
                <td>
                  {canManage && ["next", "active", "retiring"].includes(k.status) && (
                    <button className="secondary" disabled={busy} onClick={() => revokeKey(k)}>
                      <KeyRound size={14} /> {t("Revoke key")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {canManage && m.status === "active" && (
        <>
          <h4>{t("Export work")}</h4>
          <p className="hint">
            {t("A signed bundle of what the machine works on: feeds, tracked apps, approvals, lookups and the hardware IDs to search drivers for. Nothing about devices or users goes into it.")}
          </p>
          <button className="primary" disabled={busy} onClick={exportWork}>
            <Download size={14} /> {t("Export work bundle")}
          </button>
          <ResultsImport
            machine={m}
            onDone={(text) => {
              setMsg({ ok: true, text });
              setLog((n) => n + 1);
              reload();
            }}
          />
        </>
      )}
      {m.status !== "pending" && <BundleLog key={log} id={m.id} />}
    </Section>
  );
}

/** The staging machines part of the Sites page. */
export function StagingMachines({ canManage }: { canManage: boolean }) {
  const [data, err, reload] = useLoad<{ items: Machine[]; server_version?: string }>("/staging-machines");
  const [name, setName] = useState("");
  const [added, setAdded] = useState<Added | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => setMsg(null), [name]);
  const create = async () => {
    try {
      setAdded(await api.post<Added>("/staging-machines", { name: name.trim() }));
      setName("");
      reload();
    } catch (x) {
      setMsg((x as Error).message);
    }
  };
  return (
    <>
      <h3>{t("Staging machines")}</h3>
      <p className="hint">
        {t("A remote staging machine fetches apps, updates and drivers from the internet away from this server, for example in a DMZ or on an air-gapped network. It works from signed work bundles and sends back signed results bundles, over HTTPS or on removable media.")}
      </p>
      {err && <Note tone="bad">{err}</Note>}
      {canManage && (
        <Section title={t("Add staging machine")} icon={Plus}>
          {msg && <Note tone="bad">{msg}</Note>}
          {added && <SetupNote added={added} />}
          <div className="row">
            <input aria-label={t("Staging machine name")} placeholder={t("Staging machine name")} value={name} onChange={(e) => setName(e.target.value)} />
            <button className="primary" disabled={!name.trim()} onClick={() => void create()}>
              <Plus size={14} /> {t("Add staging machine")}
            </button>
          </div>
        </Section>
      )}
      {data === null ? (
        <p className="muted">{t("Loading…")}</p>
      ) : !data.items.length ? (
        <Empty icon={ServerCog}>{t("No staging machine. Staging runs on this server until you pair one.")}</Empty>
      ) : (
        data.items.map((m) => <MachineCard key={m.id} m={m} serverVersion={data.server_version} canManage={canManage} reload={reload} />)
      )}
    </>
  );
}
