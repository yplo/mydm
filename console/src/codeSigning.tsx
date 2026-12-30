// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The two kinds of code signature, ECDSA and RSA (docs/design/rsa-code-signing.md), under Settings →
// Signing keys and certificates → Code signing: which one new files get, the files that still carry
// the other one, signing them again, and taking away or giving back Windows devices' trust in one.

import { useState } from "react";
import { FileSignature, RefreshCw, ShieldCheck, ShieldOff } from "lucide-react";
import { api } from "./api";
import { fmtDateTime, t, tn } from "./i18n";
import { HeldError, keyApi } from "./keyRequests";
import { Err, fail, Msg, useLoad, type Flash } from "./pages";
import { Note, Section, Status } from "./ui";

export interface Side {
  key_family: string;
  ca_id: string | null;
  stopped_at: string | null;
  stopped_by: string | null;
}

export interface SignedFile {
  sha256: string;
  filename: string | null;
  policies: { policy_id: string; name: string; version: number; older: boolean; draft: boolean }[];
}

interface SignedAgain {
  signed: number;
  failed: { filename: string | null; sha256: string; reason: string }[];
  policies: number;
  more: boolean;
}

const NAMES: Record<string, string> = { ecdsa: "ECDSA", rsa: "RSA 4096" }; // i18n-ignore

/** Why a side can't be stopped now, or null. The server checks the same (mdm-api `codesign_sides`). */
export function cannotStop(side: Side, sides: Side[]): "stopped" | "other_stopped" | "no_other_ca" | null {
  const other = sides.find((s) => s.key_family !== side.key_family);
  if (side.stopped_at) return "stopped";
  if (other?.stopped_at) return "other_stopped";
  return other?.ca_id ? null : "no_other_ca";
}

/** Files that signing again can move: a policy names them in its newest version and has no draft. */
export function canSignAgain(f: SignedFile): boolean {
  return f.policies.some((p) => !p.older && !p.draft);
}

export function CodeSigningSides({ canManage }: { canManage: boolean }) {
  const [o, err, reload] = useLoad<{ signs_with: string; sides: Side[] }>("/code-signing");
  if (!o) return <Section title={t("Kinds of signature")} icon={FileSignature}><Err msg={err} /></Section>;
  return (
    <Section title={t("Kinds of signature")} icon={FileSignature}>
      <Err msg={err} />
      <p className="hint">{t("MyDM can sign with ECDSA and with RSA, each with a CA and a root of its own. If one of the two is ever broken, sign the files again with the other one and stop trusting the broken one on Windows devices.")}</p>
      {o.sides.map((s) => (
        <SideCard key={s.key_family} side={s} sides={o.sides} signsWith={o.signs_with} canManage={canManage} reload={reload} />
      ))}
    </Section>
  );
}

function SideCard({ side, sides, signsWith, canManage, reload }: { side: Side; sides: Side[]; signsWith: string; canManage: boolean; reload: () => void }) {
  const name = NAMES[side.key_family] ?? side.key_family;
  const other = sides.find((s) => s.key_family !== side.key_family);
  const otherName = other ? (NAMES[other.key_family] ?? other.key_family) : "";
  const [files, err, reloadFiles] = useLoad<{ items: SignedFile[] }>(`/code-signing/files?key_family=${side.key_family}`);
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const items = files?.items ?? [];
  const left = items.length;
  const movable = items.filter(canSignAgain).length;
  const why = cannotStop(side, sides);

  const run = async (label: string, fn: () => Promise<Flash>) => {
    setBusy(label);
    setMsg(null);
    try {
      setMsg(await fn());
    } catch (e) {
      setMsg(e instanceof HeldError ? e.message : fail(e));
    }
    setBusy(null);
    reload();
    reloadFiles();
  };
  const signAgain = () =>
    run(t("Signing…"), async () => {
      let signed = 0;
      for (;;) {
        const r = await api.post<SignedAgain>("/code-signing/sign-again", { key_family: side.key_family });
        signed += r.signed;
        if (r.more) {
          setBusy(tn(signed, "1 file signed again…", "{n} files signed again…"));
          continue;
        }
        const done = tn(signed, "1 file signed again.", "{n} files signed again.");
        if (!r.failed.length) return done;
        return { error: `${done} ${r.failed.map((f) => `${f.filename ?? f.sha256.slice(0, 12)}: ${f.reason}`).join("; ")}` };
      }
    });
  const stop = () => {
    const warn = [
      t("Stop trusting {kind} signatures on Windows devices?", { kind: name }),
      t("At their next sync, Windows devices remove MyDM's {kind} root and its publisher certificates. MyDM signs only with {other}.", { kind: name, other: otherName }),
      side.key_family === "ecdsa"
        ? t("Browsers and other programs on Windows also stop trusting the server addresses that use MyDM's ECDSA certificate. MyDM's agent keeps its connection.")
        : t("Programs on Windows that take only RSA certificates can no longer reach the server. MyDM's agent keeps its connection."),
      t("Programs already installed keep running. In an app control list, an entry for a publisher no longer covers files with that signature; MyDM's installs stay allowed by their hash."),
    ];
    if (left) warn.push(tn(left, "1 file that policies use still has this signature. Windows shows it as not trusted.", "{n} files that policies use still have this signature. Windows shows them as not trusted."));
    if (confirm(warn.join("\n\n")))
      void run(t("Saving…"), async () => {
        await keyApi.post("/code-signing/stop-trusting", { key_family: side.key_family, confirm_files: left });
        return t("Done. Windows devices follow at their next sync.");
      });
  };
  const again = () => {
    if (confirm(t("Trust {kind} signatures on Windows devices again?", { kind: name })))
      void run(t("Saving…"), async () => {
        await keyApi.post("/code-signing/trust-again", { key_family: side.key_family });
        return t("Done. Windows devices follow at their next sync.");
      });
  };

  return (
    <div className="card">
      <h3>
        {name}{" "}
        {side.stopped_at ? <Status value="stopped" label={t("Not trusted")} /> : signsWith === side.key_family && side.ca_id ? <Status value="running" label={t("New files get this one")} /> : side.ca_id ? <Status value="none" label={t("Ready")} /> : <Status value="none" label={t("No CA yet")} />}
      </h3>
      <Err msg={err} />
      <Msg msg={msg} />
      {side.stopped_at && <p>{t("Windows devices don't trust it since {when} ({who}).", { when: fmtDateTime(side.stopped_at), who: side.stopped_by ?? "—" })}</p>}
      {!side.ca_id && (
        <p className="hint">
          {t("Create its CA first: New intermediate, used for code signing, and let the root of the same kind sign it.")} <a href="#/settings/cert-authorities">{t("Certificate authorities")}</a>
        </p>
      )}
      {files && (left ? <p>{tn(left, "1 file that policies use has this signature.", "{n} files that policies use have this signature.")}</p> : <p className="hint">{t("No policy uses a file with this signature.")}</p>)}
      {left > 0 && (
        <details>
          <summary>{t("Show the files")}</summary>
          <table>
            <thead>
              <tr>
                <th>{t("File")}</th>
                <th>{t("Policies")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((f) => (
                <tr key={f.sha256}>
                  <td style={{ overflowWrap: "anywhere" }}>{f.filename ?? <span className="mono">{f.sha256.slice(0, 12)}</span>}</td>
                  <td>
                    {f.policies.map((p) => (
                      <div key={`${p.policy_id}/${p.version}`}>
                        <a href={`#/policies/${p.policy_id}`}>{p.name}</a>
                        {p.draft && <> {t("(has an unpublished draft: publish or discard it first)")}</>}
                        {p.older && <> {t("(version {n}, kept by a group)", { n: p.version })}</>}
                      </div>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
      {canManage && (
        <div className="buttons">
          {movable > 0 && signsWith !== side.key_family && other?.ca_id && (
            <button disabled={!!busy} onClick={signAgain}>
              <RefreshCw aria-hidden="true" />
              {t("Sign again with {kind}", { kind: otherName })}
            </button>
          )}
          {side.stopped_at ? (
            <button disabled={!!busy} onClick={again}>
              <ShieldCheck aria-hidden="true" />
              {t("Trust again")}
            </button>
          ) : (
            why === null &&
            files && (
              <button className="danger" disabled={!!busy} onClick={stop}>
                <ShieldOff aria-hidden="true" />
                {t("Stop trusting {kind} signatures", { kind: name })}
              </button>
            )
          )}
          {busy && <span role="status">{busy}</span>}
        </div>
      )}
      {why === "no_other_ca" && side.ca_id && <Note>{t("To be able to leave {kind} one day, set up the CA for {other} now.", { kind: name, other: otherName })}</Note>}
    </div>
  );
}
