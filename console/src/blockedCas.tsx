// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Settings, Certificate authorities: revoking an intermediate whose key leaked, and blocking a
// revoked one on Windows devices, so that Windows refuses what it signed or issued
// (docs/design/untrusted-certificates.md; mdm-api `codesign_block`).

import { useState } from "react";
import { Ban, PenLine, Undo2 } from "lucide-react";
import { api } from "./api";
import type { Ca, PkiOverview } from "./certAuthorities";
import { canSignAgain, type SignedFile } from "./codeSigning";
import { fmtDate, t, tn } from "./i18n";
import { HeldError, keyApi } from "./keyRequests";
import { Err, fail, Msg, useLoad, type Flash } from "./pages";
import { nice, Note } from "./ui";

/** How far a change of the blocked CAs has come (mdm-db `BlockReach`). */
export interface BlockReach {
  blocked: number;
  failed: number;
  unsupported: number;
  not_reported: number;
}

/** What can be done about blocking a CA: only a revoked one is ever blocked. `undecided`: an older
 * release revoked it, and nobody has chosen yet. */
export function blockState(c: Ca): "none" | "blocked" | "allowed" | "undecided" {
  if (c.role === "root" || c.status !== "revoked" || !c.cert_pem) return "none";
  if (c.blocked_at) return "blocked";
  return c.block_decided_at ? "allowed" : "undecided";
}

/** Files that policies use with a signature of this CA; none for a CA that signs no files. */
function useFiles(c: Ca): [SignedFile[] | null, string | null, () => void] {
  const signs = c.role === "code_signing";
  const [files, err, reload] = useLoad<{ items: SignedFile[] }>(signs ? `/code-signing/files?ca_id=${c.id}` : null);
  return [signs ? (files?.items ?? null) : [], err, reload];
}

const filesLeft = (n: number) =>
  tn(n, "1 file that policies use is signed by this CA. Once it is blocked, Windows shows that file as not trusted.", "{n} files that policies use are signed by this CA. Once it is blocked, Windows shows those files as not trusted.");

/** What blocking does, in the words the guide uses. */
function Effect() {
  return (
    <p className="hint">
      {t("Windows devices put this CA in their Untrusted Certificates at their next sync. A person can then no longer start a program it signed as administrator. Started normally, such a program still runs, unless an app control list stops it.")}
    </p>
  );
}

/** The form under a CA whose key leaked. `revoke` gets whether to block it too, and the number of files that stay behind. */
export function LeakForm({ ca, revoke, close }: { ca: Ca; revoke: (block: boolean, files: number) => void; close: () => void }) {
  const [files, err] = useFiles(ca);
  const [choice, setChoice] = useState<boolean | null>(null);
  const left = files?.length ?? 0;
  const block = choice ?? (files !== null && left === 0);
  return (
    <div className="pending-change">
      <p>
        <strong>{t("Revoke this intermediate because its key leaked? Every certificate it issued is revoked.")}</strong>
      </p>
      {ca.role === "server_tls" && <p>{t("Updated agents refuse it from their next sync. Older agents, and clients that don't check revocation lists, don't: until every device runs an updated agent, replace the root as well.")}</p>}
      <Err msg={err} />
      <label className="check">
        <input type="checkbox" checked={block} disabled={files === null} onChange={(e) => setChoice(e.target.checked)} /> {t("Block it on Windows devices too")}
      </label>
      <Effect />
      {left > 0 && (
        <Note tone={block ? "bad" : undefined}>
          {filesLeft(left)} {t("Better: revoke it first, sign the files again here, then block it.")}
        </Note>
      )}
      <div className="buttons">
        <button className="danger" disabled={files === null && !err} onClick={() => revoke(block, left)}>
          {block ? t("Revoke and block") : t("Revoke")}
        </button>
        <button onClick={close}>{t("Cancel")}</button>
      </div>
    </div>
  );
}

interface SignedAgain {
  signed: number;
  failed: { filename: string | null; sha256: string; reason: string }[];
  more: boolean;
}

/** Under a revoked CA: its files, signing them again, blocking and allowing it. */
export function RevokedCa({ ca, canSign, changed }: { ca: Ca; canSign: boolean; changed: () => void }) {
  const state = blockState(ca);
  const [files, err, reloadFiles] = useFiles(ca);
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState(false);
  const left = files?.length ?? 0;
  const run = async (fn: () => Promise<Flash>) => {
    setBusy(true);
    setMsg(null);
    try {
      setMsg(await fn());
    } catch (e) {
      setMsg(e instanceof HeldError ? e.message : fail(e));
    }
    setBusy(false);
    if (ca.role === "code_signing") reloadFiles();
    changed();
  };
  const follow = () => t("Done. Windows devices follow at their next sync.");
  const block = () => {
    if (confirm([t("Block this CA on Windows devices?"), ...(left ? [filesLeft(left)] : [])].join("\n\n")))
      void run(async () => {
        await keyApi.post(`/pki/intermediates/${ca.id}/block`, { confirm_files: left });
        return follow();
      });
  };
  const allow = (ask: string) => {
    if (confirm(ask))
      void run(async () => {
        await keyApi.post(`/pki/intermediates/${ca.id}/unblock`, {});
        return follow();
      });
  };
  const signAgain = () =>
    void run(async () => {
      let signed = 0;
      for (;;) {
        const r = await api.post<SignedAgain>("/code-signing/sign-again", { ca_id: ca.id });
        signed += r.signed;
        if (r.more) continue;
        const done = tn(signed, "1 file signed again.", "{n} files signed again.");
        return r.failed.length ? { error: `${done} ${r.failed.map((f) => `${f.filename ?? f.sha256.slice(0, 12)}: ${f.reason}`).join("; ")}` } : done;
      }
    });
  return (
    <div className="pending-change">
      <Msg msg={msg} />
      <Err msg={err} />
      {state === "undecided" && <p>{t("This CA was revoked before MyDM could block one on Windows devices, so Windows still accepts what it signed. MyDM blocks it by itself once no policy uses a file with its signature.")}</p>}
      {state !== "blocked" && left > 0 && <p>{filesLeft(left)}</p>}
      {state !== "blocked" && <Effect />}
      {left > 0 && (
        <details>
          <summary>{t("Show the files")}</summary>
          <ul>
            {files?.map((f) => (
              <li key={f.sha256} style={{ overflowWrap: "anywhere" }}>
                {f.filename ?? f.sha256.slice(0, 16)}: {f.policies.map((p) => p.name).join(", ")}
                {!canSignAgain(f) && <span className="muted"> · {t("in a draft or an older version: change that policy by hand")}</span>}
              </li>
            ))}
          </ul>
        </details>
      )}
      <div className="buttons">
        {left > 0 && (
          <button className="primary" disabled={busy || !canSign || !files?.some(canSignAgain)} onClick={signAgain}>
            <PenLine aria-hidden="true" /> {t("Sign these files again")}
          </button>
        )}
        {state === "blocked" ? (
          <button disabled={busy} onClick={() => allow(t("Allow this CA again on Windows devices? It stays revoked, but Windows accepts what it signed again."))}>
            <Undo2 aria-hidden="true" /> {t("Allow again")}
          </button>
        ) : (
          <button className="danger" disabled={busy || files === null} onClick={block}>
            <Ban aria-hidden="true" /> {t("Block on Windows devices")}
          </button>
        )}
        {state === "undecided" && left > 0 && (
          <button disabled={busy} onClick={() => allow(t("Leave this CA unblocked? Windows devices go on accepting what it signed, and MyDM stops reminding you."))}>
            {t("Leave it unblocked")}
          </button>
        )}
      </div>
    </div>
  );
}

/** Above the intermediates: what waits for a choice, whether MyDM can still sign, and how many devices follow. */
export function BlockNotes({ o }: { o: PkiOverview }) {
  const waiting = o.authorities.filter((c) => blockState(c) === "undecided");
  const revoked = o.authorities.some((c) => c.role === "code_signing" && c.status === "revoked");
  const d = o.blocks?.devices;
  return (
    <>
      {waiting.length > 0 && (
        <Note tone="bad">
          {t("Windows devices still accept what these revoked CAs signed: {names}. Open Blocking in their row.", { names: waiting.map((c) => `${nice(c.role)} (${fmtDate(c.not_after)})`).join(", ") })}
        </Note>
      )}
      {o.blocks && !o.blocks.can_sign && revoked && <Note tone="bad">{t("MyDM has no code-signing CA whose signatures devices trust, so new files stay unsigned. Make a new intermediate for code signing.")}</Note>}
      {d && (
        <p>
          {t("Blocked CAs on Windows devices:")} {tn(d.blocked, "1 follows", "{n} follow")} · {tn(d.not_reported, "1 has not reported yet", "{n} have not reported yet")}
          {d.failed > 0 && <> · {tn(d.failed, "1 failed", "{n} failed")}</>}
          {d.unsupported > 0 && <> · {tn(d.unsupported, "1 has an agent too old for this", "{n} have an agent too old for this")}</>}
        </p>
      )}
    </>
  );
}
