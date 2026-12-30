// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Replacing the root CA in the browser (docs/design/root-ca-rotation.md, "Build spec: the next root in
// the browser"), on Settings → Certificate authorities: open the recovery kit, make the next root
// with the key in it, save and check the new kit, register the public half; later sign the waiting
// requests for intermediates from the kit. What is made and sent lives in nextRootSteps.ts. The keys
// are dropped when a step ends or fails, after ten quiet minutes, and by the reload at the end.
import { useEffect, useState } from "react";
import { FileKey2, KeyRound, PenLine } from "lucide-react";
import type { Ca, PkiOverview } from "./certAuthorities";
import { fmtDate, t, tn } from "./i18n";
import { RootKeys } from "./caFormats";
import { ceremony, download } from "./ceremonyModule";
import { KitOpener } from "./keySetup";
import { type Ceremony, type Kit, kitFileName, kitOrigin, type RootCaFile, sameKeys } from "./keySetupSteps";
import { followable, makeNextRoot, registerRoot, rootInKit, signWaiting, unregistered, waiting } from "./nextRootSteps";
import { HeldError, keyApi } from "./keyRequests";
import { nice, Note } from "./ui";

/** Why a kit can't sign here: which root is missing, which server the kit is from, and what to do when
 * the keys were made on the command line, so that no kit of this server exists yet. */
function otherKit(k: Kit, sha256?: string | null): string {
  const from = kitOrigin(k);
  return [
    t("This kit doesn't hold the root CA in use ({hash}). Open the newest kit of this server.", { hash: sha256?.slice(0, 12) ?? "" }),
    from.name && t("The kit you opened was made for {server} on {date}.", { server: from.name, date: fmtDate(from.date) }),
    t("If this server's keys were made on the command line, make a kit from their files first: {command}", { command: "mydmctl keytool kit-make" }), // i18n-ignore
  ]
    .filter(Boolean)
    .join(" ");
}

/** How long the tab keeps opened keys without a click or key press. */
const FORGET_MS = 10 * 60_000;

/** `only`: just that step, already open, without the buttons (a Fix it section, fixSections.tsx). */
export function NextRoot({ overview, only }: { overview: PkiOverview; only?: "make" | "sign" }) {
  const [mode, setMode] = useState<"make" | "sign" | "keys" | null>(only ?? null);
  const [c, setC] = useState<Ceremony | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [forgot, setForgot] = useState(false);
  const [held, setHeld] = useState<string | null>(null);
  // Counts up to make the steps below anew, which drops every key they held.
  const [round, setRound] = useState(0);
  // A Fix it section replaces the ECDSA root, the one agents use.
  const roots = followable(overview).filter((r) => !only || r.key_family !== "rsa");
  const requests = waiting(overview);

  useEffect(() => {
    if (mode && !c) ceremony().then(setC, (e) => setErr(t("The key setup module didn't load: {e}", { e: (e as Error).message })));
  }, [mode]);
  useEffect(() => {
    if (!mode) return;
    let timer = 0;
    const again = () => {
      clearTimeout(timer);
      timer = window.setTimeout(() => {
        setRound((n) => n + 1);
        setForgot(true);
        again();
      }, FORGET_MS);
    };
    again();
    addEventListener("pointerdown", again);
    addEventListener("keydown", again);
    return () => {
      clearTimeout(timer);
      removeEventListener("pointerdown", again);
      removeEventListener("keydown", again);
    };
  }, [mode]);

  if (!overview.authorities.some((a) => a.role === "root")) return null;
  const open = (m: "make" | "sign" | "keys") => {
    setErr(null);
    setHeld(null);
    setForgot(false);
    setRound((n) => n + 1);
    setMode(mode === m ? null : m);
  };
  /** Runs the part that talks to the server. Either way the keys leave this tab. */
  const run = (f: () => Promise<unknown>) => {
    setErr(null);
    f().then(
      () => location.reload(),
      (e) => {
        if (e instanceof HeldError) {
          setHeld(e.message);
          setMode(null);
        } else setErr((e as Error).message);
        setRound((n) => n + 1);
      },
    );
  };
  return (
    <>
      {!only && <div className="buttons">
        {roots.length > 0 && (
          <button aria-expanded={mode === "make"} onClick={() => open("make")}>
            <FileKey2 aria-hidden="true" />
            {t("Make the next root")}
          </button>
        )}
        {requests.length > 0 && (
          <button aria-expanded={mode === "sign"} onClick={() => open("sign")}>
            <PenLine aria-hidden="true" />
            {tn(requests.length, "Sign 1 waiting request", "Sign {n} waiting requests")}
          </button>
        )}
        <button aria-expanded={mode === "keys"} onClick={() => open("keys")}>
          <KeyRound aria-hidden="true" />
          {t("Root keys in your recovery kit")}
        </button>
      </div>}
      {err && <Note tone="bad">{err}</Note>}
      {held && <Note>{held}</Note>}
      {mode && forgot && <Note>{t("The opened kit was dropped after ten quiet minutes. Open it again to go on.")}</Note>}
      {mode && !c && !err && <p className="muted">{t("Loading…")}</p>}
      {c && mode === "make" && roots.length > 0 && <Make key={round} c={c} overview={overview} roots={roots} run={run} />}
      {c && mode === "sign" && requests.length > 0 && <Sign key={round} c={c} overview={overview} run={run} />}
      {c && mode === "keys" && <Keys key={round} c={c} />}
    </>
  );
}

/** The private keys of the roots in a kit, shown or saved in other formats; nothing is sent. */
function Keys({ c }: { c: Ceremony }) {
  const [kit, setKit] = useState<Kit | null>(null);
  if (kit) return <RootKeys c={c} kit={kit} />;
  return (
    <>
      <p>{t("The private keys of your root CAs are only in your recovery kit. Open it here to show a key as PEM, or to save it as a PEM or P12 file for another tool.")}</p>
      <KitOpener
        c={c}
        label={t("Open the kit")}
        onOpen={(k) => {
          setKit(k);
          return null;
        }}
      />
    </>
  );
}

function Make({ c, overview, roots, run }: { c: Ceremony; overview: PkiOverview; roots: Ca[]; run: (f: () => Promise<unknown>) => void }) {
  const [id, setId] = useState(roots[0].id);
  const [kit, setKit] = useState<Kit | null>(null);
  const [made, setMade] = useState<{ kit: Kit; root: RootCaFile } | null>(null);
  const [pass, setPass] = useState("");
  const [pass2, setPass2] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const root = roots.find((r) => r.id === id) ?? roots[0];
  const left = kit && unregistered(kit, overview);

  if (root.not_after && new Date(root.not_after) <= new Date()) {
    return <Note tone="bad">{t("This root CA has ended, so it can't sign for the next one. Make a new root on the offline machine and register it below without the old root's signature.")}</Note>;
  }
  if (busy) return <p className="muted">{t("Registering…")}</p>;
  if (!kit) {
    return (
      <>
        <p>{t("The next root is made here, in your browser, with the key in your recovery kit. The keys never reach the server.")}</p>
        {roots.length > 1 && (
          <label className="field">
            <span className="label">{t("Root CA to replace")}</span>
            <select value={root.id} onChange={(e) => setId(e.target.value)}>
              {roots.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.key_family === "rsa" ? "RSA" : "ECDSA"} · {r.cert_sha256?.slice(0, 12)} · {fmtDate(r.not_after)}
                </option>
              ))}
            </select>
          </label>
        )}
        <KitOpener
          c={c}
          label={t("Open the kit")}
          onOpen={(k) => {
            if (!rootInKit(k, root.cert_sha256)) return otherKit(k, root.cert_sha256);
            setKit(k);
            return null;
          }}
        />
      </>
    );
  }
  const register = (r: RootCaFile) => {
    setBusy(true);
    run(() => registerRoot(keyApi, r));
  };
  if (made) {
    return (
      <>
        <Note>{t("Check the new kit before anything is sent: open the file you just downloaded with its passphrase. It replaces the old kit and holds both roots.")}</Note>
        <KitOpener
          c={c}
          label={t("Check the kit and register the next root")}
          onOpen={(k) => {
            if (!sameKeys(k, made.kit)) return t("This file holds other keys than the ones just made. Pick the file you just downloaded.");
            register(made.root);
            return null;
          }}
        />
        <p className="muted" style={{ overflowWrap: "anywhere" }}>
          {t("Next root CA {hash}", { hash: made.root.sha256 })}
        </p>
      </>
    );
  }
  const tooShort = !c.passphraseOk(pass);
  const mismatch = pass !== pass2;
  const make = () => {
    try {
      const now = new Date();
      const next = makeNextRoot(c, kit, root, now.toISOString());
      download(c.sealKit(JSON.stringify(next.kit), pass), kitFileName(kit.server?.organization ?? "", now, (next.kit.next_root_cas?.length ?? 0) + 1));
      setMade(next);
      setErr(null);
    } catch (e) {
      setErr((e as Error).message);
    }
    setPass("");
    setPass2("");
  };
  return (
    <>
      {left && (
        <Note>
          {t("This kit holds a next root that was never registered ({hash}).", { hash: left.sha256.slice(0, 12) })}{" "}
          <button className="primary" onClick={() => register(left)}>
            {t("Register it")}
          </button>
        </Note>
      )}
      <p>{t("Choose a passphrase for the new kit. You can use the old one again.")}</p>
      <label className="field">
        <span className="label">{t("Kit passphrase (at least 16 characters, never sent)")}</span>
        <input type="password" autoComplete="new-password" value={pass} onChange={(e) => setPass(e.target.value)} />
      </label>
      <label className="field">
        <span className="label">{t("Passphrase again")}</span>
        <input type="password" autoComplete="new-password" value={pass2} onChange={(e) => setPass2(e.target.value)} />
      </label>
      {pass && tooShort && <Note tone="bad">{t("The passphrase is too short.")}</Note>}
      {pass2 && mismatch && <Note tone="bad">{t("The passphrases don't match.")}</Note>}
      {err && <Note tone="bad">{err}</Note>}
      <button className={left ? "" : "primary"} disabled={tooShort || mismatch} onClick={make}>
        {t("Make the next root and download the new kit")}
      </button>
    </>
  );
}

function Sign({ c, overview, run }: { c: Ceremony; overview: PkiOverview; run: (f: () => Promise<unknown>) => void }) {
  const [busy, setBusy] = useState(false);
  const requests = waiting(overview);
  if (busy) return <p className="muted">{t("Signing…")}</p>;
  return (
    <>
      <p>{t("The root in use signs these requests here, in your browser, with the key in your recovery kit: {roles}.", { roles: requests.map((w) => nice(w.request.role) + (w.request.key_family === "rsa" ? " (RSA)" : "")).join(", ") })}</p>
      <KitOpener
        c={c}
        label={t("Open the kit and sign")}
        onOpen={(k) => {
          const missing = requests.filter((w) => !rootInKit(k, w.root.cert_sha256));
          if (missing.length === requests.length) return otherKit(k, missing[0].root.cert_sha256);
          setBusy(true);
          run(() => signWaiting(keyApi, c, k, overview));
          return null;
        }}
      />
    </>
  );
}
