// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The pieces that show, save and open CA files (docs/design/root-ca-rotation.md, "Build spec: CA
// files as PEM, DER and PKCS#12"): a certificate as PEM text with Copy and its downloads, a picker
// that asks for a P12 file's password only when it needs one, and the root keys of an opened
// recovery kit. Keys stay in this tab. Formats and choices live in caFiles.ts.
import { useState } from "react";
import { Download, Upload } from "lucide-react";
import { caFileName, CERT_FILES, PASSWORD_NEEDED, pemToDer } from "./caFiles";
import { t } from "./i18n";
import { ceremony, download } from "./ceremonyModule";
import { type Ceremony, type Kit, type RootCaFile, rootsIn } from "./keySetupSteps";
import { CopyButton } from "./readable";
import { Note } from "./ui";

const bytes = (text: string) => new TextEncoder().encode(text);

/** PEM text to select or copy as it is. */
export function PemText({ pem, label }: { pem: string; label: string }) {
  return (
    <pre className="mono" tabIndex={0} aria-label={label} style={{ overflowX: "auto", userSelect: "all", margin: 0 }}>
      {pem.trim()}
    </pre>
  );
}

/** A certificate as PEM, with Copy and its downloads. */
export function CertView({ pem, role, sha256 }: { pem: string; role: string; sha256?: string | null }) {
  const name = caFileName(role, sha256);
  return (
    <div>
      <PemText pem={pem} label={t("Certificate (PEM)")} />
      <div className="buttons">
        <CopyButton text={`${pem.trim()}\n`} label={t("Copy PEM")} />
        <button className="small" onClick={() => download(bytes(`${pem.trim()}\n`), `${name}.pem`)}>
          <Download aria-hidden="true" /> PEM {/* i18n-ignore */}
        </button>
        <button className="small" onClick={() => download(pemToDer(pem), `${name}.cer`)}>
          <Download aria-hidden="true" /> CER {/* i18n-ignore */}
        </button>
        <button className="small" onClick={() => download(pemToDer(pem), `${name}.der`)}>
          <Download aria-hidden="true" /> DER {/* i18n-ignore */}
        </button>
      </div>
    </div>
  );
}

/** Picks a certificate file and hands its bytes to `read`; a P12 file's password is asked for once
 * `read` says it needs one. `read` throws what is wrong with the file. */
export function CaFilePicker({ label, read }: { label: string; read: (c: Ceremony, file: Uint8Array, password?: string) => void }) {
  const [locked, setLocked] = useState<Uint8Array | null>(null);
  const [pass, setPass] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const go = async (file: Uint8Array, password?: string) => {
    setErr(null);
    try {
      read(await ceremony(), file, password);
      setLocked(null);
    } catch (e) {
      const m = (e as Error).message;
      if (m === PASSWORD_NEEDED) setLocked(file);
      else setErr(m);
    }
    setPass("");
  };
  return (
    <>
      <label className="button">
        <Upload aria-hidden="true" />
        {label}
        <input
          type="file"
          hidden
          accept={CERT_FILES}
          onChange={async (e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            setLocked(null);
            if (f) void go(new Uint8Array(await f.arrayBuffer()));
          }}
        />
      </label>
      {locked && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void go(locked, pass);
          }}
        >
          <label className="field">
            <span className="label">{t("Password of the P12 file (never sent)")}</span>
            <input type="password" autoComplete="off" autoFocus value={pass} onChange={(e) => setPass(e.target.value)} />
          </label>
          <button className="primary">{t("Open")}</button>
        </form>
      )}
      {err && <Note tone="bad">{err}</Note>}
    </>
  );
}

/** The root CAs of an opened recovery kit, with their private keys: as PEM, or as a P12 file. */
export function RootKeys({ c, kit }: { c: Ceremony; kit: Kit }) {
  return (
    <>
      <Note>{t("Whoever has a root's private key can make certificates your devices trust. Keep these files offline. Nothing on this page is sent to the server.")}</Note>
      {rootsIn(kit).map((r) => (
        <RootKey key={r.sha256} c={c} root={r} />
      ))}
    </>
  );
}

function RootKey({ c, root }: { c: Ceremony; root: RootCaFile }) {
  const [shown, setShown] = useState(false);
  const [pass, setPass] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const name = caFileName("root", root.sha256);
  const tryTo = (f: () => void) => {
    try {
      f();
      setErr(null);
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  const key = () => c.rootKeyPem(JSON.stringify(root));
  return (
    <fieldset>
      <legend>{t("Root CA {hash}", { hash: root.sha256.slice(0, 12) })}</legend>
      <CertView pem={root.certificate_pem} role="root" sha256={root.sha256} />
      <div className="buttons">
        <button className="small" aria-expanded={shown} onClick={() => setShown(!shown)}>
          {shown ? t("Hide the private key") : t("Show the private key")}
        </button>
        <button className="small" onClick={() => tryTo(() => download(bytes(`${root.certificate_pem.trim()}\n${key()}`), `${name}-with-key.pem`))}>
          <Download aria-hidden="true" /> {t("Certificate and key (PEM)")}
        </button>
      </div>
      {shown && (
        <>
          <PemText pem={key()} label={t("Private key (PEM)")} />
          <CopyButton text={key()} label={t("Copy PEM")} />
        </>
      )}
      <label className="field">
        <span className="label">{t("Password for a P12 file (at least 16 characters)")}</span>
        <input type="password" autoComplete="new-password" value={pass} onChange={(e) => setPass(e.target.value)} />
      </label>
      <button
        className="small"
        disabled={!c.passphraseOk(pass)}
        onClick={() => {
          tryTo(() => download(c.rootP12(JSON.stringify(root), pass), `${name}.p12`));
          setPass("");
        }}
      >
        <Download aria-hidden="true" /> {t("Certificate and key (P12)")}
      </button>
      {err && <Note tone="bad">{err}</Note>}
    </fieldset>
  );
}
