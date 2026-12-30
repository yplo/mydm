// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Key setup in the browser (docs/design/key-setup-and-upgrade-wizards.md, Part 1): Settings → Keys
// and secrets → Key setup. The trust root and root CA are made in this tab by the WebAssembly module
// (server/crates/mdm-ceremony, served at ceremony/), saved in a recovery kit the admin must open
// again before anything is sent, and only their public halves are registered. The steps and their
// order live in keySetupSteps.ts.
import { useEffect, useRef, useState } from "react";
import { CircleCheck, KeyRound, LoaderCircle, ShieldCheck } from "lucide-react";
import { api } from "./api";
import { readOwnRoot } from "./caFiles";
import { CaFilePicker } from "./caFormats";
import { ceremony, download } from "./ceremonyModule";
import { t, tj } from "./i18n";
import { HeldError, keyApi } from "./keyRequests";
import { Note, Section } from "./ui";
import { type Ceremony, type Choices, type Kit, type KeySetupState, type StepId, defaultChoices, kitFileName, kitFits, makeKeys, sameKeys, stage, steps } from "./keySetupSteps";
import { Copyable } from "./copyField";

function stepLabel(id: StepId): string {
  switch (id) {
    case "trust-root":
      return t("Register the trust root");
    case "online-keys":
      return t("Make the policy, command and vault keys on the server");
    case "release-key":
      return t("Register the release key");
    case "manifest":
      return t("Sign the key manifest and activate the keys");
    case "root-ca":
      return t("Register the root CA");
    case "root-ca-rsa":
      return t("Register the RSA root CA");
  }
  const [role, family] = id.slice(3).split(":");
  if (family === "rsa") return t("Sign the {role} certificate authority (RSA)", { role: role.replace(/_/g, " ") });
  return t("Sign the {role} certificate authority", { role: role.replace(/_/g, " ") });
}

/** Opens a kit file the admin picks; the passphrase field is cleared afterwards. */
export function KitOpener({ c, onOpen, label }: { c: Ceremony; onOpen: (k: Kit) => string | null; label: string }) {
  const file = useRef<HTMLInputElement>(null);
  const [pass, setPass] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const open = async () => {
    const f = file.current?.files?.[0];
    if (!f) return setErr(t("Choose the kit file first."));
    try {
      const kit: Kit = JSON.parse(c.openKit(new Uint8Array(await f.arrayBuffer()), pass));
      setPass("");
      setErr(onOpen(kit));
    } catch (e) {
      setPass("");
      setErr((e as Error).message);
    }
  };
  return (
    <div>
      <label className="field">
        <span className="label">{t("Recovery kit file")}</span>
        <input ref={file} type="file" accept=".age" />
      </label>
      <label className="field">
        <span className="label">{t("Kit passphrase")}</span>
        <input type="password" autoComplete="off" value={pass} onChange={(e) => setPass(e.target.value)} />
      </label>
      <button className="primary" onClick={open} disabled={!pass}>
        {label}
      </button>
      {err && <Note tone="bad">{err}</Note>}
    </div>
  );
}

export function KeySetup({ canManage }: { canManage: boolean }) {
  const [state, setState] = useState<KeySetupState | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [held, setHeld] = useState<string | null>(null);
  const [c, setC] = useState<Ceremony | null>(null);
  const [choices, setChoices] = useState<Choices | null>(null);
  const [pass, setPass] = useState("");
  const [pass2, setPass2] = useState("");
  const [made, setMade] = useState<Kit | null>(null);
  const [kit, setKit] = useState<Kit | null>(null);
  const [progress, setProgress] = useState<{ id: StepId; done: boolean }[]>([]);
  const [running, setRunning] = useState(false);

  const reload = () =>
    api
      .get<KeySetupState>("/key-setup")
      .then((s) => {
        setState(s);
        setChoices((ch) => ch ?? defaultChoices(s, ""));
      })
      .catch((e) => setErr((e as Error).message));
  useEffect(() => {
    void reload();
    api
      .get<{ settings: { key: string; value: unknown }[] }>("/settings")
      .then((r) => {
        const org = r.settings.find((s) => s.key === "branding.organization")?.value;
        if (typeof org === "string" && org) setChoices((ch) => (ch ? { ...ch, organization: ch.organization || org } : ch));
        // The root CA names the organization's country too (its C), from the Region setting.
        const region = r.settings.find((s) => s.key === "locale.region")?.value;
        if (typeof region === "string" && region) setChoices((ch) => (ch ? { ...ch, region: ch.region || region } : ch));
      })
      .catch(() => undefined);
  }, []);
  useEffect(() => {
    if (canManage && state && !state.complete) ceremony().then(setC, (e) => setErr(t("The key setup module didn't load: {e}", { e: (e as Error).message })));
  }, [canManage, state?.complete]);

  if (err) return <Note tone="bad">{err}</Note>;
  if (held) return <Note>{held}</Note>;
  if (!state || !choices) return <p className="muted">{t("Loading…")}</p>;

  const where = stage(state);
  const pin = state.pin;
  const pinNote = pin.sha256 && (
    <Note tone={pin.mismatch ? "bad" : "ok"}>
      {pin.mismatch
        ? t("MDM_CA_SHA256 names another root CA than the one registered. Devices pin the variable's value: remove the variable or set it to {db}.", { db: pin.database ?? "" })
        : t("Devices pin the root CA {hash} ({source}).", { hash: pin.sha256, source: pin.source === "environment" ? t("from MDM_CA_SHA256") : t("from the database") })}
    </Note>
  );

  if (where === "done") {
    return (
      <Section title={t("Key setup")} icon={ShieldCheck}>
        <Note tone="ok">{t("Every key and certificate authority this server needs is in place.")}</Note>
        {pinNote}
        <p>{tj("Devices can enroll now: see {link}.", { link: <a href="#/enroll">{t("Enrollment")}</a> })}</p>
      </Section>
    );
  }
  if (!state.kek) return <Note tone="bad">{t("MDM_KEK is not set, so the server can't hold signing keys or certificate authorities. Set it and restart the server, then come back here.")}</Note>;
  if (!canManage) return <Note>{t("Key setup isn't finished. Only an Owner can do it.")}</Note>;
  if (!c) return <p className="muted">{t("Loading…")}</p>;

  const register = async (k: Kit) => {
    setRunning(true);
    try {
      const s = await api.get<KeySetupState>("/key-setup");
      const list = steps(keyApi, c, k, choices, s);
      setProgress(list.map((x) => ({ id: x.id, done: false })));
      for (const [i, x] of list.entries()) {
        await x.run();
        setProgress((p) => p.map((q, j) => (j === i ? { ...q, done: true } : q)));
      }
      // Reload the page so no private key stays in this tab's memory.
      location.reload();
    } catch (e) {
      // A step that waits for a second admin ends the run here; opening the kit again goes on.
      if (e instanceof HeldError) setHeld(e.message);
      else setErr((e as Error).message);
    } finally {
      setRunning(false);
    }
  };

  const progressList = progress.length > 0 && (
    <ol className="steps">
      {progress.map((p) => (
        <li key={p.id}>
          {p.done ? <CircleCheck size={16} aria-hidden="true" /> : running ? <LoaderCircle size={16} className="spin" aria-hidden="true" /> : null} {stepLabel(p.id)}
        </li>
      ))}
    </ol>
  );

  if (where === "needs-kit" || kit) {
    return (
      <Section title={t("Key setup")} icon={KeyRound}>
        {where === "needs-kit" && !kit && <Note>{t("Key setup was started but isn't finished. Open the recovery kit made then to go on; without it the browser can't sign the rest.")}</Note>}
        {!kit ? (
          <KitOpener
            c={c}
            label={t("Open the kit and go on")}
            onOpen={(k) => {
              const bad = kitFits(k, state);
              if (bad) return bad === "trust-root" ? t("This kit holds another trust root than the one this server has.") : t("This kit holds another root CA than the one this server has.");
              setKit(k);
              void register(k);
              return null;
            }}
          />
        ) : (
          progressList
        )}
      </Section>
    );
  }

  const tooShort = !c.passphraseOk(pass);
  const mismatch = pass !== pass2;
  const make = () => {
    const k = makeKeys(c, choices, new Date().toISOString(), { console_url: location.origin, organization: choices.organization || undefined });
    download(c.sealKit(JSON.stringify(k), pass), kitFileName(choices.organization, new Date()));
    setPass("");
    setPass2("");
    setMade(k);
  };
  const flip = (role: string, on: boolean) => setChoices({ ...choices, intermediates: on ? [...choices.intermediates, role] : choices.intermediates.filter((r) => r !== role) });

  return (
    <Section title={t("Key setup")} icon={KeyRound}>
      <p>{t("This server has no offline keys yet. They are made here, in your browser: the private keys never reach the server. You keep them in a recovery kit, an encrypted file only your passphrase opens.")}</p>
      {!made ? (
        <div>
          <label className="field">
            <span className="label">{t("Organization name for the root CA")}</span>
            <input value={choices.organization} onChange={(e) => setChoices({ ...choices, organization: e.target.value })} />
          </label>
          <fieldset>
            <legend>{t("Certificate authorities")}</legend>
            {state.authorities.map((a) => (
              <label key={a.role} className="field checkbox">
                <input type="checkbox" checked={choices.intermediates.includes(a.role)} disabled={a.required} onChange={(e) => flip(a.role, e.target.checked)} />
                <span>
                  {a.role.replace(/_/g, " ")} {!a.required && <span className="muted">{t("(only for branch sites, remote staging or network certificates)")}</span>}
                </span>
              </label>
            ))}
          </fieldset>
          <details>
            <summary>{t("Use a root CA you already have")}</summary>
            <p className="hint">{t("Pick a P12 file, or a PEM file with the certificate and its private key. The key goes into your recovery kit and is never sent. Agents use an ECDSA root (P-256 or P-384); an RSA root (4096 bits or more) serves clients that take only RSA. A root you don't bring is made here.")}</p>
            {(["ecdsa", "rsa"] as const).map((f) => {
              const r = choices.own?.[f];
              return (
                r && (
                  <p key={f} style={{ overflowWrap: "anywhere" }}>
                    {f.toUpperCase()}: <span className="mono">
                      <Copyable value={r.sha256} what="SHA-256" />
                    </span>{" "}
                    <button className="small" onClick={() => setChoices({ ...choices, own: { ...choices.own, [f]: undefined } })}>
                      {t("Remove")}
                    </button>
                  </p>
                )
              );
            })}
            <CaFilePicker
              label={t("Choose a root CA file")}
              read={(m, file, password) => {
                const own = readOwnRoot(m, file, password);
                setChoices((ch) => ch && { ...ch, own: { ...ch.own, [own.family]: own.root_ca } });
              }}
            />
          </details>
          <label className="field checkbox">
            <input type="checkbox" checked={choices.releaseKey} onChange={(e) => setChoices({ ...choices, releaseKey: e.target.checked })} />
            <span>{t("A release key, to sign agent releases yourself (most sites use the publisher's)")}</span>
          </label>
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
          <button className="primary" disabled={tooShort || mismatch} onClick={make}>
            {t("Make the keys and download the kit")}
          </button>
        </div>
      ) : (
        <>
          <Note>{t("Check the kit you saved before anything is sent: open the downloaded file with its passphrase. Keep it on a USB stick or in a password manager, away from the server.")}</Note>
          <KitOpener
            c={c}
            label={t("Check the kit and register the keys")}
            onOpen={(k) => {
              if (!sameKeys(k, made)) return t("This file holds other keys than the ones just made. Pick the file you just downloaded.");
              setKit(k);
              void register(k);
              return null;
            }}
          />
          <p className="muted">
            {t("Trust root {kid}, root CA {sha}", { kid: made.fingerprints.trust_root, sha: made.fingerprints.root_ca_sha256 })}
          </p>
        </>
      )}
      {progressList}
    </Section>
  );
}
