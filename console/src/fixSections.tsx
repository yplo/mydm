// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The Fix it sections (owner, 25 Dec 2026; docs/design/key-setup-and-upgrade-wizards.md, "Fix it
// sections"): each upgrade check that needs attention has a section at the top of the Settings part
// where it is fixed, at its own address `#/settings/<part>/<check id>`. It says what is wrong and what
// its Fix it button changes, or what to do by hand where no button can do it. The part comes from the
// link the server sends (mdm-api/src/upgrade.rs `CHECKS`), so a new check needs its text here only.
import { type ReactNode, useState } from "react";
import { Wrench } from "lucide-react";
import { api } from "./api";
import { makeEmergencyAccount } from "./breakGlass";
import { PKI_CHANGED, type PkiOverview } from "./certAuthorities";
import { t, tj } from "./i18n";
import { HeldError, keyApi } from "./keyRequests";
import { NextRoot } from "./nextRoot";
import { useLoad } from "./pages";
import { TREE } from "./settingsTree";
import { nice, Note, Section } from "./ui";
import type { Check } from "./upgradeWizard";

/** An intermediate to make again. */
export interface Wanted {
  role: string;
  key_type: string;
}

/** The Settings part a check's link opens, when it has a Fix it section there. */
export function fixPart(link: string): string | null {
  const [hash, page, part, id] = link.split("/");
  return hash === "#" && page === "settings" && part && id ? part : null;
}

/** Whether a button can fix it. The others need a change in the server's environment, or a key made offline. */
export function hasButton(c: Check): boolean {
  if (c.id === "ca_key_types") return !!c.fix?.old_root || !!c.fix?.intermediates?.length;
  return c.id !== "kek" && c.id !== "revoked_cas_blocked" && c.id !== "restored_key_manifest" && c.id !== "settings_locked_stale" && !(c.id === "ca_pin" && c.fix?.mismatch);
}

/** Whether this account may open the page a check's link leads to. */
export function mayOpenFix(link: string, can: (perm: string) => boolean): boolean {
  const id = link.split("/")[2];
  const part = TREE.flatMap((g) => g.nodes.flatMap((n) => n.parts)).find((p) => p.id === id);
  return !part?.perm || can(part.perm);
}

/** The intermediates that have no request waiting for a signature yet. */
export function withoutRequest(wanted: Wanted[], o: PkiOverview): Wanted[] {
  const family = (w: Wanted) => (w.key_type.startsWith("rsa") ? "rsa" : "ecdsa");
  return wanted.filter((w) => !o.authorities.some((c) => c.role === w.role && c.status === "pending" && !!c.csr_pem && (c.key_family ?? "ecdsa") === family(w)));
}

/** Goes to a form on this page and puts the cursor in its first field. */
function startAt(id: string) {
  const el = document.getElementById(id);
  el?.scrollIntoView({ block: "start" });
  el?.querySelector<HTMLElement>("input:not([disabled]):not([type=checkbox]), button.primary")?.focus({ preventScroll: true });
}

function FixButton({ onClick, busy, allowed = true }: { onClick: () => void; busy?: boolean; allowed?: boolean }) {
  if (!allowed) return <Note>{t("Your role can't do this. Ask an Owner.")}</Note>;
  return (
    <button className="primary" disabled={busy} onClick={onClick}>
      <Wrench aria-hidden="true" />
      {t("Fix it")}
    </button>
  );
}

const roleNames = (list: Wanted[]) => list.map((w) => nice(w.role) + (w.key_type.startsWith("rsa") ? " (RSA)" : "")).join(", ");

/** Makes the requests for new intermediates, then signs them with the recovery kit. */
function Intermediates({ wanted, allowed }: { wanted: Wanted[]; allowed: boolean }) {
  const [o, err, reload] = useLoad<PkiOverview>("/pki");
  const [signing, setSigning] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);
  const fix = async () => {
    if (!o) return;
    setBusy(true);
    setFailed(null);
    try {
      // With two-admin approval each one waits by itself: ask for all of them, then say so.
      let held: HeldError | null = null;
      for (const w of withoutRequest(wanted, o)) {
        try {
          await keyApi.post("/pki/intermediates", w);
        } catch (e) {
          if (!(e instanceof HeldError)) throw e;
          held = e;
        }
      }
      if (held) throw held;
      setSigning(true);
    } catch (e) {
      setFailed((e as Error).message);
    }
    // Also after a failure: some requests may have been made.
    reload();
    window.dispatchEvent(new Event(PKI_CHANGED));
    setBusy(false);
  };
  const ready = signing && !!o && withoutRequest(wanted, o).length === 0;
  return (
    <>
      <p>{t("Fix it makes a new request for {roles}. You then open your recovery kit here to sign it. The server uses the new ones at once, and devices stay connected.", { roles: roleNames(wanted) })}</p>
      {(err || failed) && <Note tone="bad">{err ?? failed}</Note>}
      {ready ? (
        <>
          <NextRoot overview={o} only="sign" />
          <p className="hint">{t("No recovery kit? Download each request under Certificate authorities below, sign it on the offline machine and upload the certificate there.")}</p>
        </>
      ) : (
        <FixButton onClick={() => void fix()} busy={busy || !o} allowed={allowed} />
      )}
    </>
  );
}

/** Replaces an ECDSA P-256 root: makes the next one from the recovery kit. */
function OldRoot({ allowed }: { allowed: boolean }) {
  const [o, err] = useLoad<PkiOverview>("/pki");
  const [open, setOpen] = useState(false);
  return (
    <>
      <p>{t("The root CA uses an older key type (ECDSA P-256). Fix it opens your recovery kit here and makes the next root with P-384. Nothing switches yet: once devices know the new root, press Switch to it under Certificate authorities below.")}</p>
      {err && <Note tone="bad">{err}</Note>}
      {open && o ? <NextRoot overview={o} only="make" /> : <FixButton onClick={() => setOpen(true)} busy={!o} allowed={allowed} />}
    </>
  );
}

function CaKeyTypes({ fix, allowed }: { fix: NonNullable<Check["fix"]>; allowed: boolean }) {
  const old = fix.intermediates ?? [];
  return (
    <>
      <p>{t("This server's certificate authorities were made by an older release. Everything keeps working as it is; the new key types are stronger, and the RSA ones serve clients that take only RSA.")}</p>
      {fix.old_root && (
        <>
          <h3>{t("Root CA")}</h3>
          <OldRoot allowed={allowed} />
        </>
      )}
      {old.length > 0 && (
        <>
          <h3>{t("Intermediates")}</h3>
          {fix.old_root && <p>{t("Do this after you switched to the new root, so you sign them only once.")}</p>}
          <Intermediates wanted={old} allowed={allowed} />
        </>
      )}
      {fix.rsa_root_missing && (
        <>
          <h3>{t("RSA root CA")}</h3>
          <p>{tj("No button can do this: the key is made on your offline machine. Run {command} there and paste the line it prints under Register a root below. Then make a Server TLS intermediate with the key RSA 4096.", { command: <code className="mono">mydmctl keytool ca-root-new --key-type rsa-4096</code> })}</p> {/* i18n-ignore */}
        </>
      )}
    </>
  );
}

function UnsignedAgent({ packages, allowed, onFixed }: { packages: string[]; allowed: boolean; onFixed: () => void }) {
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  const fix = async () => {
    setBusy(true);
    try {
      const r = await api.patch<object>("/settings", { values: { "enrollment.allow_unsigned_windows_agent": true } });
      if ("request" in r) setMsg({ tone: "ok", text: t("Sent for approval: a different Owner must approve this change under Waiting for approval at the top of the page.") });
      onFixed();
    } catch (e) {
      setMsg({ tone: "bad", text: (e as Error).message });
    }
    setBusy(false);
  };
  return (
    <>
      <p>{t("The Windows agent packages on this server are not signed ({packages}). The Windows install command and network installs of Windows stop before they install the agent.", { packages: packages.join(", ") })}</p>
      <p>{tj("The safer way is a release with signed packages: see {link}.", { link: <a href="#/settings/agent-server-updates">{t("Agent and server updates")}</a> })}</p>
      <p>{t("Fix it turns on the setting Allow an unsigned Windows agent instead. PCs then warn and install the package, as long as it is exactly the file this server named. Install commands made before stop working: make new ones under Enrollment.")}</p>
      {msg && <Note tone={msg.tone}>{msg.text}</Note>}
      {msg?.tone !== "ok" && <FixButton onClick={() => void fix()} busy={busy} allowed={allowed} />}
    </>
  );
}

function body(c: Check, can: (perm: string) => boolean, owner: boolean, onFixed: () => void): ReactNode {
  const fix = c.fix ?? {};
  switch (c.id) {
    case "kek":
      return (
        <>
          <p>{t("The server has no key-encryption key, so it can't sign policies, and commands and offline codes are off.")}</p>
          <p>{tj("No button can do this: the key must not be stored with the data it protects. Set {variable} in the server's environment file to {value}, restart the server and keep a copy of the key in a safe place.", { variable: <code className="mono">MDM_KEK</code>, value: <code className="mono">kek-1:$(openssl rand 32 | basenc --base64url | tr -d =)</code> })}</p> {/* i18n-ignore */}
        </>
      );
    case "signing_keys":
      return (
        <>
          <p>{t("Signing keys or certificate authorities are missing. Devices can't enroll or get policies until they exist.")}</p>
          <p>{t("Fix it takes you to the form below. Your browser makes the keys and saves them in a recovery kit that only your passphrase opens; the server gets only what it needs.")}</p>
          <FixButton onClick={() => startAt("key-setup")} allowed={can("key.manage")} />
        </>
      );
    case "ca_pin":
      return fix.mismatch ? (
        <>
          <p>{tj("The variable {variable} names another root CA than the one this server uses. New devices would refuse to connect.", { variable: <code className="mono">MDM_CA_SHA256</code> })}</p> {/* i18n-ignore */}
          <p>{tj("No button can do this: the value is in the server's environment file. Remove the line, or set it to {value}, and restart the server.", { value: <code className="mono">{fix.sha256 ?? "—"}</code> })}</p>
        </>
      ) : (
        <>
          <p>{t("This server has no root CA yet, so install commands and QR codes can't tell devices which server to trust.")}</p>
          <p>{t("Fix it takes you to the form below. Your browser makes the keys and saves them in a recovery kit that only your passphrase opens; the server gets only what it needs.")}</p>
          <FixButton onClick={() => startAt("key-setup")} allowed={can("key.manage")} />
        </>
      );
    case "staging_intermediate":
      return (
        <>
          <p>{t("A staging machine is paired, but there is no certificate authority for staging machines, so it can't get its certificate.")}</p>
          <Intermediates wanted={fix.intermediates ?? [{ role: "staging", key_type: "ecdsa-p384" }]} allowed={can("key.manage")} />
        </>
      );
    case "ca_names":
      return (
        <>
          <p>{t("These certificate authorities don't name your organization and region as they are in Settings now: {roles}.", { roles: roleNames(fix.intermediates ?? []) })}</p>
          <Intermediates wanted={fix.intermediates ?? []} allowed={can("key.manage")} />
        </>
      );
    case "ca_key_types":
      return <CaKeyTypes fix={fix} allowed={can("key.manage")} />;
    case "revoked_cas_blocked":
      return (
        <>
          <p>{t("A certificate authority was revoked because its key leaked, but Windows devices still accept what it signed. MyDM didn't block it by itself, because policies use files with its signature.")}</p>
          <p>{t("Under Certificate authorities below, open Blocking in its row: sign the files again, then block it. MyDM blocks it by itself once no policy uses such a file.")}</p>
        </>
      );
    case "break_glass":
      return (
        <>
          <p>{t("There is no emergency Owner account. If single sign-on fails or every Owner loses their second step, nobody can sign in to this console.")}</p>
          <p>{t("Fix it opens the form for one. It makes an Owner account with a long password, shown once: print the sheet and lock it away.")}</p>
          <FixButton onClick={makeEmergencyAccount} allowed={can("user.break_glass")} />
        </>
      );
    case "legacy_edge":
      return (
        <>
          <p>{t("These hosts ran an edge of an older kind in the last week: {hosts}. It stops working once the host gets this release; devices there then download from the server.", { hosts: (fix.hosts ?? []).join(", ") })}</p>
          <p>{tj("Fix it takes you to the form for a new site. Add the site, add an edge to it, then start the host with {server} and the join token you get.", { server: <code className="mono">MDM_SERVER_URL</code> })}</p> {/* i18n-ignore */}
          <FixButton onClick={() => startAt("sites-form")} allowed={can("site.manage")} />
        </>
      );
    case "windows_agent_signed":
      return <UnsignedAgent packages={fix.packages ?? []} allowed={owner} onFixed={onFixed} />;
    case "restored_key_manifest":
      return (
        <>
          <p>{t("This server was restored from a backup. If a key manifest was signed after that backup, devices hold it and refuse the older one the server has now.")}</p>
          <p>{t("No button can do this: the key manifest is signed with the trust root, which is offline. Repeat the key changes made since the backup, download the draft manifest under Signing keys below, sign it on the offline machine and upload the result. That is safe even when nothing was changed.")}</p>
        </>
      );
    case "settings_locked_stale":
      return (
        <>
          <p>{t("The server's environment sets these settings to a value that is no longer valid, so they can't be changed here either:")}</p>
          <ul>
            {(fix.variables ?? []).map((v) => (
              <li key={v.env}>
                <code className="mono">{v.env}</code> ({v.title})
              </li>
            ))}
          </ul>
          <p>{t("No button can do this: the values are in the server's environment file. Correct each line, or remove it to change the setting in this console, and restart the server.")}</p>
        </>
      );
    default:
      // A check this console doesn't know: the server's own words.
      return <p>{c.what}</p>;
  }
}

/** The sections of one Settings part: every check fixed there that needs attention, and the one the
 * address names once it is fixed. `owner`: may change Owner settings. */
export function FixSections({ part, at, checks, can, owner, onFixed }: { part: string; at?: string; checks: Check[]; can: (perm: string) => boolean; owner: boolean; onFixed: () => void }) {
  const here = checks.filter((c) => fixPart(c.link) === part && (c.state === "needs_attention" || c.id === at));
  return here.map((c) => (
    <div key={c.id} id={`fix-${c.id}`} className="anchor">
      <Section title={c.title} icon={Wrench} className={c.state === "needs_attention" ? "fix-section" : undefined}>
        {c.state === "needs_attention" ? (
          body(c, can, owner, onFixed)
        ) : (
          <Note tone="ok">
            {t("This is fixed.")} <a href="#/settings/upgrade">{t("Back to After the upgrade")}</a>
          </Note>
        )}
      </Section>
    </div>
  ));
}
