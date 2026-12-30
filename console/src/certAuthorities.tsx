// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Certificate authorities (Settings → Signing keys and certificates): the root CAs, the
// intermediates they signed, and replacing the root step by step while devices stay connected
// (docs/design/root-ca-rotation.md). Only certificates are sent from here; root keys are used offline
// or, from the recovery kit, in the browser tab (nextRoot.tsx).
// Certificate health (GET /api/v1/pki/health): when each CA ends, how the certificates issued to
// devices, edges and staging machines stand, which certificate each of the server's own services
// shows, and the banner that warns admins before a CA in use ends.

import { Fragment, useEffect, useState } from "react";
import { BadgeCheck, CircleCheck, Clock, Download, FileText, HeartPulse, Plus } from "lucide-react";
import { api, ApiError, getToken } from "./api";
import { fmtDate, fmtDateTime, t, tj, tn } from "./i18n";
import { Err, fail, Msg, useLoad, type Flash } from "./pages";
import { intermediateOf, readCertificates, rootOf as rootInFile } from "./caFiles";
import { CaFilePicker, CertView } from "./caFormats";
import { type BlockReach, BlockNotes, blockState, LeakForm, RevokedCa } from "./blockedCas";
import { NextRoot } from "./nextRoot";
import { HeldError, keyApi } from "./keyRequests";
import { nice, Note, Section, Status } from "./ui";
import { Copyable } from "./copyField";

export interface Ca {
  id: string;
  role: string;
  status: string;
  csr_pem?: string | null;
  cert_pem?: string | null;
  cert_sha256?: string | null;
  not_after?: string | null;
  created_at: string;
  cross_cert_pem?: string | null;
  /** `ecdsa` (what agents use) or `rsa` (server TLS for clients that take only RSA, and code signing). */
  key_family?: string;
  /** Blocked on Windows devices since; `block_decided_at` is empty where nobody chose yet. */
  blocked_at?: string | null;
  blocked_by?: string | null;
  block_decided_at?: string | null;
}

export interface Rotation {
  trust_version: number | null;
  devices: { current: number; behind: number; not_reported: number };
  signed_by: { intermediate_id: string; root_id: string }[];
}

export interface PkiOverview {
  authorities: Ca[];
  rotation: Rotation;
  blocks?: { devices: BlockReach | null; can_sign: boolean };
}

/** Devices that switching to this root would leave without knowing it (mdm-api `activate_root`). */
export function missingForSwitch(root: Ca, r: Rotation): number {
  const told = r.trust_version === null ? r.devices.current + r.devices.behind : r.devices.behind;
  return told + (root.cross_cert_pem ? 0 : r.devices.not_reported);
}

/** Devices that may know only a leaked root and would be shut out (mdm-api `retire_root`). */
export function missingForCompromised(r: Rotation): number {
  return r.devices.behind + r.devices.not_reported + (r.trust_version === null ? r.devices.current : 0);
}

/** Intermediates in use that a root signed: it can't be retired before they are replaced. */
export function signedBy(root: Ca, o: PkiOverview): Ca[] {
  const ids = o.rotation.signed_by.filter((s) => s.root_id === root.id).map((s) => s.intermediate_id);
  return o.authorities.filter((c) => ids.includes(c.id));
}

/** Where a rotation stands, from the root CAs' statuses. */
export function phase(o: PkiOverview): "none" | "announced" | "switched" {
  const roots = o.authorities.filter((c) => c.role === "root");
  if (roots.some((r) => r.status === "next")) return "announced";
  return roots.some((r) => r.status === "retiring") ? "switched" : "none";
}

/** Roles that can have an RSA CA beside the ECDSA one. */
const RSA_ROLES = ["server_tls", "code_signing"];
const ROLES = ["device_identity", "server_tls", "edge", "staging", "network", "code_signing"];

/** What withdrawing an intermediate does (mdm-api `withdraw_intermediate`): `cancel` a pending
 * request, `withdraw` an RSA CA in use, `revoke` a replaced one whose key leaked. An
 * ECDSA intermediate in use is replaced with New intermediate instead, so nothing is left without
 * an issuer. */
export function withdrawals(c: Ca): ("cancel" | "withdraw" | "revoke")[] {
  if (c.status === "pending") return ["cancel"];
  if (c.status === "active") return c.key_family === "rsa" ? ["withdraw", "revoke"] : [];
  return c.status === "retired" ? ["revoke"] : [];
}

/** Whether a root can be withdrawn while in use: only the RSA chain's last root, which is optional. */
export function rsaRootWithdrawable(r: Ca, o: PkiOverview): boolean {
  if (r.status !== "active" || r.key_family !== "rsa") return false;
  return !o.authorities.some((c) => c.role === "root" && c.id !== r.id && c.key_family === "rsa" && c.status === "active");
}

/** The device count in the server's refusal to revoke ("3 devices hold a certificate…"). */
export function devicesInRefusal(message: string): number | null {
  const m = /^(\d+) devices hold/.exec(message);
  return m ? Number(m[1]) : null;
}

const family = (c: Ca) => (c.key_family === "rsa" ? "RSA" : "ECDSA");

function download(name: string, text: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "application/x-pem-file" }));
  a.download = name;
  a.click();
}

/** The line `ca-root-next` (or `ca-root-new`) prints, or a certificate alone. Anything holding a private key is refused. */
export function parseRoot(text: string): { certificate_pem: string; cross_certificate_pem?: string } | { error: string } {
  if (/PRIVATE KEY/.test(text) || /"key"\s*:/.test(text)) return { error: t("That is the private key file. Keep it offline and paste only the line the command printed.") };
  if (text.trim().startsWith("-----BEGIN CERTIFICATE-----")) return { certificate_pem: text.trim() };
  try {
    const k = JSON.parse(text) as Record<string, unknown>;
    if (typeof k.certificate_pem === "string") return { certificate_pem: k.certificate_pem, ...(typeof k.cross_certificate_pem === "string" ? { cross_certificate_pem: k.cross_certificate_pem } : {}) };
  } catch {
    // Reported below.
  }
  return { error: t("Paste the line the command printed, with certificate_pem.") };
}

/** Sent when something outside this section changed the authorities (fixSections.tsx). */
export const PKI_CHANGED = "mydm-pki-changed";

export function CertAuthorities({ canManage }: { canManage: boolean }) {
  const [o, err, reload] = useLoad<PkiOverview>("/pki");
  useEffect(() => {
    window.addEventListener(PKI_CHANGED, reload);
    return () => window.removeEventListener(PKI_CHANGED, reload);
  }, [reload]);
  const [msg, setMsg] = useState<Flash>(null);
  const [line, setLine] = useState("");
  const [role, setRole] = useState(ROLES[0]);
  const [rsa, setRsa] = useState(false);
  /** The CA whose certificate is shown under its row. */
  const [shown, setShown] = useState<string | null>(null);
  /** The CA whose leak form, or whose blocking, is open under its row. */
  const [open, setOpen] = useState<string | null>(null);
  const act = async (fn: () => Promise<unknown>, ok: string) => {
    try {
      await fn();
      setMsg(ok);
      reload();
    } catch (e) {
      setMsg(e instanceof HeldError ? e.message : fail(e));
    }
  };
  if (!o) return <Section title={t("Certificate authorities")} icon={BadgeCheck}><Err msg={err} /></Section>;
  const roots = o.authorities.filter((c) => c.role === "root");
  const others = o.authorities.filter((c) => c.role !== "root");
  const rootOf = (c: Ca) => roots.find((r) => o.rotation.signed_by.some((s) => s.intermediate_id === c.id && s.root_id === r.id));
  const short = (c?: Ca) => c?.cert_sha256?.slice(0, 12) ?? "—";
  const showButton = (c: Ca) =>
    c.cert_pem && (
      <button aria-expanded={shown === c.id} onClick={() => setShown(shown === c.id ? null : c.id)}>
        <FileText aria-hidden="true" />
        {t("Certificate")}
      </button>
    );
  const certRow = (c: Ca) =>
    shown === c.id &&
    c.cert_pem && (
      <tr>
        <td colSpan={6}>
          <CertView pem={c.cert_pem} role={c.role} sha256={c.cert_sha256} />
          {c.cross_cert_pem && (
            <>
              <h4>{t("Signed by the root before")}</h4>
              <CertView pem={c.cross_cert_pem} role={`${c.role}-cross`} sha256={c.cert_sha256} />
            </>
          )}
        </td>
      </tr>
    );
  const now = phase(o);
  const d = o.rotation.devices;
  const withdraw = async (c: Ca, body: { compromised: boolean; block?: boolean; confirm_files?: number }, ok: string) => {
    const post = (n?: number) => keyApi.post(`/pki/intermediates/${c.id}/withdraw`, n === undefined ? body : { ...body, confirm_devices: n });
    try {
      await post();
    } catch (e) {
      // Revoking cuts off the devices that hold its certificates: ask again with their number.
      const n = e instanceof ApiError && e.status === 409 ? devicesInRefusal(e.message) : null;
      if (n === null) return setMsg(e instanceof HeldError ? e.message : fail(e));
      if (!confirm(tn(n, "1 device holds a certificate from this intermediate. It loses its connection and must be enrolled again. Go on?", "{n} devices hold a certificate from this intermediate. They lose their connection and must be enrolled again. Go on?"))) return;
      return act(() => post(n), ok);
    }
    setMsg(ok);
    reload();
  };
  const step = (r: Ca, what: "activate" | "retire", missing: number, body: Record<string, unknown>, ask: string, ok: string) => {
    const left = missing ? `\n\n${tn(missing, "1 device does not know the new root yet and may lose its connection.", "{n} devices do not know the new root yet and may lose their connection.")}` : "";
    if (confirm(ask + left)) void act(() => keyApi.post(`/pki/roots/${r.id}/${what}`, missing ? { ...body, confirm_missing: missing } : body), ok);
  };
  return (
    <Section title={t("Certificate authorities")} icon={BadgeCheck}>
      <Err msg={err} />
      <Msg msg={msg} />
      <p className="hint">{t("Devices trust the server through a root CA whose key stays offline. To replace it, announce the next root, wait until devices know it, switch, renew the intermediates and retire the old one. Devices stay connected throughout.")}</p>
      {now === "announced" && <Note>{t("The next root is announced. Switch to it once the devices below know it.")}</Note>}
      {now === "switched" && <Note>{t("The new root is in use. Create and sign each intermediate again with it, then retire the old root.")}</Note>}
      {now !== "none" && (
        <p>
          {t("Devices: {current} know the newest list of roots, {behind} not yet, {old} run an agent that does not report it.", { current: d.current, behind: d.behind, old: d.not_reported })}
        </p>
      )}
      <table>
        <thead>
          <tr>
            <th>{t("Root CA (SHA-256)")}</th>
            <th>{t("Key")}</th>
            <th>{t("Status")}</th>
            <th>{t("Valid until")}</th>
            <th>{t("Signed by the root before")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {roots.map((r, i) => (
            <Fragment key={r.id}>
            <tr>
              <td className="mono" style={{ overflowWrap: "anywhere" }}>
                <Copyable quiet="touch" value={r.cert_sha256} what="SHA-256" />
              </td>
              <td>{family(r)}</td>
              <td>
                <Status value={r.status} />
              </td>
              <td>{fmtDate(r.not_after)}</td>
              <td>{r.cross_cert_pem ? t("Yes") : i === 0 ? "—" : t("No")}</td>
              <td>
                {showButton(r)}
                {canManage && r.status === "next" && (
                  <>
                    <button onClick={() => step(r, "activate", missingForSwitch(r, o.rotation), {}, t("Switch to this root? New intermediates are signed by it from now on."), t("Switched. Now create the intermediates again and sign them."))}>
                      <CircleCheck aria-hidden="true" />
                      {t("Switch to it")}
                    </button>
                    <button onClick={() => step(r, "retire", 0, {}, t("Give up this root? It can't be registered again."), t("Root given up"))}>{t("Give up")}</button>
                  </>
                )}
                {canManage && r.status === "retiring" && (
                  <>
                    <button disabled={signedBy(r, o).length > 0} onClick={() => step(r, "retire", 0, {}, t("Retire this root? Devices stop trusting it."), t("Root retired"))}>
                      <Clock aria-hidden="true" />
                      {t("Retire")}
                    </button>
                    <button className="danger" disabled={signedBy(r, o).length > 0} onClick={() => step(r, "retire", missingForCompromised(o.rotation), { compromised: true }, t("Retire this root because its key leaked? Devices that know only this root must be enrolled again."), t("Root revoked"))}>
                      {t("Its key leaked")}
                    </button>
                    {signedBy(r, o).length > 0 && <p className="hint">{t("Still signs: {roles}", { roles: signedBy(r, o).map((c) => nice(c.role)).join(", ") })}</p>}
                  </>
                )}
                {canManage && rsaRootWithdrawable(r, o) && (
                  <>
                    <button disabled={signedBy(r, o).length > 0} onClick={() => step(r, "retire", 0, {}, t("Withdraw the RSA root? Devices drop it from their trust stores at their next sync, and clients that take only RSA can no longer reach the server."), t("RSA root withdrawn"))}>
                      {t("Withdraw")}
                    </button>
                    {signedBy(r, o).length > 0 && <p className="hint">{t("Withdraw its intermediates first: {roles}", { roles: signedBy(r, o).map((c) => nice(c.role)).join(", ") })}</p>}
                  </>
                )}
              </td>
            </tr>
            {certRow(r)}
            </Fragment>
          ))}
        </tbody>
      </table>
      {canManage && <NextRoot overview={o} />}
      {canManage && (
        <details>
          <summary>{t("Register a root")}</summary>
          <p className="hint">{tj("On the offline machine, make the next root from the one in use with {command}, then paste the line it prints.", { command: <span className="mono">mydmctl keytool ca-root-next</span> })}</p> {/* i18n-ignore */}
          <textarea className="mono" rows={4} style={{ width: "100%" }} aria-label={t("Line the command printed")} placeholder='{"certificate_pem":"…","cross_certificate_pem":"…","sha256":"…"}' value={line} onChange={(e) => setLine(e.target.value)} /> {/* i18n-ignore */}
          <button
            disabled={!line.trim()}
            onClick={() => {
              const r = parseRoot(line);
              // Never leave a private key in the form.
              setLine("");
              if ("error" in r) setMsg(r);
              else void act(() => keyApi.post("/pki/roots", r), t("Root registered"));
            }}
          >
            <Plus aria-hidden="true" />
            {t("Register")}
          </button>
          <p className="hint">{t("Or pick the root's certificate: PEM, CER, DER or P12. A file with the old root's signature too (cross-signed) is best. A private key in the file stays in your browser.")}</p>
          <CaFilePicker
            label={t("Choose a certificate file")}
            read={(m, file, password) => {
              const r = rootInFile(readCertificates(m, file, password));
              if (!r) throw new Error(t("There is no root CA certificate in this file."));
              void act(() => keyApi.post("/pki/roots", r), t("Root registered"));
            }}
          />
        </details>
      )}
      <h3>{t("Intermediates")}</h3>
      <BlockNotes o={o} />
      <table>
        <thead>
          <tr>
            <th>{t("Used for")}</th>
            <th>{t("Key")}</th>
            <th>{t("Status")}</th>
            <th>{t("Valid until")}</th>
            <th>{t("Signed by")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {others.map((c) => (
            <Fragment key={c.id}>
            <tr>
              <td>{nice(c.role)}</td>
              <td>{family(c)}</td>
              <td>
                <Status value={c.status} />
                {c.blocked_at && (
                  <div className="muted small-text" title={c.blocked_by ?? undefined}>
                    {t("Blocked on Windows since {when}", { when: fmtDate(c.blocked_at) })}
                  </div>
                )}
              </td>
              <td>{fmtDate(c.not_after)}</td>
              <td className="mono">{short(rootOf(c))}</td>
              <td>
                {showButton(c)}
                {canManage && !c.cert_pem && c.csr_pem && (
                  <>
                    <button onClick={() => download(`${c.role}.csr.pem`, c.csr_pem ?? "")}>
                      <Download aria-hidden="true" />
                      {t("Certificate request")}
                    </button>
                    <CaFilePicker
                      label={t("Upload certificate")}
                      read={(m, file, password) => {
                        const pem = intermediateOf(readCertificates(m, file, password));
                        if (!pem) throw new Error(t("There is no intermediate CA certificate in this file."));
                        void act(() => keyApi.post(`/pki/intermediates/${c.id}/certificate`, { certificate_pem: pem }), t("Intermediate in use"));
                      }}
                    />
                  </>
                )}
                {canManage &&
                  withdrawals(c).map((w) =>
                    w === "cancel" ? (
                      <button key={w} onClick={() => confirm(t("Cancel this request? Its key is discarded.")) && void withdraw(c, { compromised: false }, t("Request cancelled"))}>
                        {t("Cancel")}
                      </button>
                    ) : w === "withdraw" ? (
                      <button key={w} onClick={() => confirm(c.role === "code_signing" ? t("Withdraw the RSA code-signing CA? New files are signed with ECDSA; files signed before stay as they are.") : t("Withdraw the RSA server CA? Clients that take only RSA can no longer reach the server; everything else uses the ECDSA chain.")) && void withdraw(c, { compromised: false }, t("Intermediate withdrawn"))}>
                        {t("Withdraw")}
                      </button>
                    ) : (
                      <button key={w} className="danger" aria-expanded={open === c.id} onClick={() => setOpen(open === c.id ? null : c.id)}>
                        {t("Its key leaked")}
                      </button>
                    ),
                  )}
                {canManage && blockState(c) !== "none" && (
                  <button aria-expanded={open === c.id} onClick={() => setOpen(open === c.id ? null : c.id)}>
                    {t("Blocking")}
                  </button>
                )}
              </td>
            </tr>
            {certRow(c)}
            {open === c.id && canManage && (
              <tr>
                <td colSpan={6}>
                  {blockState(c) !== "none" ? (
                    <RevokedCa ca={c} canSign={o.blocks?.can_sign ?? false} changed={reload} />
                  ) : (
                    withdrawals(c).includes("revoke") && (
                      <LeakForm
                        ca={c}
                        close={() => setOpen(null)}
                        revoke={(block, files) => {
                          setOpen(null);
                          void withdraw(c, block ? { compromised: true, block, confirm_files: files } : { compromised: true }, block ? t("Intermediate revoked and blocked") : t("Intermediate revoked"));
                        }}
                      />
                    )
                  )}
                </td>
              </tr>
            )}
            </Fragment>
          ))}
        </tbody>
      </table>
      {canManage && (
        <>
          <p className="hint">{tj("Create an intermediate, then sign its request with your recovery kit above, or on the offline machine with {command} and upload the certificate.", { command: <span className="mono">mydmctl keytool ca-sign-intermediate</span> })}</p> {/* i18n-ignore */}
          <div className="buttons">
            <select aria-label={t("Used for")} value={role} onChange={(e) => setRole(e.target.value)}>
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {nice(r)}
                </option>
              ))}
            </select>
            {RSA_ROLES.includes(role) && (
              <select aria-label={t("Key")} value={rsa ? "rsa-4096" : "ecdsa-p384"} onChange={(e) => setRsa(e.target.value === "rsa-4096")}>
                <option value="ecdsa-p384">ECDSA P-384</option> {/* i18n-ignore */}
                <option value="rsa-4096">{t("RSA 4096 (sign with the RSA root)")}</option>
              </select>
            )}
            <button onClick={() => act(() => keyApi.post("/pki/intermediates", { role, key_type: RSA_ROLES.includes(role) && rsa ? "rsa-4096" : "ecdsa-p384" }), t("Intermediate created: sign its request with your recovery kit, or download it and sign it offline."))}>
              <Plus aria-hidden="true" />
              {t("New intermediate")}
            </button>
          </div>
        </>
      )}
    </Section>
  );
}

export interface CaHealth {
  id: string;
  role: string;
  /** `ecdsa` or `rsa`. */
  key_family?: string;
  status: string;
  cert_sha256?: string | null;
  not_after?: string | null;
  days_left?: number | null;
  state: "ok" | "ending_soon" | "ended" | "no_certificate" | string;
  warn: boolean;
}

export interface IssuedHealth {
  kind: "device" | "edge" | "staging" | string;
  valid: number;
  ending_soon: number;
  ended: number;
}

export interface PkiHealth {
  ca_warn_days: number;
  cert_warn_days: number;
  authorities: CaHealth[];
  issued: IssuedHealth[];
  server_renew_days: number;
  /** The client certificate MyDM uses at the OpenID Connect provider, while it does. */
  oidc_client?: { kid: string; days_left: number; state: string; warn: boolean };
  /** What the server's own services show now. */
  server_certs?: ServerCert[];
}

export interface ServerCert {
  service: "device_api" | "mqtt" | "device_sso" | "reverse_proxy" | string;
  host: string;
  address: string;
  /** `ca`: renewed by the service; `file`: read from files. */
  source: "ca" | "file" | string;
  names: string[];
  issuer?: string | null;
  key_family?: string | null;
  sha256?: string | null;
  not_after?: string | null;
  days_left?: number | null;
  renews_at?: string | null;
  error?: string | null;
  error_since?: string | null;
  state: "ok" | "ending_soon" | "ended" | "failing" | "no_certificate" | string;
  warn: boolean;
}

function serviceLabel(service: string): string {
  if (service === "device_api") return t("Device API");
  if (service === "mqtt") return t("MQTT push");
  if (service === "device_sso") return t("Silent sign-in address");
  if (service === "reverse_proxy") return t("Reverse proxy files");
  return service;
}

/** The sentence for each of the server's own certificates that needs somebody, the worst first. */
export function serverCertWarnings(h: PkiHealth): string[] {
  return (h.server_certs ?? [])
    .filter((c) => c.warn)
    .sort((a, b) => (a.days_left ?? -1) - (b.days_left ?? -1))
    .map((c) => {
      const what = `${serviceLabel(c.service)} (${c.host})`;
      if (c.state === "no_certificate") return t("{what} has no certificate.", { what });
      if (c.state === "ended") return t("The certificate of {what} has ended.", { what });
      if (c.state === "failing") return t("The certificate of {what} can't be replaced.", { what });
      return tn(c.days_left ?? 0, "The certificate of {what} comes from files and ends in {n} day.", "The certificate of {what} comes from files and ends in {n} days.", { what });
    });
}

/** The sentence about the client certificate sign-in depends on, once it ends soon or has ended. */
export function signInCertWarning(h: PkiHealth): string | null {
  const c = h.oidc_client;
  if (!c?.warn) return null;
  return c.state === "ended"
    ? t("The client certificate for single sign-on has ended: people can't sign in through the identity provider.")
    : tn(c.days_left, "The client certificate for single sign-on ends in {n} day; people can't sign in with it after that.", "The client certificate for single sign-on ends in {n} days; people can't sign in with it after that.");
}

/** The sentence for a CA admins are warned about, the soonest first. */
export function healthWarnings(h: PkiHealth): string[] {
  return h.authorities
    .filter((c) => c.warn)
    .sort((a, b) => (a.days_left ?? 0) - (b.days_left ?? 0))
    .map((c) => {
      const rsa = c.key_family === "rsa";
      const what =
        c.role === "root" ? (rsa ? t("The RSA root CA") : t("The root CA")) : rsa ? t("The RSA {role} intermediate", { role: nice(c.role) }) : t("The {role} intermediate", { role: nice(c.role) });
      return c.state === "ended" || (c.days_left ?? 0) < 0
        ? t("{what} has ended.", { what })
        : tn(c.days_left ?? 0, "{what} ends in {n} day.", "{what} ends in {n} days.", { what });
    });
}

function kindLabel(kind: string): string {
  if (kind === "device") return t("Devices");
  if (kind === "edge") return t("Edges");
  if (kind === "staging") return t("Staging machines");
  if (kind === "network") return t("Company Wi-Fi certificates");
  return kind;
}

function serverStateLabel(c: ServerCert): string {
  if (c.state === "ok") return t("OK");
  if (c.state === "ending_soon") return t("Ends soon");
  if (c.state === "ended") return t("Ended");
  if (c.state === "failing") return t("Can't be replaced");
  if (c.state === "no_certificate") return t("No certificate");
  return c.state;
}

/** The certificate each of the server's services shows, in certificate health. */
export function ServerCerts({ rows }: { rows: ServerCert[] }) {
  return (
    <>
      <h3>{t("Server certificates")}</h3>
      {rows.length === 0 ? (
        <p className="muted">{t("No service reports a certificate of its own.")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Service")}</th>
              <th>{t("Names")}</th>
              <th>{t("Issuer")}</th>
              <th>{t("Key")}</th>
              <th>{t("Valid until")}</th>
              <th>{t("Next renewal")}</th>
              <th>{t("Health")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((c, i) => (
              <tr key={i}>
                <td>
                  {serviceLabel(c.service)}
                  <div className="muted small-text">
                    {c.host} · {c.address}
                  </div>
                </td>
                <td>
                  {c.names.join(", ")}
                  {c.sha256 && (
                    <div className="muted mono small-text" title={c.sha256}>
                      SHA-256 {c.sha256.slice(0, 16)}… {/* i18n-ignore */}
                    </div>
                  )}
                </td>
                <td>{c.issuer ?? "—"}</td>
                <td>{c.key_family === "rsa" ? "RSA" : c.key_family === "ecdsa" ? "ECDSA" : "—"}</td>
                <td>{c.not_after ? fmtDate(c.not_after) : "—"}</td>
                <td>{c.source === "file" ? t("By you: it comes from files") : c.renews_at ? fmtDate(c.renews_at) : "—"}</td>
                <td>
                  {c.warn ? <Status value="failed" label={serverStateLabel(c)} /> : serverStateLabel(c)}
                  {c.error && <div className="muted small-text">{c.error_since ? t("Since {when}: {error}", { when: fmtDateTime(c.error_since), error: c.error }) : c.error}</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

function stateLabel(c: CaHealth): string {
  if (c.state === "ok") return t("OK");
  if (c.state === "ending_soon") return t("Ends soon");
  if (c.state === "ended") return t("Ended");
  if (c.state === "no_certificate") return t("Waiting for its certificate");
  return c.state;
}

/** Certificate health, above the certificate authorities on their Settings page. */
export function CertHealth() {
  const [h, err] = useLoad<PkiHealth>("/pki/health");
  if (!h) return <Section title={t("Certificate health")} icon={HeartPulse}><Err msg={err} /></Section>;
  const warnings = healthWarnings(h);
  const signIn = signInCertWarning(h);
  const server = serverCertWarnings(h);
  return (
    <Section title={t("Certificate health")} icon={HeartPulse}>
      {server.length > 0 && <Note tone="bad">{server.join(" ")}</Note>}
      {warnings.length > 0 && (
        <Note tone="bad">
          {warnings.join(" ")} {t("Replace it before then: devices need time to learn the next one.")}
        </Note>
      )}
      {signIn && (
        <Note tone="bad">
          {signIn} <a href="#/settings/sso">{t("Single sign-on")}</a>
        </Note>
      )}
      <table>
        <thead>
          <tr>
            <th>{t("Used for")}</th>
            <th>{t("Key")}</th>
            <th>{t("Status")}</th>
            <th>{t("Valid until")}</th>
            <th>{t("Days left")}</th>
            <th>{t("Health")}</th>
          </tr>
        </thead>
        <tbody>
          {h.authorities.map((c) => (
            <tr key={c.id}>
              <td>{c.role === "root" ? t("Root CA") : nice(c.role)}</td>
              <td>{c.key_family === "rsa" ? "RSA" : "ECDSA"}</td>
              <td>
                <Status value={c.status} />
              </td>
              <td>{c.not_after ? fmtDate(c.not_after) : "—"}</td>
              <td>{c.days_left ?? "—"}</td>
              <td>{c.warn ? <Status value="failed" label={stateLabel(c)} /> : stateLabel(c)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <h3>{t("Certificates issued")}</h3>
      {h.issued.length === 0 ? (
        <p className="muted">{t("No certificates issued yet.")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Holder")}</th>
              <th>{t("Valid")}</th>
              <th>{tn(h.cert_warn_days, "Ends within {n} day", "Ends within {n} days")}</th>
              <th>{t("Ended")}</th>
            </tr>
          </thead>
          <tbody>
            {h.issued.map((i) => (
              <tr key={i.kind}>
                <td>{kindLabel(i.kind)}</td>
                <td>{i.valid}</td>
                <td>{i.ending_soon}</td>
                <td>{i.ended}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <ServerCerts rows={h.server_certs ?? []} />
      <p className="hint">
        {t("Each holder's newest certificate counts. Agents renew theirs at 70 % of the lifetime, so one that ends soon or has ended is usually a device that has been offline for long.")}{" "}
        {tn(h.server_renew_days, "Server certificates made from the server TLS CA renew themselves {n} day before they end.", "Server certificates made from the server TLS CA renew themselves {n} days before they end.")}
      </p>
    </Section>
  );
}

const HEALTH_LATER = "mydm-cert-health-later";

function laterSet(): boolean {
  try {
    return sessionStorage.getItem(HEALTH_LATER) === "1";
  } catch {
    return false;
  }
}

/** How long the banner keeps the health it loaded: the answer counts every issued certificate. */
export const HEALTH_REFRESH_MS = 60 * 60 * 1000;

/** What the banner loaded, for which session (the token it was asked with), and when. */
export interface HealthCache {
  at: number;
  session: string | null;
  h: PkiHealth | null;
}

/** The cached answer, only for the session that asked for it: never another person's or tenant's. */
export function cachedFor(c: HealthCache | null, session: string | null): PkiHealth | null {
  return c && c.session === session ? c.h : null;
}

/** Whether the banner should ask the server again: never loaded, loaded for another session (signed
 * out and in again, or acting as another account), or loaded over an hour ago. */
export function healthDue(c: HealthCache | null, session: string | null, now: number): boolean {
  return !c || c.session !== session || now - c.at >= HEALTH_REFRESH_MS;
}

// Kept outside the component: the page area is mounted again on every page change. Signing out
// doesn't reload the page, so every read checks the session it belongs to.
let loaded: HealthCache | null = null;

/** The warning on every page while a certificate authority in use ends soon or one of the server's own certificates needs somebody; hidden for this sign-in after "Later". */
export function CertHealthBanner({ route }: { route: string }) {
  const [h, setH] = useState<PkiHealth | null>(() => cachedFor(loaded, getToken()));
  const [later, setLater] = useState(laterSet);
  useEffect(() => {
    const session = getToken();
    if (!healthDue(loaded, session, Date.now())) return;
    loaded = { at: Date.now(), session, h: cachedFor(loaded, session) };
    api.get<PkiHealth>("/pki/health").then(
      (x) => {
        loaded = { at: Date.now(), session, h: x };
        // A sign-in that changed while the answer was on its way doesn't get it.
        if (getToken() === session) setH(x);
      },
      () => undefined,
    );
  }, []);
  if (!h || later || route.startsWith("settings/cert-authorities")) return null;
  const ca = [...healthWarnings(h), ...serverCertWarnings(h)][0];
  const signIn = signInCertWarning(h);
  if (!ca && !signIn) return null;
  return (
    <Note tone="bad">
      {ca && (
        <>
          {ca} <a href="#/settings/cert-authorities">{t("See certificate health")}</a>{" "}
        </>
      )}
      {signIn && (
        <>
          {signIn} <a href="#/settings/sso">{t("Single sign-on")}</a>{" "}
        </>
      )}
      <button
        className="link"
        onClick={() => {
          try {
            sessionStorage.setItem(HEALTH_LATER, "1");
          } catch {
            // Hidden for this page only.
          }
          setLater(true);
        }}
      >
        {t("Later")}
      </button>
    </Note>
  );
}
