// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// SAML 2.0 single sign-on settings (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"):
// the identity provider's metadata, attribute names, role mappings, its certificates, and MyDM's
// own signing keys with their change (prepare next, activate, retire), which also open encrypted
// assertions.

import { useState } from "react";
import { api } from "./api";
import { useLoad, type Flash } from "./pages";
import { heldOrFail, roleApi, RoleHeldError } from "./roleRequests";
import { KeyRound, RefreshCw, ShieldCheck } from "lucide-react";
import { Note, Status } from "./ui";
import { fmtDateTime, t } from "./i18n";
import { formChanges } from "./changes";
import { SaveBar } from "./saveBar";
import { mappingsText, RoleMappings, type Mapping } from "./access";
import { Copyable } from "./copyField";

interface IdpCert {
  sha256: string;
  subject: string;
  not_after: string;
  source: "metadata" | "manual";
}

interface SamlProvider {
  issuer: string;
  sp_entity_id: string;
  acs_url: string;
  groups_attribute: string;
  roles_attribute: string;
  role_mappings: Mapping[];
  subject_mode: string;
  saml_metadata_url: string | null;
  saml_sso_url: string | null;
  saml_idp_certs: IdpCert[];
  saml_metadata_fetched_at: string | null;
  saml_metadata_error: string | null;
  user_id_attribute: string;
  email_attribute: string;
  name_attribute: string;
  /** Absent from an older server. */
  assertion_encryption?: string;
}

interface SpKey {
  kid: string;
  status: string;
  certificate_sha256: string | null;
  certificate_pem: string | null;
  not_after: string | null;
}

interface SamlData {
  provider: SamlProvider | null;
  sp_entity_id: string | null;
  acs_url: string | null;
  metadata_path: string;
  sp_keys: SpKey[];
}

interface Form {
  metadata_url: string;
  metadata_xml: string;
  idp_entity_id: string;
  sp_entity_id: string;
  acs_url: string;
  user_id_attribute: string;
  email_attribute: string;
  name_attribute: string;
  groups_attribute: string;
  roles_attribute: string;
  subject_mode: string;
  assertion_encryption: string;
  certificates: string;
  maps: Mapping[];
}

const DAY = 24 * 3600 * 1000;

function expiresSoon(at: string | null | undefined): boolean {
  return !!at && new Date(at).getTime() - Date.now() < 30 * DAY;
}

/** The SAML 2.0 provider form and MyDM's signing keys. */
export function SamlSso({ onSaved }: { onSaved: () => void }) {
  const [data, err, reload] = useLoad<SamlData>("/saml");
  const [form, setForm] = useState<Form | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const p = data?.provider;
  const origin = window.location.origin;
  const base: Form = {
    metadata_url: p?.saml_metadata_url ?? "",
    metadata_xml: "",
    idp_entity_id: p?.issuer ?? "",
    sp_entity_id: p?.sp_entity_id ?? data?.sp_entity_id ?? `${origin}/api/v1/saml/metadata`,
    acs_url: p?.acs_url ?? data?.acs_url ?? `${origin}/api/v1/saml/acs`,
    user_id_attribute: p?.user_id_attribute ?? "",
    email_attribute: p?.email_attribute ?? "email",
    name_attribute: p?.name_attribute ?? "displayName",
    groups_attribute: p?.groups_attribute ?? "groups",
    roles_attribute: p?.roles_attribute ?? "roles",
    subject_mode: p?.subject_mode ?? "sub",
    assertion_encryption: p?.assertion_encryption ?? "accept",
    certificates: "",
    maps: p?.role_mappings ?? [{ group: "", role: "read_only" }],
  };
  const f: Form = form ?? base;
  const [groups] = useLoad<{ id: string; name: string }[]>("/device-groups");
  const set = (patch: Partial<Form>) => setForm({ ...f, ...patch });
  const act = async (fn: () => Promise<unknown>, done: string) => {
    try {
      await fn();
      setMsg(done);
      reload();
    } catch (e) {
      if (e instanceof RoleHeldError) setForm(null);
      setMsg(heldOrFail(e));
    }
  };
  const save = () =>
    act(async () => {
      const manual = f.certificates
        .split(/(?=-----BEGIN CERTIFICATE-----)/)
        .map((c) => c.trim())
        .filter(Boolean);
      await roleApi.put("/saml", {
        metadata_url: f.metadata_url.trim() || undefined,
        metadata_xml: f.metadata_url.trim() ? undefined : f.metadata_xml || undefined,
        idp_entity_id: f.idp_entity_id.trim() || undefined,
        sp_entity_id: f.sp_entity_id.trim(),
        acs_url: f.acs_url.trim(),
        user_id_attribute: f.user_id_attribute.trim(),
        email_attribute: f.email_attribute.trim(),
        name_attribute: f.name_attribute.trim(),
        groups_attribute: f.groups_attribute.trim(),
        roles_attribute: f.roles_attribute.trim(),
        subject_mode: f.subject_mode,
        assertion_encryption: f.assertion_encryption,
        certificates: manual,
        role_mappings: f.maps.filter((m) => m.group.trim()),
      });
      setForm(null);
      onSaved();
    }, t("Saved. Single sign-on is on."));
  const text: [keyof Form, string, string][] = [
    ["sp_entity_id", t("MyDM's entity ID"), ""],
    ["acs_url", t("Assertion consumer service (ACS) URL"), ""],
    ["user_id_attribute", t("User ID attribute"), t("empty: the NameID")],
    ["email_attribute", t("Email attribute"), ""],
    ["name_attribute", t("Display name attribute"), ""],
    ["groups_attribute", t("Groups attribute"), ""],
    ["roles_attribute", t("Roles attribute"), ""],
  ];
  const encryption: Record<string, string> = {
    accept: t("Accept them when they come"),
    offer: t("Offer MyDM's certificate in its metadata"),
    require: t("Require them, refuse plain ones"),
  };
  const changes = formChanges(base, f, {
    metadata_url: t("Metadata URL"),
    metadata_xml: t("Or paste the metadata XML"),
    idp_entity_id: t("Identity provider's entity ID"),
    ...Object.fromEntries(text.map(([k, label]) => [k, label])),
    subject_mode: { label: t("Person is keyed by"), text: (v) => (v === "entra_oid" ? t("Entra ID tenant and object ID") : t("User ID attribute or NameID")) },
    assertion_encryption: { label: t("Encrypted assertions"), text: (v) => encryption[String(v)] ?? String(v) },
    certificates: t("Extra identity provider certificates (PEM)"),
    maps: { label: t("Group → role"), text: (v) => mappingsText(v, groups) },
  });
  const keys = data?.sp_keys ?? [];
  const hasNext = keys.some((k) => k.status === "next");
  return (
    <>
      {err && <Note tone="bad">{err}</Note>}
      <p className="muted">
        {t("Give your identity provider MyDM's metadata, or its entity ID, ACS URL and signing certificate below. MyDM starts every sign-in itself; answers must be signed and may also be encrypted.")}{" "}
        <a href={data?.metadata_path ?? "/api/v1/saml/metadata"} target="_blank" rel="noreferrer">
          {t("MyDM's SAML metadata")}
        </a>
      </p>
      <label className="field">
        <span className="label">{t("Metadata URL")}</span>
        <input value={f.metadata_url} placeholder="https://idp.example/…/metadata" onChange={(e) => set({ metadata_url: e.target.value })} /> {/* i18n-ignore */}
      </label>
      {!f.metadata_url.trim() && (
        <label className="field">
          <span className="label">{t("Or paste the metadata XML")}</span>
          <textarea rows={4} className="mono" value={f.metadata_xml} onChange={(e) => set({ metadata_xml: e.target.value })} />
        </label>
      )}
      <label className="field">
        <span className="label">{t("Identity provider's entity ID")}</span>
        <input value={f.idp_entity_id} placeholder={t("only when the metadata lists several")} onChange={(e) => set({ idp_entity_id: e.target.value })} />
      </label>
      {text.map(([k, label, hint]) => (
        <label className="field" key={k}>
          <span className="label">{label}</span>
          <input value={f[k] as string} placeholder={hint} onChange={(e) => set({ [k]: e.target.value })} />
        </label>
      ))}
      <label className="field">
        <span className="label">{t("Person is keyed by")}</span>
        <select value={f.subject_mode} onChange={(e) => set({ subject_mode: e.target.value })}>
          <option value="sub">{t("User ID attribute or NameID")}</option>
          <option value="entra_oid">{t("Entra ID tenant and object ID")}</option>
        </select>
      </label>
      <label className="field">
        <span className="label">{t("Encrypted assertions")}</span>
        <select value={f.assertion_encryption} onChange={(e) => set({ assertion_encryption: e.target.value })}>
          {Object.entries(encryption).map(([k, label]) => (
            <option key={k} value={k}>
              {label}
            </option>
          ))}
        </select>
        <span className="muted small-text">{t("Requiring them locks people out until your identity provider encrypts. Assertions encrypted with AES-CBC (Entra ID, AD FS) are accepted only when the whole response is signed too.")}</span>
      </label>
      <label className="field">
        <span className="label">{t("Extra identity provider certificates (PEM)")}</span>
        <textarea rows={3} className="mono" value={f.certificates} placeholder={t("e.g. the next certificate during a change")} onChange={(e) => set({ certificates: e.target.value })} />
      </label>
      <RoleMappings maps={f.maps} onChange={(maps) => set({ maps })} />
      <SaveBar title={t("Single sign-on")} open={changes.length > 0} changes={changes} onDiscard={() => setForm(null)} msg={msg} onCloseMsg={() => setMsg(null)}>
        <button className="primary" disabled={!f.metadata_url.trim() && !f.metadata_xml.trim()} onClick={save}>
          <ShieldCheck aria-hidden="true" />
          {t("Save")}
        </button>
      </SaveBar>

      {p && (
        <>
          <h3>{t("Identity provider")}</h3>
          <p className="small-text">
            {p.issuer} · {p.saml_sso_url}
            <br />
            {p.saml_metadata_url && (
              <>
                {t("Metadata read {when}", { when: fmtDateTime(p.saml_metadata_fetched_at) })}{" "}
                <button className="small" onClick={() => act(() => api.post("/saml/refresh"), t("Metadata read again."))}>
                  <RefreshCw aria-hidden="true" />
                  {t("Refresh now")}
                </button>
              </>
            )}
          </p>
          {p.saml_metadata_error && <Note tone="bad">{p.saml_metadata_error}</Note>}
          <table>
            <thead>
              <tr>
                <th>{t("Certificate")}</th>
                <th>{t("Expires")}</th>
                <th>{t("From")}</th>
              </tr>
            </thead>
            <tbody>
              {p.saml_idp_certs.map((c) => (
                <tr key={c.sha256}>
                  <td className="mono small-text" title={c.subject}>
                    <Copyable quiet="touch" value={c.sha256} what="SHA-256">
                      {c.sha256.slice(0, 16)}…
                    </Copyable>
                  </td>
                  <td>{expiresSoon(c.not_after) ? <Status value="failed" label={fmtDateTime(c.not_after)} /> : fmtDateTime(c.not_after)}</td>
                  <td>{c.source === "manual" ? t("added by hand") : t("metadata")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {keys.length > 0 && (
        <>
          <h3>
            <KeyRound size={16} aria-hidden="true" /> {t("MyDM's signing keys")}
          </h3>
          <p className="muted">
            {t("Identity providers that check request signatures need the next certificate before you activate it.")}{" "}
            {t("These keys also open encrypted assertions. Retire an old key only once your identity provider encrypts to the new certificate.")}
          </p>
          <table>
            <thead>
              <tr>
                <th>{t("Key")}</th>
                <th>{t("Status")}</th>
                <th>{t("Expires")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => (
                <tr key={k.kid}>
                  <td className="mono small-text" title={k.certificate_sha256 ?? ""}>
                    <Copyable quiet="touch" value={k.kid} what={t("Key ID")} />
                  </td>
                  <td>
                    <Status value={k.status === "active" ? "applied" : k.status === "retired" ? "retired" : "pending"} label={k.status} />
                  </td>
                  <td>{expiresSoon(k.not_after) && k.status === "active" ? <Status value="failed" label={fmtDateTime(k.not_after)} /> : fmtDateTime(k.not_after)}</td>
                  <td>
                    {k.certificate_pem && k.status !== "retired" && (
                      <a className="button small" download={`${k.kid}.pem`} href={`data:application/x-pem-file,${encodeURIComponent(k.certificate_pem)}`}>
                        {t("Certificate")}
                      </a>
                    )}{" "}
                    {k.status === "next" && (
                      <button className="small" onClick={() => act(() => api.post(`/saml/sp-keys/${k.kid}/activate`), t("Activated."))}>
                        {t("Activate")}
                      </button>
                    )}{" "}
                    {(k.status === "retiring" || k.status === "next") && (
                      <button className="small" onClick={() => act(() => api.post(`/saml/sp-keys/${k.kid}/retire`), t("Retired."))}>
                        {t("Retire")}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!hasNext && (
            <button onClick={() => act(() => api.post("/saml/sp-keys/next"), t("Next key made; it is in MyDM's metadata now."))}>
              <KeyRound aria-hidden="true" />
              {t("Prepare next key")}
            </button>
          )}
        </>
      )}
    </>
  );
}
