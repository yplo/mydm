// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// MyDM's own client keys at the OpenID Connect provider, used instead of the client secret
// (docs/design/identity-sso-and-sign-in-security.md, "Client certificate at the identity
// provider"): download the certificate, test, activate, go back, retire.

import { useState } from "react";
import { KeyRound } from "lucide-react";
import { api } from "./api";
import { Err, fail, Msg, useLoad, type Flash } from "./pages";
import { Status } from "./ui";
import { fmtDateTime, t } from "./i18n";
import { Copyable } from "./copyField";

export interface ClientKey {
  kid: string;
  status: string;
  certificate_sha256: string | null;
  certificate_pem: string | null;
  not_after: string | null;
}

export interface ClientKeyTest {
  kid: string;
  result: "accepted" | "refused" | "unclear" | string;
  detail?: string | null;
}

const WARN_MS = 30 * 24 * 3600 * 1000;

/** Whether to show the end of this key's certificate in red: it is in use or about to be, and ends within 30 days. */
export function endsSoon(k: Pick<ClientKey, "status" | "not_after">, now: number): boolean {
  return (k.status === "active" || k.status === "next") && !!k.not_after && new Date(k.not_after).getTime() - now < WARN_MS;
}

/** What a test found, as the message under the table. */
export function testMessage(r: ClientKeyTest): Flash {
  if (r.result === "accepted") return t("The identity provider accepts {kid}.", { kid: r.kid });
  const detail = r.detail ?? "";
  return {
    error:
      r.result === "refused"
        ? t("The identity provider refuses {kid}: {detail}. Is its certificate uploaded there, and the client ID right?", { kid: r.kid, detail })
        : t("The identity provider's answer doesn't say whether it accepts {kid}: {detail}", { kid: r.kid, detail }),
  };
}

function statusLabel(s: string): string {
  if (s === "next") return t("Waiting for upload");
  if (s === "active") return t("Active");
  if (s === "retiring") return t("Kept for going back");
  return s;
}

/** The keys' table. `inUse`: the saved method is the certificate, so the active key can't be retired. */
export function OidcClientKeys({ inUse }: { inUse: boolean }) {
  const [data, err, reload] = useLoad<{ items: ClientKey[] }>("/oidc/client-keys");
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState(false);
  const act = async (f: () => Promise<Flash>) => {
    setBusy(true);
    try {
      setMsg(await f());
      reload();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const post = (what: string, done: string) =>
    act(async () => {
      await api.post(`/oidc/client-keys/${what}`);
      return done;
    });
  const keys = (data?.items ?? []).filter((k) => k.status !== "retired");
  return (
    <>
      <h3>
        <KeyRound size={16} aria-hidden="true" /> {t("Client certificate")}
      </h3>
      <p className="muted">
        {t("Instead of a client secret, MyDM can prove itself with a key that never leaves this server. Make a key, upload its certificate at the identity provider, test and activate it, then choose the certificate above and save.")}
      </p>
      <Err msg={err} />
      {keys.length > 0 && (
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
                  <Status value={k.status === "active" ? "applied" : "pending"} label={statusLabel(k.status)} />
                </td>
                <td>{endsSoon(k, Date.now()) ? <Status value="failed" label={fmtDateTime(k.not_after)} /> : fmtDateTime(k.not_after)}</td>
                <td>
                  {k.certificate_pem && (
                    <a className="button small" download={`${k.kid}.pem`} href={`data:application/x-pem-file,${encodeURIComponent(k.certificate_pem)}`}>
                      {t("Certificate")}
                    </a>
                  )}{" "}
                  <button className="small" disabled={busy} onClick={() => act(async () => testMessage(await api.post<ClientKeyTest>(`/oidc/client-keys/${k.kid}/test`)))}>
                    {t("Test")}
                  </button>{" "}
                  {k.status !== "active" && (
                    <button className="small" disabled={busy} onClick={() => post(`${k.kid}/activate`, t("Activated."))}>
                      {t("Activate")}
                    </button>
                  )}{" "}
                  {(k.status !== "active" || !inUse) && (
                    <button className="small" disabled={busy} onClick={() => post(`${k.kid}/retire`, t("Retired."))}>
                      {t("Retire")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {data && !keys.some((k) => k.status === "next") && (
        <button disabled={busy} onClick={() => post("next", t("Key made. Upload its certificate at the identity provider, then activate it."))}>
          <KeyRound aria-hidden="true" />
          {keys.length ? t("Prepare next key") : t("Make a client key")}
        </button>
      )}
      <Msg msg={msg} />
    </>
  );
}
