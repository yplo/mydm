// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Signing in the command line (`mydmctl login --sso`; docs/design/role-based-access-control-for-admins.md,
// "Build spec: signing in the command line"): the page its address opens, where the person compares the
// code and approves or denies, and the list of their signed-in command lines. Opening the page
// approves nothing.

import { useEffect, useState } from "react";
import { Check, SquareTerminal, X } from "lucide-react";
import { api, ApiError } from "./api";
import { fmtDateTime, t } from "./i18n";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Note, Section } from "./ui";

const AFTER_SIGN_IN = "mydm.afterSignIn";
/** What a code looks like. */
const SAMPLE = "ABCD-EFGH"; // i18n-ignore

/** While nobody is signed in: keep an approval page's address through the identity provider's sign-in
 * pages, which lose the part after the `#`. Any other page forgets it. */
export function keepForSignIn(route: string) {
  if (/^command-line(\/[A-Za-z0-9-]{1,16})?$/.test(route)) sessionStorage.setItem(AFTER_SIGN_IN, route);
  else sessionStorage.removeItem(AFTER_SIGN_IN);
}

/** The page to open after such a sign-in; read once. */
export function takeAfterSignIn(): string | null {
  const r = sessionStorage.getItem(AFTER_SIGN_IN);
  sessionStorage.removeItem(AFTER_SIGN_IN);
  return r;
}

export interface CliRequest {
  code: string;
  hostname: string | null;
  system: string | null;
  version: string | null;
  address: string | null;
  same_address: boolean | null;
  expires_at: string;
  session_hours: number;
}

export function RequestCard({ request: r, onDecide }: { request: CliRequest; onDecide: (approve: boolean) => void }) {
  const [same, setSame] = useState(false);
  return (
    <>
      <p className="pairing-code" aria-label={t("Code")}>
        <code>{r.code}</code>
      </p>
      <Note tone="bad">{t("Approve only if you started this yourself just now. That command line can then do everything you can do here, with your role and device groups, for up to {hours} hours.", { hours: r.session_hours })}</Note>
      <dl className="kv">
        <dt>{t("Address it asks from")}</dt>
        <dd>{r.address ?? t("unknown")}</dd>
        <dt>{t("Computer")}</dt>
        <dd>{r.hostname ?? t("unknown")}</dd>
        <dt>{t("System")}</dt>
        <dd>{r.system ?? t("unknown")}</dd>
        <dt>{t("Expires")}</dt>
        <dd>{fmtDateTime(r.expires_at)}</dd>
      </dl>
      <p className="hint">{t("Computer and system are what the command line says about itself; anyone can claim any name. The address is what the server saw.")}</p>
      {r.same_address === false && <Note>{t("The request comes from another address than your browser. That is normal when mydmctl runs on another computer, for example over SSH. If yours runs on this one, deny it.")}</Note>}
      <label className="field checkbox">
        <input type="checkbox" checked={same} onChange={(e) => setSame(e.target.checked)} />
        <span>{t("My own terminal shows the code {code}", { code: r.code })}</span>
      </label>
      <button className="primary" disabled={!same} onClick={() => onDecide(true)}>
        <Check aria-hidden="true" />
        {t("Approve")}
      </button>{" "}
      <button className="danger" onClick={() => onDecide(false)}>
        <X aria-hidden="true" />
        {t("Deny")}
      </button>
    </>
  );
}

/** `#/command-line/<code>`, or without a code to type it. */
export function CliSignInPage({ code, own, go }: { code?: string; own: boolean; go: (r: string) => void }) {
  const [typed, setTyped] = useState("");
  const [request, setRequest] = useState<CliRequest | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  // Inside another site's page a click could be tricked out of someone.
  const framed = window.top !== window.self;
  const uri = code && !framed && own ? `/me/command-line/requests/${encodeURIComponent(code)}` : null;
  const explain = (e: unknown) => setMsg(e instanceof ApiError && e.status === 404 ? { error: t("No command line with this code is waiting. The code may be mistyped, or the request ran out: run the command again.") } : fail(e));

  useEffect(() => {
    takeAfterSignIn();
    setRequest(null);
    setMsg(null);
    if (!uri) return;
    let live = true;
    api
      .get<CliRequest>(uri)
      .then((r) => live && setRequest(r))
      .catch((e) => live && explain(e));
    return () => {
      live = false;
    };
  }, [uri]);

  if (framed) return <Note tone="bad">{t("Open this page in a window of its own to sign in a command line.")}</Note>;
  if (!own) return <Note>{t("Return to your own account to sign in a command line.")}</Note>;
  return (
    <>
      <Section title={t("Approve a command line")} icon={SquareTerminal}>
        <Msg msg={msg} />
        {request && uri && (
          <RequestCard
            request={request}
            onDecide={async (approve) => {
              try {
                await api.post(uri, { approve });
                setRequest(null);
                setMsg(approve ? t("Approved. The command line signs itself in within a few seconds; you can close this page.") : t("Denied. The command line gets nothing."));
              } catch (e) {
                setRequest(null);
                explain(e);
              }
            }}
          />
        )}
        {!code && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (typed.trim()) go(`command-line/${encodeURIComponent(typed.trim())}`);
            }}
          >
            <p className="hint">{t("Run {command} on the computer and type the code it shows.", { command: "mydmctl login --sso" })}</p>
            <label className="field">
              <span className="label">{t("Code")}</span>
              <input autoFocus autoComplete="off" spellCheck={false} maxLength={16} placeholder={SAMPLE} value={typed} onChange={(e) => setTyped(e.target.value)} />
            </label>
            <button className="primary">{t("Continue")}</button>
          </form>
        )}
      </Section>
      <CommandLines />
    </>
  );
}

interface CliSession {
  id: string;
  hostname: string | null;
  system: string | null;
  address: string | null;
  created_at: string;
  last_seen_at: string | null;
  expires_at: string;
}

/** The person's own signed-in command lines, each with a way to end it. */
export function CommandLines() {
  const [list, err, reload] = useLoad<{ items: CliSession[] }>("/me/command-line");
  const [msg, setMsg] = useState<Flash>(null);
  // Signed in with a token or the emergency account: there are none.
  if (err || !list) return null;
  return (
    <Section title={t("Signed-in command lines")} icon={SquareTerminal}>
      <p className="hint">{t("Command lines you signed in with {command}. Each has your rights until it ends.", { command: "mydmctl login --sso" })}</p>
      <Msg msg={msg} />
      {list.items.length === 0 ? (
        <p className="muted">{t("No command line is signed in with your account.")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Computer")}</th>
              <th>{t("Address")}</th>
              <th>{t("Signed in")}</th>
              <th>{t("Last used")}</th>
              <th>{t("Expires")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.items.map((s) => (
              <tr key={s.id}>
                <td>
                  {s.hostname ?? t("unknown")}
                  {s.system && <div className="muted small-text">{s.system}</div>}
                </td>
                <td>{s.address ?? "—"}</td>
                <td>{fmtDateTime(s.created_at)}</td>
                <td>{fmtDateTime(s.last_seen_at)}</td>
                <td>{fmtDateTime(s.expires_at)}</td>
                <td>
                  <button className="danger" onClick={() => api.del(`/me/command-line/sessions/${s.id}`).then(reload, (e) => setMsg(fail(e)))}>
                    {t("End")}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}
