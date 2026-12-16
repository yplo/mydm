// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Signing in as another console account (docs/design/role-based-access-control-for-admins.md, "Build
// spec: signing in as another account"): the page under Settings, the form there and under Console accounts,
// and the banner on every page with the way back. The own session waits in this tab (api.ts).

import { Fragment, useEffect, useState } from "react";
import { UserCheck, Undo2 } from "lucide-react";
import { actWith, api, backToOwn } from "./api";
import { fmtDateTime, t } from "./i18n";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { roleName, useRoles } from "./roles";
import { Note, Section } from "./ui";

export interface Impersonating {
  user_id: string;
  username: string;
  until: string;
}

// Everything loaded so far belongs to the other session: start the page over.
function restart(route: string) {
  window.location.hash = route;
  window.location.reload();
}

async function leave() {
  // Ended on the server too; if that fails the session still runs out by itself.
  await api.del("/me/impersonation").catch(() => undefined);
  if (backToOwn()) restart("#/settings/sign-in-as");
}

export function SignInAs({ user, onCancel }: { user: { id: string; username: string }; onCancel: () => void }) {
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  return (
    <form
      onSubmit={async (e) => {
        e.preventDefault();
        try {
          const s = await api.post<{ token: string }>(`/users/${user.id}/impersonate`, { reason: reason.trim() || undefined });
          actWith(s.token);
          restart("#/dashboard");
        } catch (x) {
          setMsg(fail(x));
        }
      }}
    >
      <p className="hint">{t("You use the console with the role and device groups of {username} until you return to your own account or the time is up. The audit log records what you do under your own name.", { username: user.username })}</p>
      <label className="field">
        <span className="label">{t("Reason (optional, for the audit log)")}</span>
        <input autoFocus value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} />
      </label>
      <button className="primary">
        <UserCheck aria-hidden="true" />
        {t("Sign in as {username}", { username: user.username })}
      </button>{" "}
      <button type="button" onClick={onCancel}>
        {t("Cancel")}
      </button>
      <Msg msg={msg} />
    </form>
  );
}

interface Account {
  id: string;
  username: string;
  display: string;
  role: string;
}

/** The accounts the caller may sign in as; the server leaves out those above their own rights. */
export function SignInAsPage() {
  const [accounts, err] = useLoad<{ items: Account[] }>("/impersonation/accounts");
  const roles = useRoles();
  const [as, setAs] = useState<string | null>(null);
  return (
    <Section title={t("Sign in as another account")} icon={UserCheck}>
      <p className="muted">{t("See the console as another person sees it, for example when they miss a page or a device group. Only Owners can sign in as Owners and Admins.")}</p>
      {err && <Msg msg={{ error: err }} />}
      {accounts?.items.length === 0 && <Note>{t("There is no account you can sign in as.")}</Note>}
      {!!accounts?.items.length && (
        <table>
          <thead>
            <tr>
              <th>{t("Username")}</th>
              <th>{t("Name")}</th>
              <th>{t("Role")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {accounts.items.map((u) => (
              <Fragment key={u.id}>
                <tr>
                  <td className="mono">{u.username}</td>
                  <td>{u.display}</td>
                  <td>{roleName(u.role, roles)}</td>
                  <td>
                    <button onClick={() => setAs(as === u.id ? null : u.id)}>
                      <UserCheck aria-hidden="true" />
                      {t("Sign in as")}
                    </button>
                  </td>
                </tr>
                {as === u.id && (
                  <tr>
                    <td colSpan={4}>
                      <SignInAs user={u} onCancel={() => setAs(null)} />
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}

/** On every page while signed in as another account. */
export function ImpersonationBanner({ as, role }: { as: Impersonating; role: string }) {
  useEffect(() => {
    // The server ends the session at that time; go back without waiting for a refused call.
    const timer = window.setTimeout(() => void leave(), Math.max(0, new Date(as.until).getTime() - Date.now()));
    return () => window.clearTimeout(timer);
  }, [as.until]);
  return (
    <div className="impersonation-banner" role="status">
      <Note>
        <strong>{t("You are signed in as {username} ({role}).", { username: as.username, role })}</strong> {t("This ends at {time}.", { time: fmtDateTime(as.until) })}{" "}
        <button onClick={() => void leave()}>
          <Undo2 aria-hidden="true" />
          {t("Return to my account")}
        </button>
      </Note>
    </div>
  );
}
