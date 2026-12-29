// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The daily check of people's groups at Microsoft Entra ID (docs/design/user-groups.md, "The daily
// check at the directory"), on the User groups page: whether it is on, how the last round went,
// what is in its way, and Check now.
import { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { api } from "./api";
import { Err, fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, Section } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";

export interface DirectoryCheckState {
  enabled: boolean;
  /** Why it can't run at all. */
  unavailable?: string | null;
  /** The server's own words for what is in the way. */
  message?: string | null;
  check?: {
    running: boolean;
    next_at: string;
    people_total: number;
    people: number;
    changed: number;
    missing: number;
    disabled: number;
    failed: number;
    devices: number;
    accounts_readable: boolean;
    last_finished_at?: string | null;
    last_completed_at?: string | null;
    problem?: string | null;
  } | null;
}

/** What is in the way, in plain words; a code from a newer server in that server's words. */
export function problemText(s: DirectoryCheckState): string | null {
  const code = s.unavailable ?? (s.check?.running ? null : s.check?.problem);
  switch (code) {
    case null:
    case undefined:
      return null;
    case "not_entra":
      return t("The check needs single sign-on through OpenID Connect with Microsoft Entra ID, with people identified by Entra tenant and object ID.");
    case "tenant":
      return t("MyDM can't tell which Entra tenant to ask: set the Graph tenant ID to the tenant of the issuer address.");
    case "no_secret":
      return t("The app registration has no client secret or certificate in MyDM, so MyDM can't ask Microsoft Graph.");
    case "token":
      return t("Microsoft Entra ID gave MyDM no access token. The client secret or certificate may be wrong or have expired, or the address can't be reached.");
    case "permission":
      return t("Microsoft Graph refused: give the app registration the application permissions GroupMember.Read.All and User.Read.All, and grant admin consent.");
    case "busy":
      return t("Microsoft Graph asked MyDM to come back later. The check goes on by itself.");
    case "unreachable":
      return t("Microsoft Graph gave no usable answer. Nobody's groups were changed because of that; the check goes on by itself.");
    case "many_missing":
      return t("The directory doesn't know an unusually large part of the people, so MyDM left their groups alone. If they really are gone, disable or delete them under Device users.");
    default:
      return s.message ?? code;
  }
}

/** What the running or last round found, a line each. */
export function resultLines(c: NonNullable<DirectoryCheckState["check"]>): string[] {
  const lines = [
    tn(c.people, "{n} person checked.", "{n} people checked."),
    tn(c.changed, "The groups of {n} person changed.", "The groups of {n} people changed."),
    tn(c.devices, "{n} device gets other policies.", "{n} devices get other policies."),
  ];
  if (c.missing) lines.push(tn(c.missing, "{n} person is no longer in the directory.", "{n} people are no longer in the directory."));
  if (c.disabled) lines.push(tn(c.disabled, "{n} person is disabled at the directory.", "{n} people are disabled at the directory."));
  if (c.failed) lines.push(tn(c.failed, "No clear answer about {n} person; their groups stay as they were.", "No clear answer about {n} people; their groups stay as they were."));
  return lines;
}

export function DirectoryCheck({ canManage }: { canManage: boolean }) {
  const [s, err, reload] = useLoad<DirectoryCheckState>("/directory-groups/check");
  const [msg, setMsg] = useState<Flash>(null);
  const running = !!s?.check?.running;
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(reload, 3000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running]);
  if (!s) return <Err msg={err} />;
  const c = s.check;
  const problem = s.enabled ? problemText(s) : null;
  const start = async () => {
    try {
      await api.post("/directory-groups/check", {});
      setMsg(null);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section
      title={t("Daily check of groups")}
      icon={RefreshCw}
      actions={
        canManage &&
        s.enabled &&
        !s.unavailable && (
          <button disabled={running} onClick={() => void start()}>
            <RefreshCw aria-hidden="true" />
            {t("Check now")}
          </button>
        )
      }
    >
      <Msg msg={msg} />
      <Err msg={err} />
      <p className="muted small-text">{t("Asks Microsoft Entra ID once a day which groups each device user is in, so leaving a group counts before the person signs in again.")}</p>
      {!s.enabled && (
        <p>
          {t("The daily check is off.")} <InnerLink href="#/settings/user_groups">{t("Settings")}</InnerLink>
        </p>
      )}
      {problem && <div className="msg warn">{problem}</div>}
      {running && c && <p>{t("Checking: {done} of {total} people.", { done: c.people, total: c.people_total })}</p>}
      {!running && c?.last_finished_at && (
        <>
          <p>{t("Last check: {when}", { when: fmtDateTime(c.last_finished_at) })}</p>
          <ul>
            {resultLines(c).map((l) => (
              <li key={l}>{l}</li>
            ))}
          </ul>
          {!c.accounts_readable && <p className="muted small-text">{t("MyDM may not read whether accounts are disabled: the app registration lacks User.Read.All.")}</p>}
        </>
      )}
      {s.enabled && !s.unavailable && c && !running && <p className="muted small-text">{t("Next check: {when}", { when: fmtDateTime(c.next_at) })}</p>}
    </Section>
  );
}
