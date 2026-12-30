// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The emergency Owner account (docs/design/role-based-access-control-for-admins.md, "Build spec:
// break-glass owner account"): its section under Settings, Console accounts, the sheet with its
// password (in the answer once, kept only in this component until it is closed), and the warning
// every Owner sees on every page after someone signed in with it.

import { useEffect, useState } from "react";
import { Download, Eye, EyeOff, LifeBuoy, Printer, RotateCcw, Siren, Trash2, WandSparkles } from "lucide-react";
import { api } from "./api";
import { CopyButton } from "./copy";
import { EmergencyFileButton, emergencyFileName, emergencyFileText } from "./emergencyFile";
import { fmtDateTime, t, tj, tn } from "./i18n";
import { fail, Msg, type Flash } from "./pages";
import { download } from "./sheet";
import { Confirm, type Factor } from "./stepUp";
import { Note, Section, Status } from "./ui";

export interface Use {
  id: string;
  username: string;
  used_at: string;
  address?: string | null;
  until: string;
  confirmed_at?: string | null;
  confirmed_by?: string | null;
  reason?: string | null;
}

export interface Overview {
  account: {
    username: string;
    created_by: string;
    created_at: string;
    password_set_at?: string | null;
    password_used: boolean;
    password_old: boolean;
  } | null;
  uses: Use[];
  max_age_days: number;
  you: boolean;
  bootstrap_token: boolean;
}

interface Sheet {
  username: string;
  password: string;
}

/** Fewest characters of a chosen password, as `break_glass.rs` `MIN_CHOSEN` counts them. */
export const MIN_CHOSEN = 16;

/** How many characters of a password count: spaces and dashes don't. */
export const countedLength = (pw: string): number => pw.replace(/[\s-]/g, "").length;

/** A strong password like the server's own: 160 random bits as letters and the digits 2 to 7, in
 * groups of four for typing from paper. */
export function strongPassword(): string {
  const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; // i18n-ignore
  const b = crypto.getRandomValues(new Uint8Array(32));
  return [...b].map((x, i) => (i && i % 4 === 0 ? "-" : "") + letters[x & 31]).join("");
}

/** Sign-ins no Owner has confirmed yet. */
export function openUses(o: Overview | null): Use[] {
  return o ? o.uses.filter((u) => !u.confirmed_at) : [];
}

/** The audit log's page for what a session of the account did. */
export function auditRoute(u: Use): string {
  return `#/audit/${[`user:${u.username}`, u.used_at, u.until].map(encodeURIComponent).join("/")}`;
}

// The section, the warning and the accounts table show the same state: a change in one reloads the others.
export const CHANGED = "mydm-break-glass";
const changed = () => window.dispatchEvent(new Event(CHANGED));
const MAKE = "mydm-break-glass-make";

/** Opens the form for a new emergency account in its section and goes there (fixSections.tsx). */
export function makeEmergencyAccount() {
  window.dispatchEvent(new Event(MAKE));
  document.getElementById("emergency-account")?.scrollIntoView({ block: "start" });
}

function useOverview(when: string): [Overview | null, string | null] {
  const [data, setData] = useState<Overview | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    const load = () =>
      api.get<Overview>("/break-glass").then(
        (o) => {
          if (!live) return;
          setData(o);
          setErr(null);
        },
        (e: Error) => live && setErr(e.message),
      );
    void load();
    window.addEventListener(CHANGED, load);
    return () => {
      live = false;
      window.removeEventListener(CHANGED, load);
    };
  }, [when]);
  return [data, err];
}

function ConfirmUse({ use }: { use: Use }) {
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  return (
    <form
      onSubmit={async (e) => {
        e.preventDefault();
        try {
          await api.post(`/break-glass/uses/${use.id}/confirm`, { reason });
          changed();
        } catch (x) {
          setMsg(fail(x));
        }
      }}
    >
      <input aria-label={t("Why it was used")} placeholder={t("Why it was used")} value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} />{" "}
      <button disabled={reason.trim().length < 3}>{t("Confirm")}</button>
      <Msg msg={msg} />
    </form>
  );
}

/** On every page, for Owners: sign-ins with the emergency account that nobody has confirmed yet. */
export function BreakGlassWarning({ route }: { route: string }) {
  const [o] = useOverview(route);
  const open = openUses(o);
  if (!o || open.length === 0) return null;
  return (
    <div className="break-glass-warning">
      <Note tone="bad">
        <div>
        <strong>{tn(open.length, "Someone signed in with the emergency account", "{n} sign-ins with the emergency account")}</strong>
        {open.map((u) => (
          <div key={u.id}>
            <p>
              {u.address ? t("{when} from {address}.", { when: fmtDateTime(u.used_at), address: u.address }) : t("{when}, address unknown.", { when: fmtDateTime(u.used_at) })} <a href={auditRoute(u)}>{t("What was done")}</a>
            </p>
            {!o.you && <ConfirmUse use={u} />}
          </div>
        ))}
        {o.you ? (
          <p>{t("You are signed in with it now. The session ends after one hour. Repair or make a normal Owner account, then sign in with that one and confirm this use.")}</p>
        ) : (
          o.account?.password_used && (
            <p>
              {t("Its password has been used.")} <a href="#/settings/accounts">{t("Replace it")}</a>
            </p>
          )
        )}
        </div>
      </Note>
    </div>
  );
}

/** Opens the sheet to print and keep in a safe. */
function printSheet(s: Sheet) {
  const w = window.open("", "_blank", "width=720,height=640");
  if (!w) return;
  const esc = (x: string) => x.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c] ?? c);
  const row = (label: string, value: string) => `<p style="margin:16px 0 4px">${esc(label)}</p><div style="font:600 20px ui-monospace,monospace;overflow-wrap:anywhere">${esc(value)}</div>`;
  w.document.write(
    `<!doctype html><meta charset="utf-8"><title>${esc(t("Emergency account"))}</title>` +
      `<body style="font-family:system-ui,sans-serif;padding:24px;color:#111;background:#fff">` +
      `<h1 style="font-size:22px">${esc(t("Emergency account"))}</h1>` +
      `<p>${esc(t("Keep this sheet in a safe. Whoever holds it can sign in as Owner."))}</p>` +
      row(t("Address"), window.location.origin) +
      row(t("Username"), s.username) +
      row(t("Password"), s.password) +
      row(t("Made"), fmtDateTime(new Date().toISOString())) +
      `<ul style="margin-top:20px">` +
      `<li>${esc(t("Use it only when nobody can sign in with their own account."))}</li>` +
      `<li>${esc(t("On the sign-in page press \"Use the emergency password\" and type it. Dashes, spaces and lower case make no difference."))}</li>` +
      (/^[A-Z2-7]{4}(-[A-Z2-7]{4}){7}$/.test(s.password) ? `<li>${esc(t("There are no digits 0 and 1 in it."))}</li>` : "") +
      `<li>${esc(t("The session ends after one hour, and every Owner sees that the account was used."))}</li>` +
      `<li>${esc(t("Afterwards an Owner confirms the use and replaces the password; this sheet is then worthless."))}</li>` +
      `</ul><script>window.print()</script></body>`,
  );
  w.document.close();
}

/** Settings, Console accounts: make the emergency account, replace its password, remove it, and
 * who used it. */
export function BreakGlassSection() {
  const [o, err] = useOverview("");
  const [doing, setDoing] = useState<"create" | "replace" | "remove" | null>(null);
  const [name, setName] = useState("emergency"); // i18n-ignore
  const [password, setPassword] = useState("");
  const [visible, setVisible] = useState(false);
  const [fileProblem, setFileProblem] = useState<string | null>(null);
  const [sheet, setSheet] = useState<Sheet | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const start = (x: typeof doing) => {
    setDoing(x);
    setPassword("");
    setVisible(false);
    setFileProblem(null);
    setSheet(null);
    setMsg(null);
  };
  useEffect(() => {
    const make = () => start("create");
    window.addEventListener(MAKE, make);
    return () => window.removeEventListener(MAKE, make);
  }, []);
  const run = async (second_factor: Factor) => {
    // The answer has no password, since the server didn't make it: the sheet shows the typed one.
    if (doing === "create") setSheet({ ...(await api.post<Sheet>("/break-glass", { username: name, password, second_factor })), password });
    else if (doing === "replace") setSheet({ ...(await api.post<Sheet>("/break-glass/password", { password, second_factor })), password });
    else {
      await api.del("/break-glass", { second_factor });
      setMsg(t("The emergency account is removed."));
    }
    setDoing(null);
    setPassword("");
    changed();
  };
  const a = o?.account;
  return (
    <Section title={t("Emergency account")} icon={LifeBuoy}>
      <p className="muted">{t("The way back into this console when nobody can sign in with their own account: single sign-on is down, or every Owner lost their second step. It is just a password that you choose, print and lock away. It signs in as Owner without a second step, and every Owner sees when it is used.")}</p>
      {err && <Note tone="bad">{err}</Note>}
      <Msg msg={msg} />
      {sheet && (
        <div className="note note-ok">
          <div>
            <p>{t("Print this or save it as a file now: MyDM can't show the password again.")}</p>
            <dl className="kv">
              <div>
                <dt>{t("Username")}</dt>
                <dd>
                  <span className="mono">{sheet.username}</span> <CopyButton text={sheet.username} label={t("Copy username")} />
                </dd>
              </div>
              <div>
                <dt>{t("Password")}</dt>
                <dd>
                  <span className="mono break-glass-password">{sheet.password}</span> <CopyButton text={sheet.password} label={t("Copy password")} />
                </dd>
              </div>
            </dl>
            <button className="primary" onClick={() => printSheet(sheet)}>
              <Printer aria-hidden="true" />
              {t("Print the sheet")}
            </button>{" "}
            <button onClick={() => download(emergencyFileName(window.location.origin), emergencyFileText(sheet, window.location.origin), "text/plain;charset=utf-8")}>
              <Download aria-hidden="true" />
              {t("Save as a file")}
            </button>{" "}
            <button onClick={() => setSheet(null)}>{t("Done, hide it")}</button>
            <p className="muted">{t("Whoever has the file can sign in as Owner. Keep it in a password manager or on a USB stick in the safe, not in Downloads.")}</p>
          </div>
        </div>
      )}
      {o && !a && !doing && (
        <>
          <Note>{t("There is no emergency account yet. Make one before you need it.")}</Note>
          <button className="primary" onClick={() => start("create")}>
            <LifeBuoy aria-hidden="true" />
            {t("Make the emergency account")}
          </button>
        </>
      )}
      {o && a && (
        <>
          {a.password_used && <Note tone="bad">{t("Someone signed in with this password. Replace it and print a new sheet.")}</Note>}
          {!a.password_used && a.password_old && <Note>{tn(o.max_age_days, "The password is older than {n} day. Replace it and print a new sheet.", "The password is older than {n} days. Replace it and print a new sheet.")}</Note>}
          {o.bootstrap_token && <Note>{t("The server also still accepts an admin token from its environment (MDM_ADMIN_TOKENS). With the sheet in the safe you can take it out and restart the server.")}</Note>}
          <dl className="kv">
            <div>
              <dt>{t("Username")}</dt>
              <dd>
                <span className="mono">{a.username}</span> <CopyButton text={a.username} label={t("Copy username")} />
              </dd>
            </div>
            <div>
              <dt>{t("Made by")}</dt>
              <dd>
                {a.created_by}, {fmtDateTime(a.created_at)}
              </dd>
            </div>
            <div>
              <dt>{t("Password from")}</dt>
              <dd>{a.password_set_at ? fmtDateTime(a.password_set_at) : "—"}</dd>
            </div>
          </dl>
          {!doing && !o.you && (
            <>
              <button onClick={() => start("replace")}>
                <RotateCcw aria-hidden="true" />
                {t("Replace password")}
              </button>{" "}
              <button className="danger" onClick={() => start("remove")}>
                <Trash2 aria-hidden="true" />
                {t("Remove")}
              </button>
            </>
          )}
        </>
      )}
      {doing && (
        <Confirm
          key={doing}
          danger={doing !== "create"}
          action={doing === "create" ? t("Make the account") : doing === "replace" ? t("Replace password") : t("Remove")}
          why={
            doing === "create"
              ? t("So that nobody who finds your console open can make this account. The code is your own; the emergency account never asks for one.")
              : doing === "replace"
                ? t("So that nobody who finds your console open can change this password. The code is your own; the emergency account never asks for one.")
                : undefined
          }
          ready={doing === "remove" || (countedLength(password) >= MIN_CHOSEN && (doing === "replace" || name.trim().length >= 2))}
          onCancel={() => setDoing(null)}
          onConfirm={run}
        >
          {doing === "replace" && <p>{t("The old password and any session opened with it end at once.")}</p>}
          {doing !== "remove" && (
            <div className="emergency-password">
              <label>
                <strong>{t("Emergency password")}</strong>
                <input type={visible ? "text" : "password"} className={visible ? "mono" : ""} value={password} maxLength={128} autoComplete="new-password" autoCapitalize="off" autoCorrect="off" spellCheck={false} onChange={(e) => setPassword(e.target.value)} />
              </label>
              <p className="muted">
                {countedLength(password) >= MIN_CHOSEN || !password
                  ? t("At least {min} characters, for example four unrelated words. Capital letters, spaces and dashes make no difference.", { min: MIN_CHOSEN })
                  : t("{n} of at least {min} characters. Spaces and dashes don't count.", { n: countedLength(password), min: MIN_CHOSEN })}
              </p>
              <div className="buttons">
                <button
                  type="button"
                  onClick={() => {
                    setPassword(strongPassword());
                    setVisible(true);
                  }}
                >
                  <WandSparkles aria-hidden="true" />
                  {t("Make a strong one for me")}
                </button>
                <button type="button" onClick={() => setVisible(!visible)}>
                  {visible ? <EyeOff aria-hidden="true" /> : <Eye aria-hidden="true" />}
                  {visible ? t("Hide") : t("Show")}
                </button>
                {password && <CopyButton text={password} label={t("Copy password")} />}
                <EmergencyFileButton
                  onProblem={setFileProblem}
                  onRead={(f) => {
                    setPassword(f.password);
                    setFileProblem(null);
                  }}
                />
              </div>
              {fileProblem && <Note tone="bad">{fileProblem}</Note>}
            </div>
          )}
          {doing === "create" && (
            <details>
              <summary>{tj("Username: {name}", { name: <span className="mono">{name}</span> })}</summary>
              <input aria-label={t("Username")} value={name} maxLength={64} autoComplete="off" autoCapitalize="off" onChange={(e) => setName(e.target.value)} />
              <p className="muted">{t("You need it only to sign in on the command line.")}</p>
            </details>
          )}
          {doing === "remove" && <p>{t("The sheet stops working at once. The record of its uses stays.")}</p>}
        </Confirm>
      )}
      {o && o.uses.length > 0 && (
        <>
          <h3>
            <Siren size={16} aria-hidden="true" /> {t("Sign-ins with it")}
          </h3>
          <table>
            <thead>
              <tr>
                <th>{t("When")}</th>
                <th>{t("From")}</th>
                <th>{t("State")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {o.uses.map((u) => (
                <tr key={u.id}>
                  <td>{fmtDateTime(u.used_at)}</td>
                  <td className="mono">{u.address ?? "—"}</td>
                  <td>
                    <Status value={u.confirmed_at ? "done" : "pending"} label={u.confirmed_at ? t("Confirmed") : t("Not confirmed")} />
                    {u.confirmed_by && (
                      <div className="muted small-text">
                        {u.confirmed_by}: {u.reason}
                      </div>
                    )}
                  </td>
                  <td>
                    <a href={auditRoute(u)}>{t("What was done")}</a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </Section>
  );
}
