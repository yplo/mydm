// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { useEffect, useState } from "react";
import { api, setToken, takeSignOutReason } from "./api";
import { CopyButton } from "./copy";
import { EmergencyFileButton, type EmergencyFile } from "./emergencyFile";
import { signOutReasonText } from "./sessionTimeout";
import { getAssertion } from "./webauthn";
import { MonitorSmartphone } from "lucide-react";
import { LanguageSwitch, QrCode, ThemeSwitch } from "./ui";
import { t } from "./i18n";
import { productName, useBranding, type Branding } from "./branding";
import { SignInAbout } from "./about";

/** Logo and name at the top of every sign-in step after the first (branding from the Settings page). */
export function Brand() {
  const b = useBranding();
  return (
    <div className="signin-brand">
      <span className="brand-mark" aria-hidden="true">
        <MonitorSmartphone size={22} />
      </span>
      <div>
        <h1>{productName(b)}</h1>
        <p className="muted">{b["branding.organization"] || t("My Device Management")}</p>
      </div>
      <ThemeSwitch />
      <LanguageSwitch />
    </div>
  );
}

/** The sign-in message and helpdesk contact from the Settings page, under every sign-in step. */
export function SignInFooter({ b }: { b: Branding }) {
  const msg = b["branding.sign_in_message"];
  const help = [b["helpdesk.email"], b["helpdesk.phone"], b["helpdesk.url"]].some(Boolean);
  if (!msg && !help && !b["helpdesk.name"]) return <SignInAbout name={productName(b)} />;
  return (
    <div className="signin-foot">
      {msg && <p className="signin-message">{msg}</p>}
      {(help || b["helpdesk.name"]) && (
        <p className="small muted">
          {t("Need help?")} {b["helpdesk.name"] || t("Contact your helpdesk")}
          {b["helpdesk.email"] && (
            <>
              {" · "}
              <a href={`mailto:${b["helpdesk.email"]}`}>{b["helpdesk.email"]}</a>
            </>
          )}
          {b["helpdesk.phone"] && <> · {b["helpdesk.phone"]}</>}
          {b["helpdesk.url"] && /^https?:\/\//.test(b["helpdesk.url"]) && (
            <>
              {" · "}
              <a href={b["helpdesk.url"]} target="_blank" rel="noreferrer noopener">
                {t("Help page")}
              </a>
            </>
          )}
          {b["helpdesk.hours"] && <> · {b["helpdesk.hours"]}</>}
        </p>
      )}
      <SignInAbout name={productName(b)} />
    </div>
  );
}

// Sign-in (PLAN.md, "Console sign-in"): username and password with a second factor, single sign-on
// when an identity provider is set up, or an admin/API token.

interface Challenge {
  challenge: string;
  factors: string[];
  enroll?: {
    kind: string;
    secret: string;
    otpauth_uri: string;
    /** QR code of `otpauth_uri` (servers before 30 Nov 2026 don't send it). */
    otpauth_qr_svg?: string | null;
  } | null;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  webauthn?: any;
  /** The setup may be skipped for now (`auth.require_second_factor` off); absent on older servers. */
  skip_allowed?: boolean;
  /** The person chose not to be asked to set up a second step again: skip by itself. */
  skip_remembered?: boolean;
  /** The emergency account: no second step, straight in. */
  break_glass?: boolean;
}

const FACTOR_NAMES: Record<string, string> = {
  webauthn: t("Security key or passkey"),
  totp: t("Authenticator app code"),
  hotp: t("Hardware token code"),
  recovery: t("Recovery code"),
};

async function post<T>(path: string, body: unknown): Promise<T> {
  const r = await fetch(`/api/v1${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const v = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(v?.error?.message ?? t("HTTP {status}", { status: r.status }));
  return v as T;
}

export function SignIn({ onDone, username = "" }: { onDone: () => void; /** Filled in after first-run setup. */ username?: string }) {
  const fromSso = window.location.hash.match(/^#\/signin\?error=(.*)$/);
  const [err, setErr] = useState<string | null>(
    fromSso ? decodeURIComponent(fromSso[1]) : null,
  );
  // Signed out by the console itself (idle timeout or end of the session), in this tab or another.
  const [ended] = useState(() => signOutReasonText(takeSignOutReason()));
  const [sso, setSso] = useState(false);
  const [user, setUser] = useState({ username, password: "" });
  const [ch, setCh] = useState<Challenge | null>(null);
  const [kind, setKind] = useState("totp");
  const [code, setCode] = useState("");
  const [dontAsk, setDontAsk] = useState(false);
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [useToken, setUseToken] = useState(false);
  const [emergency, setEmergency] = useState(false);
  const [emergencyPassword, setEmergencyPassword] = useState("");
  const [emergencyFile, setEmergencyFile] = useState<EmergencyFile | null>(null);
  const [tokenText, setT] = useState("");
  const branding = useBranding();
  useEffect(() => {
    fetch("/api/v1/auth/oidc")
      .then((r) => r.json())
      .then((v) => setSso(!!v.oidc))
      .catch(() => setSso(false));
  }, []);

  const finish = async (token: string) => {
    setToken(token);
    try {
      await api.get("/me");
      onDone();
    } catch (x) {
      setToken(null);
      setErr((x as Error).message);
    }
  };

  // The emergency account has no second step.
  const openEmergency = async (c: Challenge) => {
    const v = await post<{ token: string }>("/auth/login/verify", { challenge: c.challenge, kind: "break_glass", code: "" });
    await finish(v.token);
  };

  if (recovery) {
    return (
      <div className="signin">
        <h1>{t("Save your recovery codes")}</h1>
        <p>
          {t("Each code signs you in once if you lose your authenticator. They are shown only now: print them or keep them in a safe place.")}
        </p>
        <pre className="mono">{recovery.join("\n")}</pre>
        <p>
          <CopyButton text={recovery.join("\n")} label={t("Copy the codes")} />
        </p>
        <button className="primary" onClick={() => onDone()}>
          {t("I saved them, continue")}
        </button>
      </div>
    );
  }

  if (ch) {
    const kinds = ch.enroll ? ["totp"] : ch.factors;
    return (
      <form
        className="signin"
        onSubmit={async (e) => {
          e.preventDefault();
          try {
            const v = await post<{ token: string; recovery_codes?: string[] }>(
              "/auth/login/verify",
              { challenge: ch.challenge, kind, code: code.trim() },
            );
            setToken(v.token);
            if (v.recovery_codes) setRecovery(v.recovery_codes);
            else await finish(v.token);
          } catch (x) {
            setErr((x as Error).message);
            setCode("");
          }
        }}
      >
        <Brand />
        {ch.enroll ? (
          <>
            <p>
              <strong>{t("Set up two-step sign-in.")}</strong> {t("Scan this code with your authenticator app (Microsoft or Google Authenticator, FreeOTP, Aegis…), then enter the 6-digit code it shows.")}
            </p>
            {ch.enroll.otpauth_qr_svg && <QrCode svg={ch.enroll.otpauth_qr_svg} />}
            <p className="muted">{t("Can't scan it? Type this key into the app instead:")}</p>
            <p className="mono">
              {ch.enroll.secret.replace(/(.{4})/g, "$1 ").trim()}
            </p>
            <p className="muted">
              {t("Or open this link on the phone:")}{" "}
              <a href={ch.enroll.otpauth_uri}>{t("add to authenticator")}</a>
            </p>
          </>
        ) : (
          <label className="field">
            <span className="label">{t("Second step")}</span>
            <select value={kind} onChange={(e) => setKind(e.target.value)}>
              {kinds.map((k) => (
                <option key={k} value={k}>
                  {FACTOR_NAMES[k] ?? k}
                </option>
              ))}
            </select>
          </label>
        )}
        {kind === "webauthn" ? (
          <button
            type="button"
            className="primary"
            onClick={async () => {
              try {
                const code = await getAssertion(ch.webauthn);
                const v = await post<{ token: string }>("/auth/login/verify", {
                  challenge: ch.challenge,
                  kind: "webauthn",
                  code,
                });
                await finish(v.token);
              } catch (x) {
                setErr((x as Error).message);
              }
            }}
          >
            {t("Use my security key")}
          </button>
        ) : (
          <>
            <input
              autoFocus
              inputMode={kind === "recovery" ? "text" : "numeric"}
              autoComplete="one-time-code"
              placeholder={kind === "recovery" ? "xxxx-xxxx" : "6-digit code"}
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
            <button className="primary">{t("Verify")}</button>
          </>
        )}
        {ch.enroll && ch.skip_allowed && (
          <>
          <label className="field checkbox">
            <input type="checkbox" checked={dontAsk} onChange={(e) => setDontAsk(e.target.checked)} />
            <span>{t("Don't ask me again")}</span>
          </label>
          <button
            type="button"
            title={t("Sign in without a second step this time. You can set one up later under Your account.")}
            onClick={async () => {
              try {
                const v = await post<{ token: string }>("/auth/login/verify", {
                  challenge: ch.challenge,
                  kind: "skip",
                  code: "",
                  dont_ask_again: dontAsk,
                });
                await finish(v.token);
              } catch (x) {
                setErr((x as Error).message);
              }
            }}
          >
            {t("Skip for now")}
          </button>
          </>
        )}
        <button type="button" onClick={() => setCh(null)}>
          {t("Back")}
        </button>
        {err && <p className="error">{err}</p>}
      </form>
    );
  }

  return (
    <div className="signin">
      <Brand />
      {ended && (
        <p className="hint" role="status">
          {ended}
        </p>
      )}
      {sso && (
        <>
          <a className="button primary" href="/api/v1/auth/oidc/login">
            {t("Sign in with single sign-on")}
          </a>
          <p className="muted">{t("or with your MyDM account:")}</p>
        </>
      )}
      {emergency ? (
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            setErr(null);
            try {
              await openEmergency(await post<Challenge>("/auth/login", { emergency: true, password: emergencyPassword }));
            } catch (x) {
              // The server speaks of a username, which nobody typed here.
              if ((x as Error).message !== "wrong username or password") setErr((x as Error).message);
              else if (emergencyFile?.address && emergencyFile.address !== window.location.origin) setErr(t("Wrong emergency password. The file was made for {address}.", { address: emergencyFile.address }));
              else setErr(t("Wrong emergency password."));
            }
          }}
        >
          <p className="muted">{t("Only for when nobody can sign in with their own account. The session ends after one hour, and every Owner sees that it was used.")}</p>
          <input type="password" autoFocus autoComplete="off" placeholder={t("Emergency password")} aria-label={t("Emergency password")} value={emergencyPassword} onChange={(e) => (setEmergencyPassword(e.target.value), setEmergencyFile(null))} />
          {emergencyFile && <p role="status">{t("The password was read from the file. Press \"Sign in\".")}</p>}
          <button className="primary" disabled={!emergencyPassword}>
            {t("Sign in")}
          </button>
          <EmergencyFileButton
            onProblem={setErr}
            onRead={(f) => {
              setErr(null);
              setEmergencyPassword(f.password);
              setEmergencyFile(f);
            }}
          />
          <p className="muted">
            <a href="#" onClick={(e) => (e.preventDefault(), setErr(null), setEmergencyFile(null), setEmergencyPassword(""), setEmergency(false))}>
              {t("Sign in with username and password")}
            </a>
          </p>
        </form>
      ) : !useToken ? (
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              const c = await post<Challenge>("/auth/login", user);
              setErr(null);
              if (c.break_glass) return await openEmergency(c);
              if (c.enroll && c.skip_allowed && c.skip_remembered) {
                const v = await post<{ token: string }>("/auth/login/verify", { challenge: c.challenge, kind: "skip", code: "" });
                await finish(v.token);
                return;
              }
              setKind(
                c.enroll
                  ? "totp"
                  : c.factors.includes("webauthn")
                    ? "webauthn"
                    : (c.factors.find((f) => f !== "recovery") ?? "recovery"),
              );
              setCh(c);
            } catch (x) {
              setErr((x as Error).message);
            }
          }}
        >
          <input
            autoFocus={!sso}
            autoComplete="username"
            placeholder={t("Username")}
            value={user.username}
            onChange={(e) => setUser({ ...user, username: e.target.value })}
          />
          <input
            type="password"
            autoComplete="current-password"
            placeholder={t("Password")}
            value={user.password}
            onChange={(e) => setUser({ ...user, password: e.target.value })}
          />
          <button
            className={sso ? "" : "primary"}
            disabled={!user.username || !user.password}
          >
            {t("Next")}
          </button>
          <p className="muted">
            <a
              href="#"
              onClick={(e) => (e.preventDefault(), setUseToken(true))}
            >
              {t("Use an admin or API token instead")}
            </a>
            <br />
            <a href="#" onClick={(e) => (e.preventDefault(), setErr(null), setEmergency(true))}>
              {t("Use the emergency password")}
            </a>
          </p>
        </form>
      ) : (
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            await finish(tokenText.trim());
          }}
        >
          <input
            type="password"
            autoFocus
            placeholder={t("Admin or API token")}
            value={tokenText}
            onChange={(e) => setT(e.target.value)}
          />
          <button className="primary">{t("Sign in with token")}</button>
          <p className="muted">
            <a
              href="#"
              onClick={(e) => (e.preventDefault(), setUseToken(false))}
            >
              {t("Sign in with username and password")}
            </a>
          </p>
        </form>
      )}
      {err && <p className="error">{err}</p>}
      <SignInFooter b={branding} />
    </div>
  );
}
