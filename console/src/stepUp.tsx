// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// "Confirm it's you": the fresh second step the server asks for before a sensitive action
// (`accounts::check_step_up`). Every place that asks uses this form, which offers only what the
// signed-in account has, and sets up an authenticator app right there when it has nothing yet.

import { Fingerprint, LogIn, Smartphone } from "lucide-react";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { api, ApiError } from "./api";
import { t, tj } from "./i18n";
import { fail, type Flash, Msg } from "./pages";
import { CopyButton } from "./copy";
import { Note, QrCode } from "./ui";
import { getAssertion } from "./webauthn";

export type Factor = { kind: string; code: string; challenge?: string };

/** What `POST /me/step-up` answers. */
export interface StepUpStart {
  factors: string[];
  challenge?: string;
  webauthn?: unknown;
  oidc_url?: string;
}

export type Method = "totp" | "hotp" | "webauthn" | "oidc";

/** The ways this account can confirm, the easiest first. A security key counts only when the server
 * can ask for it (it needs MyDM's address). */
export function methodsOf(s: StepUpStart): Method[] {
  if (s.oidc_url) return ["oidc"];
  const can: Record<string, boolean> = { totp: true, hotp: true, webauthn: !!s.challenge && !!s.webauthn };
  return (["totp", "webauthn", "hotp"] as const).filter((m) => s.factors.includes(m) && can[m]);
}

/** Why the account can't confirm at all, in the console's language. */
export function noStepUpText(e: unknown): string {
  const code = e instanceof ApiError ? e.code : "";
  if (code === "step_up_unavailable") return t("The emergency account can't confirm this. Sign in with your own account.");
  if (code === "not_local") return t("A token can't confirm this. Sign in with your own account.");
  return (e as Error).message;
}

const methodName = (m: Method): string => (m === "totp" ? t("Authenticator app") : m === "hotp" ? t("Hardware token") : m === "webauthn" ? t("Security key or passkey") : t("Single sign-on"));

function methodText(m: Method): string {
  switch (m) {
    case "totp":
      return t("Enter the code your authenticator app shows now for your own MyDM account.");
    case "hotp":
      return t("Enter the next code of your own hardware token.");
    case "webauthn":
      return t("Your browser asks for your own security key or passkey next.");
    default:
      return t("Sign in again with your own account in the window that opens, then come back here.");
  }
}

interface FormProps {
  /** The main button's text: what happens. */
  action: string;
  /** What the code protects here, in one sentence. */
  why?: ReactNode;
  /** The action removes or replaces something. */
  danger?: boolean;
  ready?: boolean;
  onConfirm: (f: Factor) => Promise<void>;
  onCancel: () => void;
  /** The fields above the confirmation. */
  children?: ReactNode;
}

/** The admin's own fresh second step below the fields of an action. */
export function Confirm(p: FormProps) {
  const [methods, setMethods] = useState<Method[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const load = useCallback(
    () =>
      api.post<StepUpStart>("/me/step-up").then(
        (s) => {
          const m = methodsOf(s);
          setMethods(m);
          // The account has a key and nothing else, but the server can't ask for it.
          setProblem(!m.length && s.factors.length ? t("Your security key can't be used here: the server doesn't know its own address (MDM_PUBLIC_URL).") : null);
        },
        (e) => setProblem(noStepUpText(e)),
      ),
    [],
  );
  useEffect(() => void load(), [load]);
  return <ConfirmForm {...p} methods={methods} problem={problem} onSetUp={load} />;
}

/** The form itself, once it is known what the account has (`null` = still asking). */
export function ConfirmForm({ action, why, danger, ready = true, onConfirm, onCancel, children, methods, problem, onSetUp }: FormProps & { methods: Method[] | null; problem?: string | null; onSetUp: () => Promise<void> }) {
  const [chosen, setChosen] = useState<Method | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [sso, setSso] = useState(false);
  const [added, setAdded] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const method = chosen ?? methods?.[0];
  const typed = method === "totp" || method === "hotp";
  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    setMsg(null);
    try {
      await f();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  // Asked again now: what the first answer held may have run out while the form was open.
  const openSso = () =>
    run(async () => {
      const s = await api.post<StepUpStart>("/me/step-up");
      window.open(s.oidc_url, "mydm-step-up", "width=520,height=680");
      setSso(true);
    });
  const confirm = () =>
    run(async () => {
      if (method === "webauthn") {
        const s = await api.post<StepUpStart>("/me/step-up");
        await onConfirm({ kind: "webauthn", code: await getAssertion(s.webauthn), challenge: s.challenge });
      } else await onConfirm({ kind: method ?? "", code: method === "oidc" ? "" : code });
    });
  const usable = !!method && (typed ? code.length >= 6 : method !== "oidc" || sso);
  return (
    <form
      className="note step-up"
      onSubmit={(e) => {
        e.preventDefault();
        if (usable && ready && !busy) void confirm();
      }}
    >
      {children}
      <div className="step-up-who">
        <strong>{t("Confirm it's you")}</strong>
        {why && <p className="muted">{why}</p>}
        {problem && <Note tone="bad">{problem}</Note>}
        {!problem && !methods && <p className="muted">{t("Loading…")}</p>}
        {!problem && methods?.length === 0 && (
          <>
            <p>{t("Your own account has no second step yet, so there is nothing to confirm with. Set up an authenticator app here; your next sign-ins ask for its code too.")}</p>
            <AddAuthenticator
              onAdded={async () => {
                setAdded(true);
                await onSetUp();
              }}
            />
            <p className="muted">{tj("You can add a security key instead under {page}.", { page: <a href="#/account">{t("Your account")}</a> })}</p>
          </>
        )}
        {method && (
          <>
            {added && <Note tone="ok">{tj("Your authenticator app is set up. Wait until it shows its next code: each code works only once. Afterwards, make recovery codes under {page} in case you lose the phone.", { page: <a href="#/account">{t("Your account")}</a> })}</Note>}
            {methods && methods.length > 1 && (
              <select
                aria-label={t("Confirm with")}
                value={method}
                onChange={(e) => {
                  setChosen(e.target.value as Method);
                  setCode("");
                }}
              >
                {methods.map((m) => (
                  <option key={m} value={m}>
                    {methodName(m)}
                  </option>
                ))}
              </select>
            )}
            <p>{methodText(method)}</p>
            {typed && <input aria-label={t("6-digit code")} placeholder={t("6-digit code")} value={code} inputMode="numeric" autoComplete="one-time-code" onChange={(e) => setCode(e.target.value.replace(/\s/g, ""))} maxLength={10} />}
          </>
        )}
      </div>
      <Msg msg={msg} />
      {method === "oidc" && (
        <button type="button" className={sso ? "" : "primary"} disabled={busy || !ready} onClick={() => void openSso()}>
          <LogIn aria-hidden="true" />
          {sso ? t("Open the window again") : t("Confirm with single sign-on")}
        </button>
      )}
      {method && (method !== "oidc" || sso) && (
        <button type="submit" className={danger ? "danger" : "primary"} disabled={busy || !ready || !usable}>
          {method === "webauthn" && <Fingerprint aria-hidden="true" />}
          {action}
        </button>
      )}
      <button type="button" onClick={onCancel}>
        {t("Cancel")}
      </button>
    </form>
  );
}

/** Set up an authenticator app for the signed-in account: its QR code, the key for the phone the
 * console is open on, and the first code (under Your account, and where a confirmation needs it). */
export function AddAuthenticator({ onAdded }: { onAdded: () => void | Promise<void> }) {
  const [setup, setSetup] = useState<{ id: string; secret: string; uri?: string | null; qr?: string | null } | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    setMsg(null);
    try {
      await f();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const start = () =>
    run(async () => {
      const r = await api.post<{ factor: { id: string }; secret: string; otpauth_uri?: string | null; otpauth_qr_svg?: string | null }>("/me/factors", { kind: "totp" });
      setSetup({ id: r.factor.id, secret: r.secret, uri: r.otpauth_uri, qr: r.otpauth_qr_svg });
    });
  const finish = () =>
    run(async () => {
      if (!setup) return;
      await api.post(`/me/factors/${setup.id}/confirm`, { code });
      setSetup(null);
      setCode("");
      await onAdded();
    });
  if (!setup)
    return (
      <>
        <Msg msg={msg} />
        <button type="button" className="primary" disabled={busy} onClick={() => void start()}>
          <Smartphone aria-hidden="true" />
          {t("Add authenticator app")}
        </button>
      </>
    );
  return (
    <div className="add-authenticator">
      {setup.qr && <QrCode svg={setup.qr} caption={t("Scan with your authenticator app")} />}
      <p>
        {t("Is the app on this device? Open it here, or copy the key into it:")}
        {setup.uri && (
          <>
            {" "}
            <a href={setup.uri}>{t("open the authenticator app")}</a>
          </>
        )}
      </p>
      <p>
        <span className="mono">{setup.secret.replace(/(.{4})/g, "$1 ").trim()}</span> <CopyButton text={setup.secret} label={t("Copy the key")} />
      </p>
      <Msg msg={msg} />
      <div className="buttons">
        <input
          aria-label={t("Code it shows now")}
          placeholder={t("Code it shows now")}
          value={code}
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={10}
          onChange={(e) => setCode(e.target.value.replace(/\s/g, ""))}
          onKeyDown={(e) => {
            // Inside another form Enter would send that one.
            if (e.key !== "Enter") return; // i18n-ignore
            e.preventDefault();
            if (code.length >= 6 && !busy) void finish();
          }}
        />
        <button type="button" className="primary" disabled={busy || code.length < 6} onClick={() => void finish()}>
          {t("Finish the setup")}
        </button>
      </div>
    </div>
  );
}
