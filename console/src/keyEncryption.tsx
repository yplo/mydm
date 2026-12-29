// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Which key-encryption key (MDM_KEK) the stored secrets are sealed under, and which older key can
// be removed (docs/design/key-inventory-and-rotation.md, "A new KEK"): a section of Settings →
// Signing keys, from GET /api/v1/key-encryption. Read-only: the keys themselves are only in the
// server's environment.
import { useEffect, useState } from "react";
import { LockKeyhole } from "lucide-react";
import { api } from "./api";
import { t, tn } from "./i18n";
import { Note, Section, Status } from "./ui";

export type KekView = { kid: string; loaded: boolean; current: boolean; items: number; removable: boolean };
export type KekItems = { kind: string; kid: string; items: number; failed: number };
export type KeyEncryptionState = { state: string; keys: KekView[]; items: KekItems[] };

/** What a kind of sealed item is called (`Sealed::id` in server/crates/mdm-db/src/sealed.rs). */
export function kindLabel(kind: string): string {
  switch (kind) {
    case "signing_keys":
      return t("Signing keys");
    case "certificate_authorities":
      return t("Certificate authorities");
    case "code_signing":
      return t("Code signing");
    case "sign_on_keys":
      return t("Single sign-on");
    case "settings":
      return t("Secret settings");
    case "setting_requests":
      return t("Setting changes for a second Owner");
    case "role_requests":
      return t("Single sign-on changes for a second Owner");
    case "identity_provider":
      return t("Identity provider");
    case "console_factors":
      return t("Second factors of console accounts");
    case "offline_secrets":
      return t("Offline code secrets");
    case "previous_offline_secrets":
      return t("Previous offline code secrets");
    case "signin_factors":
      return t("Sign-in factors");
    case "environment_keys":
      return t("Keys in the server's environment");
    case "signin_tokens":
      return t("Hardware tokens");
    case "script_output":
      return t("Script output");
    case "script_errors":
      return t("Script error output");
    default:
      return kind; // a newer server's kind
  }
}

/** The status shown for a key: the tone's value for `Status` and its words. */
export function keyStatus(k: KekView): [string, string] {
  if (k.current) return ["active", t("In use")];
  if (!k.loaded) return ["failed", t("Missing from MDM_KEK")];
  return k.removable ? ["retired", t("Can be removed")] : ["pending", t("Still needed")];
}

export function KeyEncryptionView({ v }: { v: KeyEncryptionState }) {
  const failed = v.items.reduce((n, i) => n + i.failed, 0);
  const current = v.keys.find((k) => k.current)?.kid;
  return (
    <Section title={t("Key-encryption key")} icon={LockKeyhole}>
      <p className="hint">
        {t("The server seals the secrets it stores under the first key in MDM_KEK. When you put a new key in front and restart, everything under an older key moves to the new one by itself.")}
      </p>
      {v.state === "missing" && <Note tone="bad">{t("Stored secrets need a key that MDM_KEK lacks, so they can't be used. Put it back after the newest key and restart the server.")}</Note>}
      {v.state === "off" && <Note tone="bad">{t("MDM_KEK is not set.")}</Note>}
      {v.state === "moving" && current && <Note>{t("Secrets are moving to {kid}. Keep the older keys in MDM_KEK until they can be removed.", { kid: current })}</Note>}
      {failed > 0 && (
        <Note tone="bad">
          {tn(failed, "{n} secret doesn't open with the key it names. It is kept as it is.", "{n} secrets don't open with the key they name. They are kept as they are.")}
        </Note>
      )}
      {v.keys
        .filter((k) => k.removable)
        .map((k) => (
          <Note key={k.kid} tone="ok">
            {t("Nothing needs {kid} any more: remove it from MDM_KEK and restart. Keep it with the backups made until now.", { kid: k.kid })}
          </Note>
        ))}
      {v.keys.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Key")}</th>
              <th>{t("Status")}</th>
              <th>{t("Secrets")}</th>
            </tr>
          </thead>
          <tbody>
            {v.keys.map((k) => {
              const [value, label] = keyStatus(k);
              const items = v.items.filter((i) => i.kid === k.kid);
              return (
                <tr key={k.kid}>
                  <td className="mono">{k.kid || "—"}</td>
                  <td>
                    <Status value={value} label={label} />
                  </td>
                  <td>{items.length ? items.map((i) => `${kindLabel(i.kind)}: ${i.items}`).join(", ") : "0"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </Section>
  );
}

export function KeyEncryption() {
  const [v, setV] = useState<KeyEncryptionState | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    const load = () => api.get<KeyEncryptionState>("/key-encryption").then(setV, (e) => setErr((e as Error).message));
    void load();
  }, []);
  if (err) return <Note tone="bad">{err}</Note>;
  return v && <KeyEncryptionView v={v} />;
}
