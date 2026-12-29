// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Keys the server gets from its environment, since when each is in use, and what to do with one that
// is past its lifetime (docs/design/key-inventory-and-rotation.md, "Keys from the server's environment").
import { KeySquare } from "lucide-react";
import { fmtDate, t, tj, tn } from "./i18n";
import { Err, useLoad } from "./pages";
import { Note, Section, Status } from "./ui";

export interface EnvironmentKey {
  kind: string;
  variable: string;
  kid?: string | null;
  /** 1 for the first in the variable. */
  position: number;
  first_seen_at: string;
  age_known: boolean;
  days: number;
  max_age_days: number;
  warn: boolean;
  action?: string | null;
}

export const GUIDE = "https://github.com/yplo/mydm/blob/main/docs/WEB-ADMIN.md#keys-in-the-servers-environment";

export function kindLabel(kind: string): string {
  if (kind === "kek") return t("Key-encryption key");
  if (kind === "backup") return t("Backup key");
  if (kind === "device_proxy") return t("Reverse proxy key");
  if (kind === "diagnostics") return t("Diagnostics key");
  if (kind === "feed") return t("Feed-credential key");
  if (kind === "admin_token") return t("Admin token");
  return kind;
}

/** The key's name, or its place in the variable: the server never shows a key without a name. */
export function keyName(k: EnvironmentKey): string {
  return k.kid ?? t("number {n} in the list", { n: k.position });
}

function inUse(k: EnvironmentKey): string {
  const vars = { what: `${kindLabel(k.kind)} (${k.variable}, ${keyName(k)})` };
  return k.age_known
    ? tn(k.days, "{what}: in use for {n} day.", "{what}: in use for {n} days.", vars)
    : tn(k.days, "{what}: in use for at least {n} day.", "{what}: in use for at least {n} days.", vars);
}

/** What to do with a key that is due. */
export function todo(k: EnvironmentKey): string {
  if (k.action === "remove") return t("A newer one is there: once nothing uses this one any more, take it out of the variable and restart the server.");
  if (k.kind === "kek") return t("Make a new one, put it in front and keep the older one behind it, then restart the server. Take the older one out only once this page says it can be removed.");
  if (k.kind === "backup") return t("Make a new one offline with mydmctl keytool backup-key-new and add its public half. Keep the old private key as long as the backups it opens.");
  if (k.kind === "device_proxy") return t("Put a new one in front, restart the server, change it on the reverse proxy, then take the old one out.");
  if (k.kind === "feed") return t("Make a new pair with mdm-staging --new-feed-key: the private half goes in front of MDM_FEED_KEYS on staging, the public half replaces MDM_FEED_SEAL_KEY.");
  if (k.kind === "admin_token") return t("Take it out if you have an Owner account or an emergency account. Otherwise put a new one beside it, change what uses it, then take the old one out.");
  return t("Put a new one beside it, change what uses it, then take the old one out. Take it out if nobody needs it.");
}

/** One sentence per key that is due: how long it is in use and what to do. */
export function reminders(keys: EnvironmentKey[]): string[] {
  return keys.filter((k) => k.warn).map((k) => `${inUse(k)} ${todo(k)}`);
}

/** Below the signing keys on their Settings page. */
export function EnvironmentKeys() {
  const [h, err] = useLoad<{ environment_keys?: EnvironmentKey[] }>("/pki/health");
  const keys = h?.environment_keys ?? [];
  if (h && !keys.length) return null;
  const due = reminders(keys);
  return (
    <Section title={t("Keys in the server's environment")} icon={KeySquare}>
      <Err msg={err} />
      {due.length > 0 && (
        <Note tone="bad">
          {due.map((s) => (
            <p key={s}>{s}</p>
          ))}
          <a href={GUIDE} target="_blank" rel="noreferrer">
            {t("How to replace each key")}
          </a>
        </Note>
      )}
      <p className="hint">
        {tj("These come from the server's settings outside the console, usually the .env file beside the compose file. The console never shows a key. How long each may be used is under {link}.", {
          link: <a href="#/settings/signing">{t("Settings → Signing and certificates")}</a>,
        })}
      </p>
      <table>
        <thead>
          <tr>
            <th>{t("Key")}</th>
            <th>{t("Variable")}</th>
            <th>{t("Name")}</th>
            <th>{t("In use since")}</th>
            <th>{t("Health")}</th>
          </tr>
        </thead>
        <tbody>
          {keys.map((k) => (
            <tr key={`${k.kind}-${k.position}`}>
              <td>{kindLabel(k.kind)}</td>
              <td className="mono">{k.variable}</td>
              <td>{keyName(k)}</td>
              <td>{k.age_known ? fmtDate(k.first_seen_at) : t("Seen since {date}, may be older", { date: fmtDate(k.first_seen_at) })}</td>
              <td>{k.warn ? <Status value="failed" label={k.action === "remove" ? t("Take it out") : t("Replace it")} /> : t("OK")}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Section>
  );
}
