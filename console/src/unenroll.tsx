// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { useState } from "react";
import { Unlink } from "lucide-react";
import { api } from "./api";
import { Note, Section } from "./ui";
import { t } from "./i18n";

/** Capability an agent lists in its `mdm` inventory section when it can keep settings (contract §21). */
export const CAP_KEEP = "unenroll_keep_settings";

export type SettingsChoice = "remove" | "keep";

/** Whether this device can keep its settings on unenroll: Windows or Linux with an agent that says so. */
export function canKeep(platform: string, mdmSection: unknown): boolean {
  if (platform !== "windows" && platform !== "linux") return false;
  const caps = (mdmSection as { capabilities?: unknown } | null | undefined)?.capabilities;
  return Array.isArray(caps) && caps.includes(CAP_KEEP);
}

/** The `unenroll` command's params: only what differs from the defaults, so older agents see the same command as before. */
export function unenrollParams(settings: SettingsChoice, removeAgent: boolean, desktop: boolean): Record<string, unknown> {
  const p: Record<string, unknown> = {};
  if (settings === "keep") p.settings = "keep";
  if (desktop && !removeAgent) p.keep_agent = true;
  return p;
}

/** The setting types an acknowledged keep-unenroll left on the device, from the ack detail ("settings kept: a#x, b#y"). */
export function keptFromDetail(detail?: string | null): string[] {
  const m = /settings kept: ([^;]*)/.exec(detail ?? "");
  return m ? m[1].split(",").map((s) => s.trim()).filter(Boolean) : [];
}

/** Unenroll with its options: keep or remove the MDM's security settings, and whether the agent goes too. */
export function UnenrollPanel({ deviceId, platform, mdmSection, onDone, onCancel }: { deviceId: string; platform: string; mdmSection: unknown; onDone: (msg: string) => void; onCancel: () => void }) {
  const desktop = platform === "windows" || platform === "linux";
  const keepOk = canKeep(platform, mdmSection);
  const [settings, setSettings] = useState<SettingsChoice>("remove");
  const [removeAgent, setRemoveAgent] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const go = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.post(`/devices/${deviceId}/commands`, { type: "unenroll", params: unenrollParams(settings, removeAgent, desktop) });
      onDone(t("Unenroll queued; the device runs it at its next sync."));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title={t("Unenroll this device")} icon={Unlink}>
      <p>{t("The device leaves management at its next sync. This cannot be undone from the console.")}</p>
      {desktop && (
        <fieldset className="choices">
          <legend>{t("Security settings applied by the MDM")}</legend>
          <label>
            <input type="radio" name="unenroll-settings" checked={settings === "remove"} onChange={() => setSettings("remove")} />{" "}
            {t("Remove them and put back the values the device had before (default)")}
          </label>
          <label>
            <input type="radio" name="unenroll-settings" disabled={!keepOk} checked={settings === "keep"} onChange={() => setSettings("keep")} />{" "}
            {t("Keep the security hardening on the device")}
          </label>
          {!keepOk && <p className="muted">{t("This device's agent can't keep settings on unenroll; update the agent first.")}</p>}
          {settings === "keep" && (
            <Note>
              {t(
                "Password rules, lockout, screen lock, firewall, registry, group policy, security policy, kernel parameters and compliance fixes stay. The MDM's update server, certificates, Wi-Fi profiles and admin rights grants are removed anyway. Nothing puts changed settings back after this; an administrator can undo the kept settings later with “mydm-agent restore-settings” (agent installed).",
              )}
            </Note>
          )}
          <label>
            <input type="checkbox" checked={removeAgent} onChange={(e) => setRemoveAgent(e.target.checked)} /> {t("Also remove the agent")}
          </label>
          <Note>
            {t("The managed local admin password and BitLocker recovery keys stay as they are now. View them in the credential vault before the device goes offline, and hand them over or change them.")}
          </Note>
        </fieldset>
      )}
      {err && <Note tone="bad">{err}</Note>}
      <div className="buttons">
        <button className="danger" disabled={busy} onClick={go}>
          <Unlink aria-hidden="true" />
          {t("Unenroll")}
        </button>
        <button onClick={onCancel}>{t("Cancel")}</button>
      </div>
    </Section>
  );
}
