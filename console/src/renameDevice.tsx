// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Renaming a device (docs/design/device-names.md): the name shown in MyDM and, if asked, the
// computer's own host name. The server and the device check the same rules again.
import { useState } from "react";
import { Pencil } from "lucide-react";
import { api, type Device } from "./api";
import { Note, Section } from "./ui";
import { t } from "./i18n";

/** Capability an agent lists in its `mdm` inventory section when it can change the host name (contract §65). */
export const CAP_HOSTNAME = "set_hostname";

const HOST_PLATFORMS = ["windows", "linux", "freebsd"];

/** Whether the agent can change this computer's host name; `never` where the platform has none to change. */
export function hostChange(platform: string, status: string, mdmSection: unknown): "yes" | "update_agent" | "never" {
  if (!HOST_PLATFORMS.includes(platform) || status === "retired") return "never";
  const caps = (mdmSection as { capabilities?: unknown } | null | undefined)?.capabilities;
  return Array.isArray(caps) && caps.includes(CAP_HOSTNAME) ? "yes" : "update_agent";
}

/** Whether `name` can be a host name there (`mdm_core::device_name::check_host`). */
export function validHost(platform: string, name: string): boolean {
  const max = platform === "windows" ? 15 : 63;
  return name.length <= max && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/i.test(name) && !/^\d+$/.test(name) && name.toLowerCase() !== "localhost";
}

/** The request: an empty name shows the reported one again, and a restart only goes with a host name change. */
export function renameBody(name: string, changeHost: boolean, restart: boolean): { name: string | null; change_hostname?: true; restart?: true } {
  const n = name.trim();
  if (!n) return { name: null };
  return { name: n, ...(changeHost ? { change_hostname: true as const } : {}), ...(changeHost && restart ? { restart: true as const } : {}) };
}

export function RenamePanel({ device, mdmSection, onDone, onCancel }: { device: Device; mdmSection: unknown; onDone: (msg: string) => void; onCancel: () => void }) {
  const [name, setName] = useState(device.hostname ?? "");
  const [host, setHost] = useState(false);
  const [restart, setRestart] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const can = hostChange(device.platform, device.status, mdmSection);
  const windows = device.platform === "windows";
  const trimmed = name.trim();
  const changeHost = host && trimmed !== "";
  const bad = changeHost && !validHost(device.platform, trimmed);

  const save = async () => {
    setBusy(true);
    setErr(null);
    try {
      const r = await api.post<{ device: Device; command_id?: string }>(`/devices/${device.id}/rename`, renameBody(name, host, windows && restart));
      onDone(r.command_id ? t("Renamed in MyDM. The device changes its host name at its next sync; see Commands for the result.") : t("Renamed in MyDM."));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title={t("Rename this device")} icon={Pencil}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!busy && !bad) void save();
        }}
      >
        <label>
          {t("Name")} <input autoFocus maxLength={64} value={name} placeholder={device.reported_hostname ?? ""} onChange={(e) => setName(e.target.value)} />
        </label>
        <p className="hint">{t("Shown everywhere in MyDM. Leave it empty to show the name the device reports.")}</p>
        {can !== "never" && (
          <fieldset className="choices">
            <legend>{t("On the device")}</legend>
            <label>
              <input type="checkbox" disabled={can !== "yes" || !trimmed} checked={changeHost} onChange={(e) => setHost(e.target.checked)} /> {t("Also change the computer's own host name")}
            </label>
            {can === "update_agent" && <p className="muted">{t("This device's agent can't change the host name; update the agent first.")}</p>}
            {changeHost && (
              <Note tone={bad ? "bad" : undefined}>
                {windows ? t("Use at most 15 letters, digits and hyphens. Windows uses the new name after a restart. A PC in an Active Directory domain is left as it is.") : t("Use letters, digits and hyphens, no spaces. Kubernetes nodes and computers joined to a domain are left as they are.")}
              </Note>
            )}
            {changeHost && windows && (
              <label>
                <input type="checkbox" checked={restart} onChange={(e) => setRestart(e.target.checked)} /> {t("Restart the PC as soon as its update schedule allows")}
              </label>
            )}
          </fieldset>
        )}
        {err && <Note tone="bad">{err}</Note>}
        <div className="buttons">
          <button className="primary" disabled={busy || bad}>
            <Pencil aria-hidden="true" />
            {t("Rename")}
          </button>
          <button type="button" onClick={onCancel}>
            {t("Cancel")}
          </button>
        </div>
      </form>
    </Section>
  );
}
