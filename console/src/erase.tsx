// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** Erasing Windows and Linux computers (docs/contracts/v1.md §53): what a device can do, the boot
 * profile a Linux computer is reinstalled with, and the typed name that confirms it. */
import { useEffect, useState } from "react";
import { Eraser } from "lucide-react";
import { api } from "./api";
import { Note, Section } from "./ui";
import { t } from "./i18n";

export interface EraseInfo {
  support: "phone" | "windows_reset" | "linux_reinstall" | "no" | "not_reported" | string;
  reason?: string | null;
  needs_boot_profile: boolean;
  last?: { how: string; started_at: string; back_at?: string | null } | null;
}

export interface BootProfile {
  id: string;
  name: string;
  image_id: string;
  retired_at?: string | null;
}

/** Whether this computer can be erased from MyDM (a newer server's unknown way counts as no). */
export function canErase(e: EraseInfo | null): boolean {
  return e?.support === "windows_reset" || e?.support === "linux_reinstall";
}

/** The name to type: the device's name, or its ID where it has none. */
export function confirmName(d: { id: string; hostname?: string | null; display_name?: string | null }): string {
  return (d.display_name || d.hostname || d.id).trim();
}

/** Why the erase can't be sent yet, or null. */
export function eraseProblem(name: string, typed: string, needsProfile: boolean, profileId: string): string | null {
  if (needsProfile && !profileId) return t("Choose the boot profile to reinstall it with.");
  if (typed.trim().toLowerCase() !== name.toLowerCase()) return t("Type the device's name to confirm.");
  return null;
}

/** Profiles that install Linux and are still in use. */
export function linuxProfiles(profiles: BootProfile[], images: { id: string; os_family: string }[]): BootProfile[] {
  const family = new Map(images.map((i) => [i.id, i.os_family]));
  return profiles.filter((p) => !p.retired_at && family.has(p.image_id) && family.get(p.image_id) !== "windows");
}

/** The profile a Linux computer is reinstalled with, and the typed confirmation. */
export function EraseConfirm({
  name,
  typed,
  onTyped,
  needsProfile,
  profileId,
  onProfile,
}: {
  name: string;
  typed: string;
  onTyped: (v: string) => void;
  needsProfile: boolean;
  profileId: string;
  onProfile: (v: string) => void;
}) {
  const [profiles, setProfiles] = useState<BootProfile[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    if (!needsProfile) return;
    Promise.all([api.get<BootProfile[]>("/boot/profiles"), api.get<{ id: string; os_family: string }[]>("/boot/images")])
      .then(([p, i]) => setProfiles(linuxProfiles(p, i)))
      .catch((e) => setErr(e instanceof Error ? e.message : String(e)));
  }, [needsProfile]);
  return (
    <>
      {needsProfile && (
        <label>
          {t("Reinstall it with this boot profile")}{" "}
          <select value={profileId} onChange={(e) => onProfile(e.target.value)}>
            <option value="">{t("Choose a boot profile")}</option>
            {(profiles ?? []).map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </label>
      )}
      {needsProfile && profiles?.length === 0 && (
        <Note>
          {t("There is no boot profile for Linux yet.")} <a href="#/netboot/profiles">{t("Network boot")}</a>
        </Note>
      )}
      {err && <Note tone="bad">{err}</Note>}
      <label>
        {t("Type {name} to confirm", { name })} <input value={typed} autoComplete="off" onChange={(e) => onTyped(e.target.value)} />
      </label>
    </>
  );
}

/** What erasing does, in the words of the system it runs. */
export function eraseWords(support: string): string {
  return support === "linux_reinstall"
    ? t("The computer restarts into the installer of the boot profile, which erases the whole disk and installs a fresh system. It then enrolls as a new device in the profile's group. It needs a wired network.")
    : t("Windows resets itself, cleans the drive and removes every account, file, app and setting, MyDM included. It ends at Windows' first-start screens and is no longer enrolled.");
}

/** Erase a computer from its device page. */
export function ErasePanel({ deviceId, name, info, onDone, onCancel }: { deviceId: string; name: string; info: EraseInfo; onDone: (msg: string) => void; onCancel: () => void }) {
  const [typed, setTyped] = useState("");
  const [profileId, setProfileId] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const able = canErase(info);
  const problem = eraseProblem(name, typed, info.needs_boot_profile, profileId);

  const go = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.post(`/devices/${deviceId}/commands`, { type: "wipe", ...(info.needs_boot_profile ? { boot_profile_id: profileId } : {}) });
      onDone(t("Erase queued; the computer checks itself and starts at its next sync."));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title={t("Erase this computer")} icon={Eraser}>
      {able ? (
        <>
          <p>{eraseWords(info.support)}</p>
          <Note>{t("This can't be undone. Save what is still needed first, and plug in a laptop's charger. Leave the computer switched on until it has overwritten its drives: a Windows PC does that after the reset, about 15 minutes per 100 GB on a hard disk. USB drives are left alone, and this isn't a certified data erasure.")}</Note>
          <fieldset className="choices">
            <EraseConfirm name={name} typed={typed} onTyped={setTyped} needsProfile={info.needs_boot_profile} profileId={profileId} onProfile={setProfileId} />
          </fieldset>
          {problem && <p className="muted">{problem}</p>}
        </>
      ) : (
        <Note>
          {t("This computer can't be erased from MyDM.")} {info.reason}
        </Note>
      )}
      {err && <Note tone="bad">{err}</Note>}
      <div className="buttons">
        {able && (
          <button className="danger" disabled={busy || !!problem} onClick={go}>
            <Eraser aria-hidden="true" />
            {t("Erase this computer")}
          </button>
        )}
        <button onClick={onCancel}>{t("Cancel")}</button>
      </div>
    </Section>
  );
}
