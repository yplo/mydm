// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Android groups by mode on the Settings page (docs/design/android-work-profile-follow-ups.md,
// part 2): which group each management mode's phones join when their QR code or link names none
// (settings enrollment.android_group.<mode>), and "Create a group per mode", which makes the groups
// that are missing and fills the settings. Nothing is made by itself.

import { useEffect, useState } from "react";
import { FolderPlus, Smartphone } from "lucide-react";
import { api } from "./api";
import { Note, Section } from "./ui";
import { t } from "./i18n";

interface Group {
  id: string;
  name: string;
}

interface SettingRow {
  key: string;
  value: unknown;
  version?: number;
}

const MODES = ["fully_managed", "byod_work_profile", "cope_work_profile"] as const;
type Mode = (typeof MODES)[number];

const key = (m: Mode) => `enrollment.android_group.${m}`;

function modeLabel(m: Mode): string {
  switch (m) {
    case "fully_managed":
      return t("Company phones (fully managed)");
    case "byod_work_profile":
      return t("Personal phones with a work profile");
    case "cope_work_profile":
      return t("Company phones with personal use");
  }
}

/** The name a new group gets; admins rename it afterwards like any group. */
function groupName(m: Mode): string {
  switch (m) {
    case "fully_managed":
      return t("Android – company");
    case "byod_work_profile":
      return t("Android – personal");
    case "cope_work_profile":
      return t("Android – company, personal use");
  }
}

export function AndroidModeGroups({ list, canEdit, refresh }: { list: SettingRow[]; canEdit: boolean; refresh: () => void }) {
  const [groups, setGroups] = useState<Group[] | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const load = () =>
    api
      .get<Group[]>("/device-groups")
      .then(setGroups)
      .catch((x) => setMsg({ ok: false, text: (x as Error).message }));
  useEffect(() => {
    load();
  }, []);
  const current = (m: Mode) => String(list.find((s) => s.key === key(m))?.value ?? "");
  const groupOf = (m: Mode) => groups?.find((g) => g.id === current(m));
  const missing = MODES.filter((m) => !groupOf(m));

  const create = async () => {
    setBusy(true);
    setMsg(null);
    try {
      const values: Record<string, string> = {};
      for (const m of missing) {
        const g = await api.post<Group>("/device-groups", { name: groupName(m) });
        values[key(m)] = g.id;
      }
      const versions = Object.fromEntries(Object.keys(values).map((k) => [k, list.find((s) => s.key === k)?.version ?? 0]));
      await api.patch("/settings", { values, versions });
      setMsg({ ok: true, text: t("The groups were made. Phones enrolled from now on join them; phones enrolled already stay where they are.") });
      refresh();
      await load();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };

  return (
    <Section
      title={t("Groups by mode")}
      icon={Smartphone}
      actions={
        canEdit && groups !== null && missing.length > 0 ? (
          <button className="secondary" onClick={create} disabled={busy}>
            <FolderPlus size={14} /> {t("Create a group per mode")}
          </button>
        ) : undefined
      }
    >
      <p className="hint">{t("A QR code or link that names a group keeps it. Changing these settings moves no phone that is enrolled already.")}</p>
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
      {groups === null ? (
        <p className="muted">{t("Loading…")}</p>
      ) : (
        <dl className="kv">
          {MODES.map((m) => (
            <div key={m}>
              <dt>{modeLabel(m)}</dt>
              <dd>{groupOf(m)?.name ?? (current(m) ? t("Not a group any more: no group") : t("No group"))}</dd>
            </div>
          ))}
        </dl>
      )}
    </Section>
  );
}
