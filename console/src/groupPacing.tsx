// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** How many devices of a group may download packages at once (contract §37.1), on the group's page. */
import { useEffect, useState } from "react";
import { Download } from "lucide-react";
import { api } from "./api";
import { t } from "./i18n";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Note, Section } from "./ui";

interface Pacing {
  /** The group's own number; null: the server setting. 0: no limit. */
  downloads_at_once: number | null;
  default_downloads_at_once: number;
}

/** What was typed: empty means the server's number, undefined that it is no number the server takes. */
export function parseAtOnce(s: string): number | null | undefined {
  const v = s.trim();
  if (!v) return null;
  const n = /^\d{1,5}$/.test(v) ? Number(v) : NaN;
  return n <= 10_000 ? n : undefined;
}

export function GroupPacing({ groupId }: { groupId: string }) {
  const [data, err, reload] = useLoad<Pacing>(`/device-groups/${groupId}/pacing`);
  const [typed, setTyped] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  useEffect(() => setTyped(data?.downloads_at_once == null ? "" : String(data.downloads_at_once)), [data]);
  const n = parseAtOnce(typed);
  const save = async () => {
    try {
      await api.put(`/device-groups/${groupId}/pacing`, { downloads_at_once: n });
      setMsg(t("Saved. It applies to the next download."));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section title={t("Downloads at once")} icon={Download}>
      <p className="hint">{t("How many devices of this group may download app packages from the server at the same time. The others wait their turn and say so. Apps someone asks for, critical apps, Windows updates and downloads from a branch site never wait. 0 means no limit, empty means the server's setting.")}</p>
      {err && <Note tone="bad">{err}</Note>}
      {data && (
        <span className="row">
          <input className="narrow" inputMode="numeric" value={typed} onChange={(e) => setTyped(e.target.value)} placeholder={String(data.default_downloads_at_once)} aria-label={t("Downloads at once")} />
          <button disabled={n === undefined || n === data.downloads_at_once} onClick={save}>
            {t("Save")}
          </button>
        </span>
      )}
      <Msg msg={msg} />
    </Section>
  );
}
