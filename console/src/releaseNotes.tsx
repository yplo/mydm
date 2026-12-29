// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What each version of a tracked app changed (docs/design/app-lifecycle-and-internal-app-store.md,
// "Release notes"). Asked for only when a person wants it: staging then reads it from the feed.
import { useEffect, useState, type ReactNode } from "react";
import { ExternalLink, History } from "lucide-react";
import { api } from "./api";
import { nextLook } from "./feedSearch";
import { fmtDate, t } from "./i18n";
import { Note, Section, Status } from "./ui";

export interface Release {
  version: string;
  published_at?: string | null;
  notes?: string | null;
  url?: string | null;
}

interface Answer {
  id: string;
  status: "pending" | "done" | "failed";
  results?: { releases?: Release[]; project_url?: string | null } | null;
  error?: string | null;
}

/** Text with its web addresses as links; everything else shows as written. */
export function linked(text: string): ReactNode[] {
  return text.split(/(https?:\/\/[^\s<>"'`)\]]*[^\s<>"'`)\].,;:!?])/).map((part, i) =>
    i % 2 ? (
      <a key={i} href={part} target="_blank" rel="noreferrer">
        {part}
      </a>
    ) : (
      part
    ),
  );
}

/** Whether the feed said anything about these versions. */
export const told = (list: Release[]) => list.some((r) => r.notes || r.url);

export function ReleaseNotes({ source, feed, statusOf }: { source: string; feed: string; statusOf: (version: string) => string | undefined }) {
  const [asked, setAsked] = useState(false);
  const [answer, setAnswer] = useState<Answer | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    if (!asked) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const failed = (e: Error) => live && (setErr(e.message), setAsked(false));
    const take = (a: Answer, looks: number) => {
      if (!live) return;
      setAnswer(a);
      if (a.status === "pending") timer = setTimeout(() => void api.get<Answer>(`/installed-apps/lookups/${a.id}`).then((x) => take(x, looks + 1), failed), nextLook(looks));
      else if (a.status === "failed") failed(new Error(a.error ?? t("Failed")));
    };
    setErr(null);
    void api.post<Answer>(`/app-updates/sources/${source}/releases`, {}).then((a) => take(a, 0), failed);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [asked, source]);
  const done = answer?.status === "done";
  const list = (done && answer.results?.releases) || [];
  const home = done ? answer.results?.project_url : null;
  return (
    <Section title={t("Release notes")} icon={History} fold={{ id: "app-releases", closed: true, summary: t("What each version changed") }}>
      {err && <Note tone="bad">{err}</Note>}
      {!asked && (
        <button onClick={() => setAsked(true)}>
          <History size={16} aria-hidden="true" /> {err ? t("Try again") : t("Show release notes")}
        </button>
      )}
      {asked && !done && <p className="muted">{t("Asking {feed}…", { feed })}</p>}
      {done && !told(list) && <Note>{t("{feed} gives no release notes for this app.", { feed })}</Note>}
      {home && (
        <p>
          <ExternalLink size={14} aria-hidden="true" />{" "}
          <a href={home} target="_blank" rel="noreferrer">
            {t("The app's website")}
          </a>
        </p>
      )}
      {list.map((r, i) => (
        <details key={r.version} className="release" open={i === 0}>
          <summary>
            <strong>{r.version}</strong>
            {r.published_at && <span className="muted">{fmtDate(r.published_at)}</span>}
            {statusOf(r.version) === "approved" && <Status value="approved" />}
          </summary>
          {r.notes && <div className="release-text">{linked(r.notes)}</div>}
          {r.url && (
            <p>
              <ExternalLink size={14} aria-hidden="true" />{" "}
              <a href={r.url} target="_blank" rel="noreferrer">
                {t("Release notes on the web")}
              </a>
            </p>
          )}
          {!r.notes && !r.url && <p className="muted">{t("No release notes for this version.")}</p>}
        </details>
      ))}
    </Section>
  );
}
