// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Packages the server still has to read for their app icon (GET /api/v1/package-jobs): small ones take
// seconds, large ones wait until the server has little else to do. The list says why each waits and
// until when at most, and "Read now" doesn't wait for a quiet server.

import { useEffect, useRef, useState } from "react";
import { Hourglass, Play } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useServerPage, type Flash } from "./pages";
import { bytesLabel } from "./appUpdates";
import { Section, Status } from "./ui";
import { fmtDateTime, t } from "./i18n";

export interface WaitingPackage {
  /** The package's SHA-256. */
  package: string;
  filename?: string | null;
  size: number;
  state: string;
  queued_at: string;
  asked: boolean;
  /** Its icon was read before and is being refreshed. */
  refresh: boolean;
  large: boolean;
  /** When a large one is read at the latest. */
  latest_at?: string | null;
  apps: { id: string; name: string; platform: string; version?: string | null }[];
}

interface PackageJob {
  done: boolean;
  icon_sha256?: string | null;
  waiting?: WaitingPackage | null;
}

/** How often a list that isn't empty, or a package that was just uploaded, is asked for again. */
const AGAIN = 5000;

/** Why a package waits, in words. */
export function waitText(j: Pick<WaitingPackage, "state" | "large" | "asked">): string {
  switch (j.state) {
    case "reading":
      return t("Being read");
    case "busy":
      return j.asked ? t("Next in line") : t("Waits until the server is less busy");
    case "memory":
      return t("Waits until more memory is free");
    case "retry":
      return t("Couldn't be read, tried again soon");
    default:
      return t("Next in line");
  }
}

/** What to call it: the app and version it belongs to, else its file name. */
export function packageTitle(j: Pick<WaitingPackage, "apps" | "filename" | "package">): string {
  const a = j.apps[0];
  if (a) return a.version ? `${a.name} ${a.version}` : a.name;
  return j.filename ?? j.package.slice(0, 12);
}

/** The packages that wait, of every app or of one; nothing when none does. `onRead`: some were read. */
export function WaitingPackages({ app, can, onRead }: { app?: string; can: boolean; onRead: () => void }) {
  const [msg, setMsg] = useState<Flash>(null);
  const list = useServerPage<WaitingPackage>(`/package-jobs${app ? `?app=${app}` : ""}`, "packageJobs");
  const total = list.data?.total;
  const before = useRef(0);
  useEffect(() => {
    if (total === undefined) return;
    if (total < before.current) onRead();
    before.current = total;
    if (!total) return;
    const id = setInterval(list.reload, AGAIN);
    return () => clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [total, app]);
  if (!total) return null;
  const run = async (j: WaitingPackage) => {
    try {
      await api.post(`/package-jobs/${j.package}/run`, {});
      setMsg(t("{name} is read next.", { name: packageTitle(j) }));
      list.reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section title={<>{t("Packages waiting to be read")} <span className="muted">({total})</span></>} icon={Hourglass} fold={{ id: "packages-waiting", closed: true, summary: t("Read in the background") }}>
      <p className="hint">{t("MyDM reads the app's icon from each package in the background. Large packages wait until the server has little else to do. The apps work as usual meanwhile.")}</p>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>{t("Package")}</th>
              <th>{t("Size")}</th>
              <th>{t("State")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.rows?.map((j) => (
              <tr key={j.package}>
                <td title={j.filename ?? j.package}>{packageTitle(j)}</td>
                <td>{bytesLabel(j.size)}</td>
                <td>
                  <Status value={j.state} label={waitText(j)} />
                  {j.latest_at && !j.asked && j.state !== "reading" && <div className="muted small-text">{t("At the latest {time}", { time: fmtDateTime(j.latest_at) })}</div>}
                </td>
                <td>
                  {can && j.state !== "reading" && !j.asked && (
                    <button onClick={() => run(j)} title={t("Read it without waiting for the server to be less busy")}>
                      <Play size={16} aria-hidden="true" /> {t("Read now")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {list.pager}
      <Msg msg={msg} />
    </Section>
  );
}

/** What the server found in a package that was just uploaded, asked for until it was read. */
export function usePackageJob(sha: string | null | undefined): PackageJob | null {
  const [job, setJob] = useState<PackageJob | null>(null);
  useEffect(() => {
    setJob(null);
    if (!sha) return;
    let timer: ReturnType<typeof setTimeout>;
    let live = true;
    const ask = () =>
      api
        .get<PackageJob>(`/package-jobs/${sha}`)
        .then((j) => {
          if (!live) return;
          setJob(j);
          if (!j.done) timer = setTimeout(ask, j.waiting?.large ? 4 * AGAIN : 1000);
        })
        // Without an icon everything works as before.
        .catch(() => undefined);
    void ask();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [sha]);
  return job;
}
