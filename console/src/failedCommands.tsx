// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Failed commands (#/failed-commands): the commands devices in the caller's groups ran or refused
// within `devices.failed_commands_days` that failed, newest first, from
// GET /api/v1/commands/failed: the same items the home page counts under "Needs attention".
import { CircleCheck, SquareTerminal } from "lucide-react";
import { useLoad } from "./pages";
import { InnerLink, PlatformIcon, platformLabel, Empty, Note, Section, Status } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";
import { Pager } from "./pager";
import { useKeptOffset, useLastPage } from "./place";

export interface FailedCommand {
  id: string;
  device_id: string;
  hostname?: string | null;
  platform: string;
  type: string;
  status: string;
  result_detail?: string | null;
  issued_at: string;
  result_at?: string | null;
  created_by: string;
}

interface Answer {
  days: number;
  items: FailedCommand[];
  total: number;
}

const PAGE = 50;

export function FailedCommandsPage() {
  const [offset, setOffset] = useKeptOffset("failedCommands", PAGE);
  const [d, err] = useLoad<Answer>(`/commands/failed?limit=${PAGE}&offset=${offset}`, [offset]);
  useLastPage(d?.total, offset, PAGE, setOffset);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!d) return <p className="muted">{t("Loading…")}</p>;
  return (
    <Section title={tn(d.days, "Commands that failed in the last {n} day", "Commands that failed in the last {n} days")} icon={SquareTerminal}>
      <p className="hint">{t("Commands a device ran and that failed, or that it refused. Commands an older agent doesn't know are unsupported, not failed, and aren't listed. Change the time under Settings → Enrollment and devices.")}</p>
      {d.total === 0 ? (
        <Empty icon={CircleCheck}>{t("No command failed in this time.")}</Empty>
      ) : (
        <>
          <table>
            <thead>
              <tr>
                <th>{t("Device")}</th>
                <th>{t("Command")}</th>
                <th>{t("Result")}</th>
                <th>{t("When")}</th>
                <th>{t("Sent by")}</th>
              </tr>
            </thead>
            <tbody>
              {d.items.map((c) => (
                <tr key={c.id}>
                  <td>
                    <InnerLink href={`#/device/${c.device_id}`}>
                      <PlatformIcon platform={c.platform} /> {c.hostname ?? platformLabel(c.platform)}
                    </InnerLink>
                  </td>
                  <td className="mono">{c.type}</td>
                  <td>
                    <Status value={c.status} />
                    {c.result_detail && <div className="muted small-text">{c.result_detail}</div>}
                  </td>
                  <td>{fmtDateTime(c.result_at ?? c.issued_at)}</td>
                  <td>{c.created_by}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pager offset={offset} limit={PAGE} total={d.total} onOffset={setOffset} />
        </>
      )}
    </Section>
  );
}
