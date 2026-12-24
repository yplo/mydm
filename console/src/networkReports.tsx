// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The device page's Connection section: what the network troubleshooter found and relaxed when
// the device lost MyDM (docs/design/network-troubleshooter.md). Read-only; the reports come from
// GET /api/v1/devices/{id}/network-reports.
import { Wifi } from "lucide-react";
import { useLoad } from "./pages";
import { Empty, Note, Section } from "./ui";
import { fmtDateTime, t } from "./i18n";

type CheckResult = { check: string; outcome: string; detail: string; millis?: number };
type StepResult = { step: string; ran: boolean; reached: boolean; settings?: string[]; detail?: string | null };
export type NetworkReport = {
  started_at: string;
  received_at: string;
  trigger: string;
  recovered_by?: string | null;
  relaxed: boolean;
  report: { checks: CheckResult[]; steps?: StepResult[] };
};

/** A troubleshooter step in words (the wire names of `mdm_core::netcheck::Step`). */
export function stepText(step: string): string {
  switch (step) {
    case "reapply":
      return t("Applied the policy again");
    case "clock":
      return t("Corrected the clock");
    case "proxy":
      return t("Left out MyDM's proxy settings");
    case "name_resolution":
      return t("Left out MyDM's name resolution settings");
    case "routes_vpn":
      return t("Left out MyDM's network and VPN settings");
    case "firewall":
      return t("Left out MyDM's firewall settings");
    case "network_hardening":
      return t("Left out MyDM's network hardening");
    default:
      return t("Unknown step");
  }
}

function triggerText(trigger: string): string {
  switch (trigger) {
    case "automatic":
      return t("By itself, after losing MyDM");
    case "person":
      return t("Started by the person at the device");
    case "command":
      return t("Started from the console");
    case "offline_code":
      return t("Started with an offline code");
    default:
      return trigger;
  }
}

function outcomeClass(o: string): string {
  return o === "ok" ? "tag ok" : o === "failed" ? "tag bad" : "tag";
}

export function NetworkReports({ deviceId }: { deviceId: string }) {
  const [data, err] = useLoad<{ items: NetworkReport[] }>(`/devices/${deviceId}/network-reports`);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!data) return null;
  return (
    <Section title={t("Connection")} icon={Wifi}>
      <Note>
        {t(
          "When the device can't reach MyDM, its agent checks the network and, where the policy allows, leaves out MyDM's own network settings one area at a time until MyDM answers again. What it left out comes back once MyDM answers, or after the time the policy allows.",
        )}
      </Note>
      {data.items.length === 0 ? (
        <Empty icon={Wifi}>{t("The troubleshooter has not run on this device.")}</Empty>
      ) : (
        data.items.map((r) => (
          <details key={r.started_at} className="card">
            <summary>
              {fmtDateTime(r.started_at)} · {triggerText(r.trigger)} ·{" "}
              {r.recovered_by ? t("MyDM answered after: {step}", { step: stepText(r.recovered_by) }) : t("MyDM did not answer")}
              {r.relaxed && <span className="tag">{t("Settings left out for a while")}</span>}
            </summary>
            <table>
              <thead>
                <tr>
                  <th>{t("Check")}</th>
                  <th>{t("Result")}</th>
                  <th>{t("Details")}</th>
                </tr>
              </thead>
              <tbody>
                {r.report.checks.map((c) => (
                  <tr key={c.check}>
                    <td>
                      <code>{c.check}</code>
                    </td>
                    <td>
                      <span className={outcomeClass(c.outcome)}>{c.outcome}</span>
                    </td>
                    <td>{c.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {(r.report.steps ?? []).length > 0 && (
              <ol>
                {(r.report.steps ?? []).map((s, i) => (
                  <li key={i}>
                    {stepText(s.step)}: {!s.ran ? t("not allowed") : s.reached ? t("MyDM answered") : t("still no answer")}
                    {(s.settings ?? []).length > 0 && <div className="muted small-text">{(s.settings ?? []).join(", ")}</div>}
                    {s.detail && <div className="muted small-text">{s.detail}</div>}
                  </li>
                ))}
              </ol>
            )}
          </details>
        ))
      )}
    </Section>
  );
}
