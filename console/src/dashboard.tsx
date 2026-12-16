// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The console's home page (docs/design/console-look-and-feel-icons-and-layout.md, "Dashboard home";
// docs/design/compliance-configuration.md, "Fleet dashboard"), from one read-only call
// (GET /api/v1/dashboard): devices by platform and by compliance, devices not seen for a while, and
// compliance profile rates by profile, platform and group. Devices that send no compliance report
// are "not reporting", never failing. Callers without `device.view` see the page without its tiles.
import { CircleSlash, Clock, LayoutDashboard, MonitorSmartphone, ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import { useLoad } from "./pages";
import { Note, PlatformIcon, platformLabel, Section, Stat, Status } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";
import { rate } from "./compliance";

export interface Count {
  key: string;
  devices: number;
}

export interface ProfileRate {
  profile_id: string;
  platform: string;
  devices: number;
  compliant: number;
  non_compliant: number;
  unknown: number;
  average_score?: number | null;
  last_checked_at?: string | null;
}

export interface GroupRate {
  group_id?: string | null;
  group_name?: string | null;
  results: number;
  compliant: number;
  non_compliant: number;
  unknown: number;
  last_checked_at?: string | null;
}

export interface Dashboard {
  not_seen_days: number;
  devices: { total: number; by_platform: Count[]; by_compliance: Count[]; not_seen: number; never_seen: number };
  compliance: { by_profile: ProfileRate[]; by_group: GroupRate[]; not_reporting: { platform: string; devices: number }[] };
}

/** How many devices are in one compliance state of their last policy report. */
export function inState(d: Dashboard, key: string): number {
  return d.devices.by_compliance.find((c) => c.key === key)?.devices ?? 0;
}

/** A compliance state in words; `not_reporting` is never a failure. */
export function stateLabel(key: string): string {
  if (key === "compliant") return t("Compliant");
  if (key === "non_compliant") return t("Not compliant");
  if (key === "not_reporting") return t("Not reporting");
  if (key === "pending") return t("Pending");
  return key;
}

export function DashboardPage({ canView, go }: { canView: boolean; go: (to: string) => void }) {
  const [d, err] = useLoad<Dashboard>(canView ? "/dashboard" : null);
  if (!canView) return <Note>{t("Your role can't see devices, so there is nothing to show here. Use the navigation to open the pages you can use.")}</Note>;
  if (err) return <Note tone="bad">{err}</Note>;
  if (!d) return <p className="muted">{t("Loading…")}</p>;
  const notReportingProfiles = d.compliance.not_reporting.reduce((n, x) => n + x.devices, 0);
  return (
    <>
      <div className="stats">
        <Stat icon={MonitorSmartphone} label={t("Devices")} value={d.devices.total} />
        <Stat icon={ShieldCheck} label={t("Compliant")} value={inState(d, "compliant")} tone="ok" />
        <Stat icon={ShieldAlert} label={t("Not compliant")} value={inState(d, "non_compliant")} tone={inState(d, "non_compliant") ? "bad" : "ok"} />
        <Stat icon={ShieldQuestion} label={t("Not reporting")} value={inState(d, "not_reporting")} />
        <Stat
          icon={Clock}
          label={tn(d.not_seen_days, "Not seen for {n} day", "Not seen for {n} days")}
          value={d.devices.not_seen}
          tone={d.devices.not_seen ? "warn" : undefined}
        />
        <Stat icon={CircleSlash} label={t("Never seen")} value={d.devices.never_seen} />
      </div>
      <Section title={t("Devices")} icon={LayoutDashboard}>
        <div className="dashboard-columns">
          <table>
            <thead>
              <tr>
                <th>{t("Platform")}</th>
                <th>{t("Devices")}</th>
              </tr>
            </thead>
            <tbody>
              {d.devices.by_platform.map((p) => (
                <tr key={p.key}>
                  <td>
                    <PlatformIcon platform={p.key} /> {platformLabel(p.key)}
                  </td>
                  <td>{p.devices}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <table>
            <thead>
              <tr>
                <th>{t("Last policy report")}</th>
                <th>{t("Devices")}</th>
              </tr>
            </thead>
            <tbody>
              {d.devices.by_compliance.map((c) => (
                <tr key={c.key}>
                  <td>{c.key === "not_reporting" ? stateLabel(c.key) : <Status value={c.key} label={stateLabel(c.key)} />}</td>
                  <td>{c.devices}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {inState(d, "not_reporting") > 0 && (
          <p className="hint">{t("Not reporting: the device hasn't sent a policy report yet, or its agent doesn't send one. Such devices are never counted as not compliant.")}</p>
        )}
      </Section>
      <Section title={t("Compliance profiles")} icon={ShieldCheck} actions={<button className="secondary" onClick={() => go("compliance")}>{t("Open Compliance")}</button>}>
        {d.compliance.by_profile.length === 0 ? (
          <p className="muted">{t("No device reports compliance profile results yet.")}</p>
        ) : (
          <>
            <table>
              <thead>
                <tr>
                  <th>{t("Profile")}</th>
                  <th>{t("Platform")}</th>
                  <th>{t("Compliant")}</th>
                  <th>{t("Last test")}</th>
                </tr>
              </thead>
              <tbody>
                {d.compliance.by_profile.map((p) => (
                  <tr key={`${p.profile_id}/${p.platform}`}>
                    <td className="mono">{p.profile_id}</td>
                    <td>
                      <PlatformIcon platform={p.platform} /> {platformLabel(p.platform)}
                    </td>
                    <td>{rate(p.compliant, p.devices)}</td>
                    <td>{p.last_checked_at ? fmtDateTime(p.last_checked_at) : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <table>
              <thead>
                <tr>
                  <th>{t("Group")}</th>
                  <th>{t("Compliant")}</th>
                  <th>{t("Not compliant")}</th>
                </tr>
              </thead>
              <tbody>
                {d.compliance.by_group.map((g) => (
                  <tr key={g.group_id ?? "none"}>
                    <td>{g.group_id ? <a href={`#/groups/${g.group_id}`}>{g.group_name ?? g.group_id}</a> : t("No group")}</td>
                    <td>{rate(g.compliant, g.results)}</td>
                    <td>{g.non_compliant}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
        {notReportingProfiles > 0 && (
          <p className="hint">
            {tn(notReportingProfiles, "{n} Windows, Linux or FreeBSD device reports no compliance profile result and is not counted above.", "{n} Windows, Linux or FreeBSD devices report no compliance profile result and are not counted above.")}{" "}
            {d.compliance.not_reporting.map((n) => `${platformLabel(n.platform)}: ${n.devices}`).join(", ")}
          </p>
        )}
      </Section>
    </>
  );
}
