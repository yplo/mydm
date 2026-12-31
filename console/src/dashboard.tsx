// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The console's home page (docs/design/console-look-and-feel-icons-and-layout.md, "Dashboard home";
// docs/design/compliance-configuration.md, "Fleet dashboard"), from one read-only call
// (GET /api/v1/dashboard): devices by platform and by compliance, devices not seen for a while, and
// compliance profile rates by profile, platform and group. Devices that send no compliance report
// are "not reporting", never failing. Callers without `device.view` see the page without its tiles.
// "Needs attention" shows certificates and signing keys ending, approvals waiting and recently
// failed commands, each only when the answer carries it (the caller may see that page) and it has
// something to review, each tile a link to the page with the same items. Device tiles at 0 are
// hidden too, except the total (owner, 20 Dec 2026). The device tiles and rows link to the device list filtered
// to the devices they count (deviceFilters.ts; the server filters with the same SQL), and profile rows
// to that profile on the Compliance page.
import type { LucideIcon } from "lucide-react";
import { AlarmClock, AppWindow, ArrowLeftRight, BadgeCheck, CircleAlert, CircleCheck, CircleSlash, Clock, FileCog, KeyRound, LayoutDashboard, MonitorSmartphone, RotateCcw, ScrollText, Send, ShieldAlert, ShieldBan, ShieldCheck, ShieldQuestion, SquareTerminal, UserCog } from "lucide-react";
import { useLoad } from "./pages";
import { Empty, InnerLink, PlatformIcon, platformLabel, LinkRow, LinkStat, Note, Section, Status } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";
import { profileHref, rate } from "./compliance";
import { clockLabel, devicesHref, stateLabel } from "./deviceFilters";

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

/** The parts of certificate health (`GET /pki/health`) the home page counts. */
export interface CertHealthPart {
  authorities: { warn: boolean }[];
  keys?: { warn: boolean }[];
  /** Keys from the server's environment; absent on an older server. */
  environment_keys?: { warn: boolean }[];
  issued: { kind: string; ending_soon: number; ended: number }[];
  /** The server's own certificates. */
  server_certs?: { warn: boolean }[];
}

export interface Waiting {
  kind: string;
  waiting: number;
  oldest_at?: string | null;
}

export interface FailedCommands {
  days: number;
  commands: number;
  by_type: { type: string; commands: number; devices: number }[];
}

export interface Dashboard {
  not_seen_days: number;
  devices: { total: number; by_platform: Count[]; by_compliance: Count[]; not_seen: number; never_seen: number };
  compliance: { by_profile: ProfileRate[]; by_group: GroupRate[]; not_reporting: { platform: string; devices: number }[] };
  /** Only for callers with `key.view`. */
  certificates?: CertHealthPart;
  /** Only the kinds the caller may see; absent when none. */
  approvals?: Waiting[];
  failed_commands?: FailedCommands;
  /** Windows, Linux and FreeBSD clocks (`?clock=`); absent from servers before 30 Dec 2026. */
  clocks?: { off_secs: number; off: number; right: number; not_reported: number };
  /** Since when the audit log doesn't reach the log server, once that has lasted an hour. */
  log_forwarding_failing_since?: string;
}

/** Each approval kind: its words, icon and the page that lists the same requests. */
export const APPROVAL_PAGES: Record<string, { label: () => string; icon: LucideIcon; href: string }> = {
  admin_access: { label: () => t("Admin rights requests"), icon: UserCog, href: "#/admin-rights" },
  credential_view: { label: () => t("Password views to approve"), icon: KeyRound, href: "#/credential-requests" },
  store: { label: () => t("App Store requests"), icon: AppWindow, href: "#/apps/requests" },
  app_control: { label: () => t("App control requests"), icon: ShieldBan, href: "#/apps/control/requests" },
  settings: { label: () => t("Settings changes to approve"), icon: FileCog, href: "#/settings" },
  keys: { label: () => t("Key operations to approve"), icon: KeyRound, href: "#/settings/signing-keys" },
  script: { label: () => t("Script versions to approve"), icon: ScrollText, href: "#/scripts" },
  reconnect: { label: () => t("Devices asking to come back"), icon: RotateCcw, href: "#/devices?reconnect=waiting" },
  replacement: { label: () => t("Replacements to approve"), icon: ArrowLeftRight, href: "#/devices?replacement=waiting" },
  roles: { label: () => t("Changes of roles and accounts to approve"), icon: ShieldCheck, href: "#/settings/roles" },
};

/** CAs, signing keys, keys of the server's environment and the server's own certificates that need somebody, and issued certificates ending soon or ended. */
export function certCounts(c: CertHealthPart): { cas: number; keys: number; environment: number; server: number; issued: number } {
  return {
    cas: c.authorities.filter((a) => a.warn).length,
    keys: (c.keys ?? []).filter((k) => k.warn).length,
    environment: (c.environment_keys ?? []).filter((k) => k.warn).length,
    server: (c.server_certs ?? []).filter((s) => s.warn).length,
    issued: c.issued.reduce((n, i) => n + i.ending_soon + i.ended, 0),
  };
}

/**
 * Certificates, keys, approvals and failed commands: only the parts the answer carries, and of
 * those only what has something to review. All of them at 0 shows the empty state; an answer
 * carrying none (the caller may see none of them) shows no section at all.
 */
export function Attention({ d }: { d: Dashboard }) {
  const certs = d.certificates ? certCounts(d.certificates) : null;
  const approvals = (d.approvals ?? []).filter((a) => APPROVAL_PAGES[a.kind]);
  const failed = d.failed_commands;
  const logs = d.log_forwarding_failing_since;
  if (!certs && approvals.length === 0 && !failed && !logs) return null;
  const waiting = approvals.filter((a) => a.waiting > 0);
  const nothing = !certs?.cas && !certs?.keys && !certs?.environment && !certs?.server && !certs?.issued && waiting.length === 0 && !failed?.commands && !logs;
  return (
    <Section title={t("Needs attention")} icon={CircleAlert}>
      {nothing ? (
        <Empty icon={CircleCheck}>{t("Nothing needs your attention.")}</Empty>
      ) : (
        <div className="stats">
          {!!certs?.cas && <LinkStat href="#/settings/cert-authorities" icon={BadgeCheck} label={t("Certificate authorities to replace")} value={certs.cas} tone="bad" />}
          {!!certs?.keys && <LinkStat href="#/settings/signing-keys" icon={KeyRound} label={t("Signing keys to replace")} value={certs.keys} tone="bad" />}
          {!!certs?.environment && <LinkStat href="#/settings/signing-keys" icon={KeyRound} label={t("Keys in the server's environment to replace")} value={certs.environment} tone="warn" />}
          {!!certs?.server && <LinkStat href="#/settings/cert-authorities" icon={BadgeCheck} label={t("Server certificates to look at")} value={certs.server} tone="bad" />}
          {!!certs?.issued && <LinkStat href="#/settings/cert-authorities" icon={BadgeCheck} label={t("Certificates ending or ended")} value={certs.issued} tone="warn" />}
          {waiting.map((a) => {
            const p = APPROVAL_PAGES[a.kind];
            return <LinkStat key={a.kind} href={p.href} icon={p.icon} label={p.label()} value={a.waiting} tone="warn" />;
          })}
          {!!failed?.commands && (
            <LinkStat
              href="#/failed-commands"
              icon={SquareTerminal}
              label={tn(failed.days, "Commands failed in the last {n} day", "Commands failed in the last {n} days")}
              value={failed.commands}
              tone="bad"
            />
          )}
          {logs && <LinkStat href="#/settings/syslog" icon={Send} label={t("The audit log doesn't reach the log server since")} value={fmtDateTime(logs)} tone="bad" />}
        </div>
      )}
    </Section>
  );
}

/** How many devices are in one compliance state of their last policy report. */
export function inState(d: Dashboard, key: string): number {
  return d.devices.by_compliance.find((c) => c.key === key)?.devices ?? 0;
}

export { stateLabel };

export function DashboardPage({ canView, go }: { canView: boolean; go: (to: string) => void }) {
  const [d, err] = useLoad<Dashboard>(canView ? "/dashboard" : null);
  if (!canView) return <Note>{t("Your role can't see devices, so there is nothing to show here. Use the navigation to open the pages you can use.")}</Note>;
  if (err) return <Note tone="bad">{err}</Note>;
  if (!d) return <p className="muted">{t("Loading…")}</p>;
  return <DashboardView d={d} go={go} />;
}

/** The home page for one answer, without the tiles that count nothing (dashboard.test.tsx renders it to check every link). */
export function DashboardView({ d, go }: { d: Dashboard; go: (to: string) => void }) {
  const notReportingProfiles = d.compliance.not_reporting.reduce((n, x) => n + x.devices, 0);
  return (
    <>
      <div className="stats">
        <LinkStat href={devicesHref({})} icon={MonitorSmartphone} label={t("Devices")} value={d.devices.total} />
        {inState(d, "compliant") > 0 && (
          <LinkStat href={devicesHref({ compliance: "compliant" })} icon={ShieldCheck} label={t("Compliant")} value={inState(d, "compliant")} tone="ok" />
        )}
        {inState(d, "non_compliant") > 0 && (
          <LinkStat href={devicesHref({ compliance: "non_compliant" })} icon={ShieldAlert} label={t("Not compliant")} value={inState(d, "non_compliant")} tone="bad" />
        )}
        {inState(d, "not_reporting") > 0 && (
          <LinkStat href={devicesHref({ compliance: "not_reporting" })} icon={ShieldQuestion} label={t("Not reporting")} value={inState(d, "not_reporting")} />
        )}
        {d.devices.not_seen > 0 && (
          <LinkStat
            href={devicesHref({ seen: "not_seen" })}
            icon={Clock}
            label={tn(d.not_seen_days, "Not seen for {n} day", "Not seen for {n} days")}
            value={d.devices.not_seen}
            tone="warn"
          />
        )}
        {d.devices.never_seen > 0 && <LinkStat href={devicesHref({ seen: "never" })} icon={CircleSlash} label={t("Never seen")} value={d.devices.never_seen} />}
        {!!d.clocks?.off && <LinkStat href={devicesHref({ clock: "off" })} icon={AlarmClock} label={clockLabel("off", d.clocks.off_secs)} value={d.clocks.off} tone="warn" />}
      </div>
      <Attention d={d} />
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
                <LinkRow
                  key={p.key}
                  href={devicesHref({ platform: p.key })}
                  label={`${platformLabel(p.key)}: ${tn(p.devices, "{n} device", "{n} devices")}`}
                  cells={[
                    <>
                      <PlatformIcon platform={p.key} /> {platformLabel(p.key)}
                    </>,
                    p.devices,
                  ]}
                />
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
                <LinkRow
                  key={c.key}
                  href={devicesHref({ compliance: c.key })}
                  label={`${stateLabel(c.key)}: ${tn(c.devices, "{n} device", "{n} devices")}`}
                  cells={[c.key === "not_reporting" ? stateLabel(c.key) : <Status value={c.key} label={stateLabel(c.key)} />, c.devices]}
                />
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
                  <LinkRow
                    key={`${p.profile_id}/${p.platform}`}
                    href={profileHref(p.profile_id, p.platform)}
                    label={`${p.profile_id}, ${platformLabel(p.platform)}: ${rate(p.compliant, p.devices)}`}
                    cells={[
                      <span className="mono">{p.profile_id}</span>,
                      <>
                        <PlatformIcon platform={p.platform} /> {platformLabel(p.platform)}
                      </>,
                      rate(p.compliant, p.devices),
                      p.last_checked_at ? fmtDateTime(p.last_checked_at) : "—",
                    ]}
                  />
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
                    <td>{g.group_id ? <InnerLink href={`#/groups/${g.group_id}`}>{g.group_name ?? g.group_id}</InnerLink> : t("No group")}</td>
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
