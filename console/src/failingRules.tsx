// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Compliance → Failing rules (docs/design/compliance-configuration.md, "Failing-rule report"): the rules
// failing on the most devices across the fleet, filtered by profile, device group and platform
// (GET /api/v1/compliance/failing-rules), the devices behind a rule with what each found
// (GET /api/v1/compliance/failing-rules/devices), and an export for review. Devices that report no
// compliance results are shown as "not reporting", never as failing.
import { type ReactNode, useState } from "react";
import { Download, ListX, ShieldQuestion } from "lucide-react";
import { api, type Group } from "./api";
import { fail, type Flash, Msg, useLoad } from "./pages";
import { Empty, Note, ObjLink, PlatformIcon, platformLabel, Section } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";
import { Paged } from "./readable";
import { saveSheets, type Sheet } from "./sheet";
import { useKeptFilters } from "./place";

export interface FailingRule {
  rule_id: string;
  devices: number;
  profile_id: string;
  title?: string | null;
  reporting: number;
}

export interface FailingRules {
  items: FailingRule[];
  not_reporting: { platform: string; devices: number }[];
}

export interface FailingDevice {
  device_id: string;
  hostname?: string | null;
  platform: string;
  group_id?: string | null;
  group_name?: string | null;
  profile_id: string;
  profile_version: number;
  actual?: string | null;
  detail?: string | null;
  checked_at: string;
}

export interface Filters {
  profile: string;
  group: string;
  platform: string;
}

const PLATFORMS = ["windows", "linux", "freebsd", "android"];

/** Rules the page shows, rules an export holds, and devices shown or exported per rule. */
export const RULE_LIMIT = 500;
export const EXPORT_RULE_LIMIT = 1000;
export const DEVICE_LIMIT = 1000;

/** What a list cut at a limit leaves out, in words; null when nothing is left out. */
export function rulesCut(shown: number, limit: number): string | null {
  return shown >= limit ? t("Only the first {n} rules are listed. Narrow the filters to see the rest.", { n: limit }) : null;
}

export function devicesCut(shown: number, rule: FailingRule): string | null {
  return shown < rule.devices ? t("Only {shown} of {n} devices are listed.", { shown, n: rule.devices }) : null;
}

/** The query string for the filters: only what is set. */
export function filterQuery(f: Filters, extra: Record<string, string> = {}): string {
  const q = new URLSearchParams();
  if (f.profile) q.set("profile_id", f.profile);
  if (f.group) q.set("group_id", f.group);
  if (f.platform) q.set("platform", f.platform);
  for (const [k, v] of Object.entries(extra)) q.set(k, v);
  const s = q.toString();
  return s ? `?${s}` : "";
}

/** Share of the reporting devices that fail a rule, in whole percent. */
export function failingShare(r: FailingRule): number {
  return r.reporting ? Math.round((100 * r.devices) / r.reporting) : 0;
}

/** The report as a sheet: one row per rule, then the devices that report nothing. */
export function failingSheet(r: FailingRules, groupName: (id: string) => string, f: Filters): Sheet {
  const scope = [f.profile || t("All profiles"), f.group ? groupName(f.group) : t("All groups"), f.platform ? platformLabel(f.platform) : t("All platforms")].join(" · ");
  const rows: Sheet["rows"] = r.items.map((x) => [x.profile_id, x.rule_id, x.title ?? "", x.devices, x.reporting, failingShare(x)]);
  for (const n of r.not_reporting) rows.push([t("Not reporting"), platformLabel(n.platform), "", null, n.devices, null]);
  rows.push([t("Scope"), scope, "", null, null, null]);
  const cut = rulesCut(r.items.length, EXPORT_RULE_LIMIT);
  if (cut) rows.push([t("Note"), cut, "", null, null, null]);
  return {
    name: t("Failing rules").slice(0, 31),
    header: [t("Profile"), t("Rule"), t("Title"), t("Devices failing"), t("Devices reporting"), t("% failing")],
    rows,
  };
}

/** The devices behind one rule as a sheet. */
export function devicesSheet(rule: FailingRule, items: FailingDevice[]): Sheet {
  const rows: Sheet["rows"] = items.map((d) => [d.hostname ?? d.device_id, platformLabel(d.platform), d.group_name ?? "", d.profile_id, d.profile_version, d.actual ?? "", d.detail ?? "", d.checked_at]);
  const cut = devicesCut(items.length, rule);
  if (cut) rows.push([t("Note"), cut, "", "", null, "", "", ""]);
  return {
    name: rule.rule_id.slice(0, 31),
    header: [t("Device"), t("Platform"), t("Group"), t("Profile"), t("Version"), t("Found"), t("Detail"), t("Last test")],
    rows,
  };
}

function RuleDevices({ rule, filters, go }: { rule: FailingRule; filters: Filters; go: (to: string) => void }) {
  const [r, err] = useLoad<{ items: FailingDevice[] }>(`/compliance/failing-rules/devices${filterQuery({ ...filters, profile: rule.profile_id }, { rule_id: rule.rule_id, limit: String(DEVICE_LIMIT) })}`, [rule.rule_id, rule.profile_id]);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!r) return <p className="muted">{t("Loading…")}</p>;
  const cut = devicesCut(r.items.length, rule);
  return (
    <>
      {cut && <Note>{cut}</Note>}
      <div className="buttons">
        <button className="secondary" onClick={() => saveSheets(`failing-${rule.rule_id}`, [devicesSheet(rule, r.items)], "xlsx")}>
          <Download size={14} aria-hidden="true" /> {t("Export devices")}
        </button>
      </div>
      <Paged rows={r.items} list="failingRuleDevices">
        {(page) => (
          <table>
            <thead>
              <tr>
                <th>{t("Device")}</th>
                <th>{t("Group")}</th>
                <th>{t("Found")}</th>
                <th>{t("Last test")}</th>
              </tr>
            </thead>
            <tbody>
              {page.map((d) => (
                <tr key={d.device_id} className="click" onClick={() => go(`device/${d.device_id}`)}>
                  <td>
                    <PlatformIcon platform={d.platform} />{" "}
                    <ObjLink kind="device" id={d.device_id}>
                      {d.hostname ?? d.device_id}
                    </ObjLink>
                  </td>
                  <td>
                    <ObjLink kind="group" id={d.group_id}>
                      {d.group_name ?? "—"}
                    </ObjLink>
                  </td>
                  <td className="mono" style={{ overflowWrap: "anywhere" }}>
                    {d.actual ?? "—"}
                    {d.detail && <div className="muted">{d.detail}</div>}
                  </td>
                  <td>{fmtDateTime(d.checked_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Paged>
    </>
  );
}

export function FailingRulesReport({ go }: { go: (to: string) => void }) {
  const [f, setF] = useKeptFilters<Filters & Record<string, string>>("failingRules", { profile: "", group: "", platform: "" });
  const [open, setOpen] = useState<string | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [groups] = useLoad<Group[]>("/device-groups");
  const [profiles] = useLoad<{ profiles: { profile_id: string }[] }>("/compliance/summary");
  const [r, err] = useLoad<FailingRules>(`/compliance/failing-rules${filterQuery(f, { limit: String(RULE_LIMIT) })}`, [f.profile, f.group, f.platform]);
  const groupName = (id: string) => groups?.find((g) => g.id === id)?.name ?? id;
  const profileIds = [...new Set((profiles?.profiles ?? []).map((p) => p.profile_id))].sort();
  const set = (k: keyof Filters) => (e: { target: { value: string } }) => {
    setOpen(null);
    setF({ ...f, [k]: e.target.value });
  };
  const exportAll = async () => {
    try {
      const all = await api.get<FailingRules>(`/compliance/failing-rules${filterQuery(f, { limit: String(EXPORT_RULE_LIMIT) })}`);
      saveSheets("failing-rules", [failingSheet(all, groupName, f)], "xlsx");
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const notReporting = r?.not_reporting.reduce((n, x) => n + x.devices, 0) ?? 0;
  return (
    <Section
      title={t("Failing rules")}
      icon={ListX}
      actions={
        <button className="secondary" disabled={!r?.items.length} onClick={() => void exportAll()}>
          <Download size={14} aria-hidden="true" /> {t("Export")}
        </button>
      }
    >
      <Msg msg={msg} />
      <div className="buttons">
        <select aria-label={t("Profile")} value={f.profile} onChange={set("profile")}>
          <option value="">{t("All profiles")}</option>
          {profileIds.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>
        <select aria-label={t("Group")} value={f.group} onChange={set("group")}>
          <option value="">{t("All groups")}</option>
          {(groups ?? []).map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
        <select aria-label={t("Platform")} value={f.platform} onChange={set("platform")}>
          <option value="">{t("All platforms")}</option>
          {PLATFORMS.map((p) => (
            <option key={p} value={p}>
              {platformLabel(p)}
            </option>
          ))}
        </select>
      </div>
      {notReporting > 0 && (
        <Note>
          <ShieldQuestion size={14} aria-hidden="true" />{" "}
          {tn(notReporting, "{n} device reports no compliance results. It is not counted as failing.", "{n} devices report no compliance results. They are not counted as failing.")}{" "}
          {r?.not_reporting.map((n) => `${platformLabel(n.platform)}: ${n.devices}`).join(", ")}
        </Note>
      )}
      {err && <Note tone="bad">{err}</Note>}
      {r && rulesCut(r.items.length, RULE_LIMIT) && <Note>{rulesCut(r.items.length, RULE_LIMIT)}</Note>}
      {!r ? (
        !err && <p className="muted">{t("Loading…")}</p>
      ) : r.items.length === 0 ? (
        <Empty icon={ListX}>{t("No rule fails on any device.")}</Empty>
      ) : (
        <Paged rows={r.items} list="failingRules">
          {(page) => (
            <table>
              <thead>
                <tr>
                  <th>{t("Rule")}</th>
                  <th>{t("Profile")}</th>
                  <th>{t("Devices failing")}</th>
                  <th>{t("% failing")}</th>
                </tr>
              </thead>
              <tbody>
                {page.map((x) => {
                  const key = `${x.profile_id}/${x.rule_id}`;
                  return (
                    <FragmentRow key={key} open={open === key} onToggle={() => setOpen(open === key ? null : key)} rule={x}>
                      <RuleDevices rule={x} filters={f} go={go} />
                    </FragmentRow>
                  );
                })}
              </tbody>
            </table>
          )}
        </Paged>
      )}
    </Section>
  );
}

function FragmentRow({ rule, open, onToggle, children }: { rule: FailingRule; open: boolean; onToggle: () => void; children: ReactNode }) {
  return (
    <>
      <tr className="click" onClick={onToggle} aria-expanded={open}>
        <td>
          <span className="mono">{rule.rule_id}</span>
          {rule.title && <div className="muted">{rule.title}</div>}
        </td>
        <td className="mono">{rule.profile_id}</td>
        <td>{rule.devices}</td>
        <td>{t("{share} % of {n}", { share: failingShare(rule), n: rule.reporting })}</td>
      </tr>
      {open && (
        <tr>
          <td colSpan={4}>{children}</td>
        </tr>
      )}
    </>
  );
}
