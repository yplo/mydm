// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Compliance profiles (PLAN.md, Compliance configuration; docs/contracts/v1.md §20): the fleet
// summary, rules failing most, XCCDF/OVAL import into a new policy, and one device's per-rule
// results. Devices whose agent can't test profiles are "not reporting", never "non-compliant"
// (owner rule: new features never break older agents).
import { Fragment, useEffect, useState, type ReactNode } from "react";
import { ClipboardCheck, FileUp, ListChecks, Play, ShieldAlert, ShieldCheck, ShieldQuestion, X } from "lucide-react";
import { devicesHref } from "./deviceFilters";
import { api, type Policy } from "./api";
import { fail, type Flash, Msg, useLoad } from "./pages";
import { Empty, InnerLink, LinkStat, Note, ObjLink, PlatformIcon, platformLabel, Section, Stat, Status } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";
import { Paged } from "./readable";
import { rulePlatforms } from "./settingPlatforms";
import { BaselineImport, Frameworks } from "./frameworks";
import { ServicesFleet } from "./services";
import { Evidence } from "./evidence";
import { ComplianceActions } from "./complianceActions";
import { FailingRulesReport } from "./failingRules";
import { ComplianceTrend } from "./complianceTrend";
import { withSidNames } from "./sids";

type Go = (route: string) => void;

export const SETTING_TYPE = "desktop.compliance_profile@1";

interface ProfileSummary {
  profile_id: string;
  platform: string;
  devices: number;
  compliant: number;
  non_compliant: number;
  /** Failing in audit mode (added 1 Jan 2027); missing from older servers. */
  test_only?: number;
  unknown: number;
  average_score?: number | null;
  last_checked_at?: string | null;
}

interface Summary {
  profiles: ProfileSummary[];
  not_reporting: { platform: string; devices: number }[];
}

interface DeviceResult {
  device_id: string;
  setting_id: string;
  profile_id: string;
  profile_version: number;
  state: string;
  score?: number | null;
  counts: Record<string, number>;
  checked_at: string;
  received_at: string;
  /** Added 17 Dec 2026; missing from older servers. */
  hostname?: string | null;
  platform?: string | null;
}

interface RuleRow {
  rule_id: string;
  outcome: string;
  actual?: string | null;
  detail?: string | null;
}

interface ManualReview {
  rule_id: string;
  title: string;
  reference?: string | null;
  reason: string;
}

interface Imported {
  profile: { id: string; name: string; version: number; rules: { platforms?: string[] }[]; benchmark?: { title?: string; version?: string; profile?: string } };
  manual_review: ManualReview[];
}

/** "8 of 10 (80 %)", or "—" when nothing was tested. */
export function rate(compliant: number, devices: number): string {
  if (!devices) return "—";
  return t("{n} of {total} ({percent} %)", { n: compliant, total: devices, percent: Math.floor((compliant * 100) / devices) });
}

/** Tone for a score: a profile at 100 is fine, 80 and up needs attention, below is bad. */
export function scoreTone(score?: number | null): "ok" | "warn" | "bad" | undefined {
  if (score === null || score === undefined) return undefined;
  return score >= 100 ? "ok" : score >= 80 ? "warn" : "bad";
}

/** A setting id for a new profile: lower case, letters, digits and dashes. */
export function settingId(profileId: string): string {
  const s = profileId
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  return s || "compliance";
}

function outcomeLabel(o: string): string | undefined {
  const labels: Record<string, string> = {
    pass: t("Pass"),
    fail: t("Fail"),
    error: t("Could not check"),
    not_applicable: t("Not applicable"),
    unsupported: t("Not supported by this agent"),
    exempt: t("Exception"),
    disabled: t("Turned off"),
  };
  return labels[o];
}

function when(at?: string | null) {
  return fmtDateTime(at);
}

function readFile(f: File | null): Promise<string | undefined> {
  return f ? f.text() : Promise.resolve(undefined);
}

/** Import XCCDF/OVAL, review what converted, then create a policy holding the profile (audit mode). */
function Import({ go }: { go: Go }) {
  const [xccdf, setXccdf] = useState<File | null>(null);
  const [oval, setOval] = useState<File | null>(null);
  const [xprofile, setXprofile] = useState("");
  const [result, setResult] = useState<Imported | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    setMsg(null);
    setResult(null);
    try {
      const body = { xccdf: await readFile(xccdf), oval: await readFile(oval), xccdf_profile: xprofile.trim() || undefined };
      setResult(await api.post<Imported>("/compliance/import", body));
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const create = async () => {
    if (!result) return;
    setBusy(true);
    setMsg(null);
    try {
      const p = await api.post<Policy>("/policies", { name: result.profile.name, description: t("Compliance profile imported from XCCDF/OVAL (audit mode).") });
      await api.post(`/policies/${p.id}/versions`, {
        settings: [{ type: SETTING_TYPE, id: settingId(result.profile.id), platforms: rulePlatforms(result.profile.rules), value: { mode: "audit", profile: result.profile } }],
      });
      go(`policy/${p.id}`);
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Section title={t("Import a benchmark")} icon={FileUp}>
      <p className="muted">
        {t(
          "XCCDF with its OVAL definitions, or one SCAP data stream: CIS content from your own SecureSuite membership, ComplianceAsCode, Microsoft baselines or STIGs. Rules whose checks convert become a profile; the rest are listed for manual review. Nothing reaches devices until you assign the new policy to a group.",
        )}
      </p>
      <label className="field">
        <span className="label">{t("XCCDF or data stream")}</span>
        <input type="file" accept=".xml" onChange={(e) => setXccdf(e.target.files?.[0] ?? null)} />
      </label>
      <label className="field">
        <span className="label">{t("OVAL definitions (optional)")}</span>
        <input type="file" accept=".xml" onChange={(e) => setOval(e.target.files?.[0] ?? null)} />
      </label>
      <label className="field">
        <span className="label">{t("XCCDF profile (optional)")}</span>
        <input value={xprofile} onChange={(e) => setXprofile(e.target.value)} placeholder={t("e.g. {example}", { example: "xccdf_org.cisecurity.benchmarks_profile_Level_1" })} />
      </label>
      <div className="row">
        <button className="primary" disabled={!xccdf || busy} onClick={run}>
          <FileUp size={16} aria-hidden="true" /> {t("Convert")}
        </button>
      </div>
      <Msg msg={msg} />
      {result && (
        <>
          <Note tone="ok">
            {result.profile.benchmark?.title ?? result.profile.name}
            {result.profile.benchmark?.version ? ` ${result.profile.benchmark.version}` : ""}
            {result.profile.benchmark?.profile ? ` (${result.profile.benchmark.profile})` : ""}:{" "}
            {tn(result.profile.rules.length, "{n} rule converted", "{n} rules converted")}, {tn(result.manual_review.length, "{n} for manual review", "{n} for manual review")}
          </Note>
          <div className="row">
            <button disabled={busy || !result.profile.rules.length} onClick={create}>
              <ClipboardCheck size={16} aria-hidden="true" /> {t("Create a policy with this profile")}
            </button>
          </div>
          {result.manual_review.length > 0 && (
            <table>
              <thead>
                <tr>
                  <th>{t("Rule")}</th>
                  <th>{t("Why it needs review")}</th>
                </tr>
              </thead>
              <tbody>
                {result.manual_review.map((m) => (
                  <tr key={m.rule_id}>
                    <td>
                      {m.reference && <span className="mono">{m.reference} </span>}
                      {m.title}
                    </td>
                    <td>{m.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </Section>
  );
}

function FailingRules({ profileId }: { profileId: string }) {
  const [r, err] = useLoad<{ items: { rule_id: string; devices: number }[] }>(`/compliance/failing-rules?profile_id=${encodeURIComponent(profileId)}`);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!r) return <p className="muted">{t("Loading…")}</p>;
  if (!r.items.length) return <p className="muted">{t("No rule fails on any device.")}</p>;
  return (
    <Paged rows={r.items} list="complianceItems1">
{(page) => (
<table>
      <thead>
        <tr>
          <th>{t("Rule failing")}</th>
          <th>{t("Devices")}</th>
        </tr>
      </thead>
      <tbody>
        {page.map((x) => (
          <tr key={x.rule_id}>
            <td className="mono">{x.rule_id}</td>
            <td>{x.devices}</td>
          </tr>
        ))}
      </tbody>
    </table>
)}
</Paged>
  );
}

/** Compliance, at `#/compliance/<part>` (navTree.ts lists the parts in the sidebar): profiles (rate per
 * profile and platform, rules failing most), by framework (with export for review), Windows and Linux services,
 * signed evidence reports, actions and import (Microsoft baselines, XCCDF/OVAL). */
export function CompliancePage({ part, args = [], query, go, can }: { part?: string; args?: string[]; query?: string; go: Go; can: (perm: string) => boolean }) {
  switch (part) {
    case "failing-rules":
      return <FailingRulesReport go={go} />;
    case "trend":
      return <ComplianceTrend />;
    case "frameworks":
      return <Frameworks />;
    case "services":
      return <ServicesFleet go={go} canEdit={can("policy.edit")} />;
    case "evidence":
      return <Evidence />;
    case "actions":
      return <ComplianceActions />;
    case "import":
      return (
        <>
          <BaselineImport go={go} />
          <Import go={go} />
        </>
      );
    case "profile":
      // `#/compliance/profile/<profile id>/<platform>` (the home page's rows): that profile's row open.
      return <Profiles go={go} opened={args.length === 2 ? profileKey(decodeURIComponent(args[0]), args[1]) : undefined} />;
    default:
      return <Profiles go={go} filter={parseResultFilter(query)} />;
  }
}

/** What the results list on the Profiles page shows, from the address (`#/compliance?profile=…`):
 * a profile, a platform and a state (`unknown`: neither compliant nor not, as the summary counts). */
export interface ResultFilter {
  profile?: string;
  platform?: string;
  state?: string;
}

const RESULT_STATES = ["compliant", "non_compliant", "test_only", "unknown"];
const RESULT_PLATFORMS = ["windows", "linux", "freebsd", "android"];

/** The address of the Profiles page with its results list filtered. */
export function resultsHref(f: ResultFilter): string {
  const q = new URLSearchParams();
  if (f.profile) q.set("profile", f.profile);
  if (f.platform) q.set("platform", f.platform);
  if (f.state) q.set("state", f.state);
  const s = q.toString();
  return s ? `#/compliance?${s}` : "#/compliance";
}

/** The filter in the address; values the list doesn't know are dropped. */
export function parseResultFilter(query?: string): ResultFilter {
  const q = new URLSearchParams(query ?? "");
  const f: ResultFilter = {};
  const profile = q.get("profile");
  if (profile) f.profile = profile;
  const platform = q.get("platform");
  if (platform && RESULT_PLATFORMS.includes(platform)) f.platform = platform;
  const state = q.get("state");
  if (state && RESULT_STATES.includes(state)) f.state = state;
  return f;
}

function resultStateLabel(s: string): string {
  return s === "compliant" ? t("Compliant") : s === "non_compliant" ? t("Not compliant") : s === "test_only" ? t("Test only") : t("Could not check");
}

function profileKey(profileId: string, platform: string): string {
  return `${profileId}|${platform}`;
}

/** The address of a compliance profile's results on one platform, with its failing rules open. */
export function profileHref(profileId: string, platform: string): string {
  return `#/compliance/profile/${encodeURIComponent(profileId)}/${encodeURIComponent(platform)}`;
}

function Profiles({ go, opened, filter = {} }: { go: Go; opened?: string; filter?: ResultFilter }) {
  const [s, err] = useLoad<Summary>("/compliance/summary");
  const [open, setOpen] = useState<string | null>(opened ?? null);
  useEffect(() => setOpen(opened ?? null), [opened]);
  // Bring the opened row into view once the table is there.
  useEffect(() => {
    if (opened && s) document.getElementById(`profile-${opened}`)?.scrollIntoView({ block: "start" });
  }, [opened, s]);
  // The results list: filtered from the address, the devices not compliant otherwise.
  const filtered = !!(filter.profile || filter.platform || filter.state);
  const listed: ResultFilter = filtered ? filter : { state: "non_compliant" };
  const q = new URLSearchParams({ limit: "1000" });
  if (listed.profile) q.set("profile_id", listed.profile);
  if (listed.platform) q.set("platform", listed.platform);
  if (listed.state) q.set("state", listed.state);
  const [bad] = useLoad<{ items: DeviceResult[]; total?: number | null }>(`/compliance/results?${q}`, [q.toString()]);
  const sum = (f: (p: ProfileSummary) => number) => s?.profiles.reduce((n, p) => n + f(p), 0) ?? 0;
  const tested = sum((p) => p.devices);
  const notReporting = s?.not_reporting.reduce((n, x) => n + x.devices, 0) ?? 0;
  const chips: { key: keyof ResultFilter; label: string }[] = [];
  if (filter.profile) chips.push({ key: "profile", label: `${t("Profile")}: ${filter.profile}` });
  if (filter.platform) chips.push({ key: "platform", label: `${t("Platform")}: ${platformLabel(filter.platform)}` });
  if (filter.state) chips.push({ key: "state", label: `${t("State")}: ${resultStateLabel(filter.state)}` });
  const cell = (p: ProfileSummary, state: string, value: ReactNode) => <InnerLink href={resultsHref({ profile: p.profile_id, platform: p.platform, state })}>{value}</InnerLink>;
  return (
    <>
      {err && <Note tone="bad">{err}</Note>}
      <div className="stats">
        <Stat icon={ShieldCheck} label={t("Compliant (device and profile)")} value={s ? rate(sum((p) => p.compliant), tested) : "…"} tone="ok" />
        <LinkStat href={resultsHref({ state: "non_compliant" })} icon={ShieldAlert} label={t("Not compliant")} value={s ? sum((p) => p.non_compliant) : "…"} tone={sum((p) => p.non_compliant) ? "bad" : "ok"} />
        <LinkStat href={devicesHref({ noProfileResults: true })} icon={ShieldQuestion} label={t("Windows and Linux devices without results")} value={s ? notReporting : "…"} />
      </div>
      {notReporting > 0 && (
        <Note>
          {tn(
            notReporting,
            "{n} device has no compliance results: no profile is assigned, or the agent is too old to test profiles (for example the last release for an older OS). It is left out of the rates and never counted as non-compliant.",
            "{n} devices have no compliance results: no profile is assigned, or the agent is too old to test profiles (for example the last release for an older OS). They are left out of the rates and never counted as non-compliant.",
          )}
        </Note>
      )}
      <Section title={t("Profiles")} icon={ListChecks}>
        {s && !s.profiles.length ? (
          <Empty icon={ListChecks}>{t("No results yet. Import a benchmark on the Import tab, start from a compliance baseline template on the Policies page, or add the Compliance profile setting to a policy and assign it to a group.")}</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>{t("Profile")}</th>
                <th>{t("Platform")}</th>
                <th>{t("Compliant")}</th>
                <th>{t("Not compliant")}</th>
                <th>{t("Test only")}</th>
                <th>{t("Could not check")}</th>
                <th>{t("Average score")}</th>
                <th>{t("Last test")}</th>
              </tr>
            </thead>
            <tbody>
              {s?.profiles.map((p) => {
                const key = profileKey(p.profile_id, p.platform);
                return (
                  <Fragment key={key}>
                    <tr id={`profile-${key}`} className={`click${opened === key ? " selected" : ""}`} onClick={() => setOpen(open === key ? null : key)}>
                      <td className="mono">{p.profile_id}</td>
                      <td>
                        <PlatformIcon platform={p.platform} /> {platformLabel(p.platform)}
                      </td>
                      <td>{cell(p, "compliant", rate(p.compliant, p.devices))}</td>
                      <td>{cell(p, "non_compliant", p.non_compliant ? <Status value="non_compliant" label={String(p.non_compliant)} /> : 0)}</td>
                      <td>{cell(p, "test_only", p.test_only ?? 0)}</td>
                      <td>{cell(p, "unknown", p.unknown)}</td>
                      <td>{p.average_score === null || p.average_score === undefined ? "—" : `${Math.floor(p.average_score)} %`}</td>
                      <td>{when(p.last_checked_at)}</td>
                    </tr>
                    {open === key && (
                      <tr>
                        <td colSpan={8}>
                          <FailingRules profileId={p.profile_id} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        )}
      </Section>
      {bad && (filtered || bad.items.length > 0) && (
        <Section title={filtered ? t("Profile results") : t("Devices not compliant")} icon={ShieldAlert}>
          {chips.length > 0 && (
            <div className="chips" aria-label={t("Filters")}>
              {chips.map((c) => {
                const rest = { ...filter };
                delete rest[c.key];
                return (
                  <span key={c.key} className="chip">
                    {c.label}
                    <a href={resultsHref(rest)} aria-label={t("Clear filter: {name}", { name: c.label })} title={t("Clear this filter")}>
                      <X size={14} aria-hidden="true" />
                    </a>
                  </span>
                );
              })}
              {chips.length > 1 && <a href="#/compliance">{t("Clear all filters")}</a>}
            </div>
          )}
          {typeof bad.total === "number" && bad.total > bad.items.length && (
            <Note>{t("Showing the newest {shown} of {total} results.", { shown: bad.items.length, total: bad.total })}</Note>
          )}
          {bad.items.length === 0 ? (
            <Empty icon={ShieldCheck}>
              {t("No result matches these filters.")} <a href="#/compliance">{t("Show the devices not compliant")}</a>
            </Empty>
          ) : (
          <Paged rows={bad.items} list="complianceFailing">
{(page) => (
<table>
            <thead>
              <tr>
                <th>{t("Device")}</th>
                <th>{t("Profile")}</th>
                <th>{t("State")}</th>
                <th>{t("Score")}</th>
                <th>{t("Failing")}</th>
                <th>{t("Last test")}</th>
              </tr>
            </thead>
            <tbody>
              {page.map((d) => (
                <tr key={d.device_id + d.setting_id} className="click" onClick={() => go(`device/${d.device_id}`)}>
                  <td>
                    {d.platform && <PlatformIcon platform={d.platform} />}{" "}
                    <ObjLink kind="device" id={d.device_id}>
                      {d.hostname ?? d.device_id.slice(0, 8)}
                    </ObjLink>
                  </td>
                  <td className="mono">{d.profile_id}</td>
                  <td>
                    <Status value={d.state} />
                  </td>
                  <td>{d.score ?? "—"}</td>
                  <td>{d.counts.fail ?? 0}</td>
                  <td>{when(d.checked_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
)}
</Paged>
          )}
        </Section>
      )}
    </>
  );
}

function Rules({ deviceId, settingId }: { deviceId: string; settingId: string }) {
  const [onlyFailing, setOnlyFailing] = useState(true);
  const q = new URLSearchParams({ device_id: deviceId, setting_id: settingId });
  if (onlyFailing) q.set("outcome", "fail");
  const [r, err] = useLoad<{ rules: RuleRow[] | null }>(`/compliance/results?${q}`);
  return (
    <>
      <label className="check">
        <input type="checkbox" checked={onlyFailing} onChange={(e) => setOnlyFailing(e.target.checked)} /> {t("Failing rules only")}
      </label>
      {err && <Note tone="bad">{err}</Note>}
      {r?.rules && r.rules.length === 0 && <p className="muted">{onlyFailing ? t("No failing rules.") : t("No rule results.")}</p>}
      {r?.rules && r.rules.length > 0 && (
        <Paged rows={r.rules} list="complianceRules">
{(page) => (
<table>
          <thead>
            <tr>
              <th>{t("Rule")}</th>
              <th>{t("Result")}</th>
              <th>{t("Found")}</th>
              <th>{t("Detail")}</th>
            </tr>
          </thead>
          <tbody>
            {page.map((x) => (
              <tr key={x.rule_id}>
                <td className="mono">{x.rule_id}</td>
                <td>
                  <Status value={x.outcome} label={outcomeLabel(x.outcome)} />
                </td>
                <td className="mono" title={x.actual ?? undefined}>{withSidNames(x.actual ?? "—")}</td>
                <td>{x.detail ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
)}
</Paged>
      )}
    </>
  );
}

interface HistoryEntry {
  setting_id: string;
  profile_version: number;
  checked_at: string;
  pass: number;
  fail: number;
  failing: string[];
}

/** A profile's earlier results on a device, loaded when opened. An entry is a result that changed. */
function History({ deviceId, profileId }: { deviceId: string; profileId: string }) {
  const [open, setOpen] = useState(false);
  return (
    <details open={open} onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>{t("History")}</summary>
      {open && <HistoryRows deviceId={deviceId} profileId={profileId} />}
    </details>
  );
}

function HistoryRows({ deviceId, profileId }: { deviceId: string; profileId: string }) {
  const [r, err] = useLoad<{ items: HistoryEntry[] }>(`/compliance/history?${new URLSearchParams({ device_id: deviceId, profile_id: profileId, limit: "200" })}`);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!r) return null;
  return (
    <Paged rows={r.items} list="complianceHistory">
      {(page) => (
        <table>
          <thead>
            <tr>
              <th>{t("Test")}</th>
              <th>{t("Pass / fail")}</th>
              <th>{t("Setting")}</th>
              <th>{t("Failing rules")}</th>
            </tr>
          </thead>
          <tbody>
            {page.map((x) => (
              <tr key={`${x.setting_id}|${x.checked_at}`}>
                <td>{when(x.checked_at)}</td>
                <td>
                  {x.pass} / {x.fail}
                </td>
                <td>
                  <span className="mono">{x.setting_id}</span> <span className="muted small-text">v{x.profile_version}</span>
                </td>
                <td className="mono">
                  {x.failing.slice(0, 5).join(", ")}
                  {x.failing.length > 5 && ` +${x.failing.length - 5}`}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Paged>
  );
}

/** The compliance section of a Windows or Linux device page. */
export function DeviceCompliance({ deviceId }: { deviceId: string }) {
  const [r, err, reload] = useLoad<{ items: DeviceResult[] }>(`/compliance/results?device_id=${deviceId}`);
  // One profile (the usual case) starts open; "" means closed by the user.
  const [chosen, setOpen] = useState<string | null>(null);
  const open = chosen ?? (r?.items.length === 1 ? r.items[0].setting_id : null);
  const [msg, setMsg] = useState<Flash>(null);
  const checkNow = async () => {
    setMsg(null);
    try {
      await api.post(`/devices/${deviceId}/commands`, { type: "compliance_check", params: {} });
      setMsg(t("The device tests its profiles at its next sync."));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <>
      {err && <Note tone="bad">{err}</Note>}
      <div className="row">
        <button onClick={checkNow}>
          <Play size={16} aria-hidden="true" /> {t("Check now")}
        </button>
      </div>
      <Msg msg={msg} />
      {r && !r.items.length && (
        <p className="muted">
          {t("No compliance results: no profile is assigned to this device's group, or its agent is too old to test profiles. It is not counted as non-compliant.")}
        </p>
      )}
      {r && r.items.length > 0 && (
        <Paged rows={r.items} list="complianceItems2">
{(page) => (
<table>
          <thead>
            <tr>
              <th>{t("Profile")}</th>
              <th>{t("State")}</th>
              <th>{t("Score")}</th>
              <th>{t("Pass / fail")}</th>
              <th>{t("Last test")}</th>
            </tr>
          </thead>
          <tbody>
            {page.map((x) => (
              <Fragment key={x.setting_id}>
                <tr className="click" onClick={() => setOpen(open === x.setting_id ? "" : x.setting_id)}>
                  <td>
                    <span className="mono">{x.profile_id}</span> <span className="muted small-text">v{x.profile_version}</span>
                  </td>
                  <td>
                    <Status value={x.state} label={x.state === "test_only" ? t("Test only") : undefined} />
                  </td>
                  <td>{x.score === null || x.score === undefined ? "—" : <span className={`status status-${scoreTone(x.score)}`}>{x.score} %</span>}</td>
                  <td>
                    {x.counts.pass ?? 0} / {x.counts.fail ?? 0}
                    {x.counts.exempt ? <span className="muted"> · {tn(x.counts.exempt, "{n} exception", "{n} exceptions")}</span> : null}
                  </td>
                  <td>{when(x.checked_at)}</td>
                </tr>
                {open === x.setting_id && (
                  <tr>
                    <td colSpan={5}>
                      <Rules deviceId={deviceId} settingId={x.setting_id} />
                      <History deviceId={deviceId} profileId={x.profile_id} />
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
)}
</Paged>
      )}
    </>
  );
}
