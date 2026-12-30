// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Security tools inventory (PLAN.md, Device inventory and change history: security tools):
// anti-malware, EDR, SIEM/log agents, vulnerability scanners and NAC clients across the fleet,
// and on one device. Devices whose agent doesn't report security tools are "not reporting",
// never "unprotected" (owner rule: new features never break older agents).
import { Fragment, useState } from "react";
import { Bug, Laptop, Network, Radar, ScrollText, ShieldAlert, ShieldCheck, ShieldQuestion, type LucideIcon } from "lucide-react";
import { useLoad } from "./pages";
import { mayOpen } from "./navTree";
import { devicesHref, SECURITY_CATEGORIES, securityLabel, type DeviceFilter } from "./deviceFilters";
import { Empty, InnerLink, LinkStat, nice, Note, PlatformIcon, Platforms, platformLabel, Section, Status } from "./ui";

import { fmtDate, fmtNumber, t, tj, tn } from "./i18n";
import { DevicesLink } from "./onDevices";
import { useKept, useKeptNumber } from "./place";
type Go = (route: string) => void;

export interface SecurityTool {
  product_key: string;
  name: string;
  vendor?: string;
  categories?: string[];
  version?: string;
  running?: boolean;
  enabled?: boolean;
  signatures?: { version?: string; updated_at?: string; up_to_date?: boolean };
  sources?: string[];
  mode?: string;
  /** Windows Security Center's state: on, off, snoozed or expired (newer agents). */
  protection?: string;
  tamper_protected?: boolean;
}

interface Coverage {
  platform: string;
  devices: number;
  reporting: number;
  antimalware: number;
  edr: number;
  siem: number;
  nac: number;
  vulnerability: number;
  stale_signatures: number;
}

interface FleetTool {
  platform: string;
  product_key: string;
  name: string;
  vendor?: string;
  categories: string[];
  devices: number;
  active: number;
  signatures_current: number;
  signatures_stale: number;
  oldest_signatures?: string;
  newest_signatures?: string;
  versions: { version: string; devices: number }[];
}

interface Overview {
  stale_days: number;
  coverage: Coverage[];
  products: FleetTool[];
  catalog: { key: string; name: string; vendor?: string; categories: string[] }[];
}

interface DeviceTool {
  device_id: string;
  hostname?: string;
  platform: string;
  version?: string;
  running?: boolean;
  enabled?: boolean;
  sig_version?: string;
  sig_updated_at?: string;
  sig_up_to_date?: boolean;
  stale: boolean;
}

const ICONS: Record<string, LucideIcon> = { antimalware: Bug, edr: Radar, siem: ScrollText, vulnerability: ShieldQuestion, nac: Network };
const CATEGORIES: [string, string, LucideIcon][] = SECURITY_CATEGORIES.map(([k, label]) => [k, label(), ICONS[k]]);

export function categoryLabel(c: string): string {
  return CATEGORIES.find(([k]) => k === c)?.[1] ?? (c === "firewall" ? t("Firewall") : nice(c));
}

function day(t?: string): string {
  return fmtDate(t);
}

function ageDays(t?: string): number | null {
  return t ? Math.max(0, Math.floor((Date.now() - new Date(t).getTime()) / 86_400_000)) : null;
}

/** Signature state as the server computes it (stale if the product says so or older than the limit). */
export function signatureState(t: SecurityTool, staleDays: number): "current" | "stale" | null {
  const s = t.signatures;
  if (!s) return null;
  if (s.up_to_date === false) return "stale";
  const age = ageDays(s.updated_at);
  if (age !== null) return age > staleDays ? "stale" : "current";
  return s.up_to_date ? "current" : null;
}

function RunState({ running, enabled, mode, protection }: { running?: boolean; enabled?: boolean; mode?: string; protection?: string }) {
  if (protection === "expired") return <Status value="off" label={t("Protection expired")} />;
  if (protection === "snoozed") return <Status value="off" label={t("Protection paused")} />;
  if (running === false) return <Status value="stopped" />;
  // Defender steps back to passive mode when another anti-malware is active: expected, not a fault.
  if (enabled === false && mode && /passive/i.test(mode)) return <Status value="not_reported" label={t("Passive")} />;
  if (enabled === false) return <Status value="off" label={t("Protection off")} />;
  if (running === true || enabled === true) return <Status value="running" />;
  return <span className="muted" title={t("The platform doesn't tell other apps whether it runs")}>{t("Installed")}</span>;
}

function Signatures({ tool, staleDays }: { tool: SecurityTool; staleDays: number }) {
  const s = tool.signatures;
  if (!s) return <span className="muted">{t("Not reported by the product")}</span>;
  const state = signatureState(tool, staleDays);
  const age = ageDays(s.updated_at);
  return (
    <>
      {state && <Status value={state} />}{" "}
      <span className="small-text">
        {s.version && <span className="mono">{s.version}</span>}
        {s.updated_at && ` · ${day(s.updated_at)}${age !== null ? ` (${age === 0 ? "today" : `${age} day${age === 1 ? "" : "s"} ago`})` : ""}`}
        {s.up_to_date === false && " · the product says out of date"}
      </span>
    </>
  );
}

/** The security tools section of one device page. */
export function DeviceSecurityTools({ section }: { section: unknown }) {
  const staleDays = 7;
  if (section === undefined) {
    return <Note>{t("This device's agent doesn't report security tools yet. That isn't counted against it: it shows up here once its agent is updated.")}</Note>;
  }
  const tools = (Array.isArray(section) ? section : []) as SecurityTool[];
  if (tools.length === 0) return <Empty icon={ShieldAlert}>{t("No known anti-malware, EDR, SIEM, vulnerability or NAC agent found.")}</Empty>;
  return (
    <table>
      <thead>
        <tr>
          <th>{t("Product")}</th>
          <th>{t("Kind")}</th>
          <th>{t("State")}</th>
          <th>{t("Signatures")}</th>
        </tr>
      </thead>
      <tbody>
        {tools.map((tool) => (
          <tr key={tool.product_key}>
            <td>
              <strong>{tool.name}</strong>
              <div className="muted small-text">
                {[tool.vendor, tool.version && `version ${tool.version}`, tool.mode && `mode ${tool.mode}`, tool.tamper_protected && "tamper protection on"].filter(Boolean).join(" · ")}
              </div>
            </td>
            <td>
              {(tool.categories ?? []).map((c) => (
                <span key={c} className="tag">
                  {categoryLabel(c)}
                </span>
              ))}
            </td>
            <td>
              <RunState running={tool.running} enabled={tool.enabled} mode={tool.mode} protection={tool.protection} />
            </td>
            <td>
              <Signatures tool={tool} staleDays={staleDays} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function DeviceLink({ id, label }: { go?: Go; id: string; label: string }) {
  if (!mayOpen(`#/device/${id}`)) return <span className="tag">{label}</span>;
  return (
    <InnerLink className="tag" href={`#/device/${id}`}>
      {label}
    </InnerLink>
  );
}

function Gaps({ go, category }: { go: Go; category: string }) {
  const [rows, err] = useLoad<{ device_id: string; hostname?: string; platform: string }[]>(`/security-tools/gaps?category=${category}`);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!rows) return null;
  if (rows.length === 0) return <Note tone="ok">{t("Every reporting device runs one.")}</Note>;
  return (
    <p>
      {rows.map((d) => (
        <DeviceLink key={d.device_id} go={go} id={d.device_id} label={d.hostname ?? d.device_id.slice(0, 8)} />
      ))}
    </p>
  );
}

/** Fleet page: coverage per platform, every product found, devices without a category. */
export function SecurityToolsPage({ go }: { go: Go }) {
  const [staleDays, setStaleDays] = useKeptNumber("securityTools.days", 7, [1, 3, 7, 14, 30]);
  const [platform, setPlatform] = useKept("securityTools.platform", "", ["", "windows", "linux", "android"]);
  const [open, setOpen] = useState<string | null>(null);
  const [gapKept, setGapKept] = useKept("securityTools.without", "", ["", ...CATEGORIES.map(([k]) => k as string)]);
  const gap = gapKept || null;
  const setGap = (k: string | null) => setGapKept(k ?? "");
  const params = new URLSearchParams({ stale_days: String(staleDays) });
  if (platform) params.set("platform", platform);
  const [o, err] = useLoad<Overview>(`/security-tools?${params}`);
  const [holders] = useLoad<DeviceTool[]>(open ? `/security-tools/devices?product_key=${encodeURIComponent(open)}&stale_days=${staleDays}` : null, [staleDays]);

  const total = (f: (c: Coverage) => number) => o?.coverage.reduce((n, c) => n + f(c), 0) ?? 0;
  const devices = total((c) => c.devices);
  const reporting = total((c) => c.reporting);
  const notReporting = devices - reporting;
  // The device list with what a number counts (the tiles count every platform).
  const list = (f: DeviceFilter) => devicesHref(f);

  return (
    <>
      {err && <Note tone="bad">{err}</Note>}
      <div className="stats">
        <LinkStat href={list({ security: "reporting" })} icon={Laptop} label={t("Devices reporting security tools")} value={o ? `${reporting} of ${devices}` : "…"} />
        <LinkStat href={list({ security: "with_antimalware" })} icon={ShieldCheck} label={t("Running anti-malware")} value={o ? `${total((c) => c.antimalware)} of ${reporting}` : "…"} tone={o && total((c) => c.antimalware) < reporting ? "warn" : "ok"} />
        <LinkStat href={list({ security: "stale", staleDays })} icon={ShieldAlert} label={securityLabel("stale", staleDays)} value={o ? total((c) => c.stale_signatures) : "…"} tone={o && total((c) => c.stale_signatures) > 0 ? "bad" : "ok"} />
      </div>
      {notReporting > 0 && (
        <Note>
          {tn(notReporting, "{n} device runs an agent that doesn't report security tools (an older release, or the last release for an older OS). They are left out of the counts below and never counted as unprotected.", "{n} devices run an agent that doesn't report security tools (an older release, or the last release for an older OS). They are left out of the counts below and never counted as unprotected.")}
        </Note>
      )}

      <Section
        title={t("Coverage")}
        icon={ShieldCheck}
        actions={
          <label className="check">
            {t("Signatures stale after")}{" "}
            <select value={staleDays} onChange={(e) => setStaleDays(Number(e.target.value))}>
              {[1, 3, 7, 14, 30].map((n) => (
                <option key={n} value={n}>
                  {tn(n, "{n} day", "{n} days")}
                </option>
              ))}
            </select>
          </label>
        }
      >
        <table>
          <thead>
            <tr>
              <th>{t("Platform")}</th>
              <th>{t("Reporting")}</th>
              {CATEGORIES.map(([k, label]) => (
                <th key={k}>{label}</th>
              ))}
              <th>{t("Stale signatures")}</th>
            </tr>
          </thead>
          <tbody>
            {o?.coverage.map((c) => (
              <tr key={c.platform} className="nowrap">
                <td>
                  <PlatformIcon platform={c.platform} /> {platformLabel(c.platform)}
                </td>
                <td>
                  <InnerLink href={devicesHref({ platform: c.platform, security: "reporting" })}>{c.reporting}</InnerLink> / {c.devices}
                </td>
                {CATEGORIES.map(([k, label]) => {
                  const n = c[k as keyof Coverage] as number;
                  return (
                    <td key={k}>
                      {c.reporting ? (
                        <>
                          <span className={n < c.reporting && k === "antimalware" ? "status status-warn" : undefined}>
                            <InnerLink href={devicesHref({ platform: c.platform, security: `with_${k}` })}>{n}</InnerLink> / {c.reporting}
                          </span>
                          {n < c.reporting && (
                            <div className="small-text">
                              <InnerLink href={devicesHref({ platform: c.platform, security: `without_${k}` })}>{t("{n} without {category}", { n: c.reporting - n, category: label })}</InnerLink>
                            </div>
                          )}
                        </>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                  );
                })}
                <td>
                  <InnerLink href={devicesHref({ platform: c.platform, security: "stale", staleDays })}>
                    {c.stale_signatures ? <Status value="stale" label={String(c.stale_signatures)} /> : 0}
                  </InnerLink>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {o?.coverage.length === 0 && <Empty icon={Laptop}>{t("No devices yet.")}</Empty>}
        <div className="row">
          <span className="muted">{t("Devices without:")}</span>
          {CATEGORIES.map(([k, label, I]) => (
            <button key={k} className={gap === k ? "tab active" : "tab"} onClick={() => setGap(gap === k ? null : k)}>
              <I size={16} aria-hidden="true" /> {label}
            </button>
          ))}
        </div>
        {gap && <Gaps go={go} category={gap} />}
      </Section>

      <Section title={t("Products found")} icon={Radar}>
        <div className="tabs">
          {["", "windows", "linux", "android"].map((p) => (
            <button key={p} className={platform === p ? "tab active" : "tab"} onClick={() => setPlatform(p)}>
              {p ? (
                <>
                  <PlatformIcon platform={p} /> {platformLabel(p)}
                </>
              ) : (
                <>
                  <Laptop size={16} aria-hidden="true" /> {t("All platforms")}
                </>
              )}
            </button>
          ))}
        </div>
        <table>
          <thead>
            <tr>
              <th>{t("Product")}</th>
              <th>{t("Platform")}</th>
              <th>{t("Devices")}</th>
              <th>{t("Running")}</th>
              <th>{t("Signatures")}</th>
              <th>{t("Versions")}</th>
            </tr>
          </thead>
          <tbody>
            {o?.products.map((p) => {
              const key = p.platform + p.product_key;
              return (
                <Fragment key={key}>
                  <tr className="click" onClick={() => setOpen(open === p.product_key ? null : p.product_key)}>
                    <td>
                      <strong>{p.name}</strong>
                      <div className="muted small-text">
                        {p.vendor ? `${p.vendor} · ` : ""}
                        {p.categories.map(categoryLabel).join(", ")}
                      </div>
                    </td>
                    <td>
                      <Platforms list={[p.platform]} />
                    </td>
                    <td>{p.devices}</td>
                    <td className="nowrap" title={t("Running and switched on. A product can be installed but passive, e.g. Defender beside another anti-malware.")}>
                      {p.active === p.devices ? <Status value="running" label={String(p.active)} /> : `${p.active} of ${p.devices} active`}
                    </td>
                    <td>
                      {p.signatures_current + p.signatures_stale === 0 ? (
                        <span className="muted">{t("Not reported")}</span>
                      ) : (
                        <>
                          {p.signatures_current > 0 && <Status value="current" label={`${p.signatures_current} current`} />}{" "}
                          {p.signatures_stale > 0 && <Status value="stale" label={`${p.signatures_stale} stale`} />}
                          {p.oldest_signatures && <div className="muted small-text">{t("oldest {date}", { date: day(p.oldest_signatures) })}</div>}
                        </>
                      )}
                    </td>
                    <td>
                      {p.versions.slice(0, 3).map((v) => (
                        <DevicesLink key={v.version} tag filter={{ platform: p.platform, securityProduct: p.product_key, appVersion: v.version }} title={t("Show the devices with {version}", { version: v.version || t("unknown version") })}>
                          {v.version || t("unknown")} × {fmtNumber(v.devices)}
                        </DevicesLink>
                      ))}
                      {p.versions.length > 3 && <span className="muted">+{p.versions.length - 3} {t("more")}</span>}
                    </td>
                  </tr>
                  {open === p.product_key && (
                    <tr>
                      <td colSpan={6}>
                        {holders
                          ?.filter((h) => h.platform === p.platform)
                          .map((h) => (
                            <DeviceLink
                              key={h.device_id}
                              go={go}
                              id={h.device_id}
                              label={`${h.hostname ?? h.device_id.slice(0, 8)}${h.running === false ? " · stopped" : ""}${h.stale ? ` · signatures ${h.sig_updated_at ? day(h.sig_updated_at) : "out of date"}` : ""}`}
                            />
                          ))}
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
        {o?.products.length === 0 && <Empty icon={Radar}>{t("No security products reported yet.")}</Empty>}
        {o && (
          <details>
            <summary className="muted">{t("Products the agents look for ({n})", { n: o.catalog.length })}</summary>
            <p className="small-text">
              {o.catalog.map((c) => c.name).join(" · ")}
              {". "}
              {tj("On Windows, anything registered in Windows Security Center is reported too. The list lives in {file}.", { file: <span className="mono">schema/inventory/security-tools.json</span> })}
            </p>
          </details>
        )}
      </Section>
    </>
  );
}
