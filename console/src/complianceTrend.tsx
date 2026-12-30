// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Compliance → Over time (#/compliance/trend): the daily compliance summary from
// GET /api/v1/compliance/trend for the caller's device groups, filtered by group, platform and
// profile ("" is the devices' last policy report). One line of the compliant rate per day (devices
// that reported only; those that didn't are listed apart, never as failing), a hover label per
// day, and the same numbers as a table. The trend starts on the first day the server wrote one.
import { useEffect, useRef, useState } from "react";
import { TrendingUp } from "lucide-react";
import type { Group } from "./api";
import { useLoad } from "./pages";
import { usePaged } from "./readable";
import { Empty, Note, platformLabel, Section } from "./ui";
import { fmtDate, t } from "./i18n";
import { useKept, useKeptNumber } from "./place";

export interface TrendPoint {
  day: string;
  profile_id: string;
  devices: number;
  compliant: number;
  non_compliant: number;
  /** Reported another state (pending, error): in `devices`, so it lowers the rate. */
  unknown?: number;
  not_reporting: number;
  rate?: number | null;
}

export interface Trend {
  first_day?: string | null;
  last_recorded_at?: string | null;
  keep_days: number;
  points: TrendPoint[];
}

const PLATFORMS = ["windows", "linux", "freebsd", "android"];
const RANGES = [30, 90, 365];

/** The profile's points, oldest first. */
export function seriesOf(points: TrendPoint[], profile: string): TrendPoint[] {
  return points.filter((p) => p.profile_id === profile).sort((a, b) => a.day.localeCompare(b.day));
}

/** The rate as a whole percentage, rounded down like the home page's, or null when no device reported that day. */
export function percent(p: TrendPoint): number | null {
  return p.rate == null || !p.devices ? null : Math.floor((p.compliant * 100) / p.devices);
}

/** The profile's name; "" is the policy report. */
export function profileLabel(id: string): string {
  return id === "" ? t("Last policy report") : id;
}

const DAY = 86_400_000;
/** The longest range that still shows a dot per day. */
const DOT_DAYS = 31;

/**
 * The SVG path of the rate over `days` days ending at `last`: x by day, y by rate (0 % at the
 * bottom). A day without a point or without reporting devices breaks the line.
 */
export function linePath(series: TrendPoint[], last: string, days: number, w: number, h: number): string {
  const end = Date.parse(last);
  const x = (day: string) => w - ((end - Date.parse(day)) / DAY / Math.max(days - 1, 1)) * w;
  let d = "";
  let prev: number | null = null;
  for (const p of series) {
    const r = percent(p);
    const i = Math.round((end - Date.parse(p.day)) / DAY);
    if (r == null || i >= days) {
      prev = null;
      continue;
    }
    const cmd = prev !== null && prev - i === 1 ? "L" : "M";
    d += `${cmd}${x(p.day).toFixed(1)},${(h - (r / 100) * h).toFixed(1)}`;
    prev = i;
  }
  return d;
}

/** Room around the plot for the axis labels: left (the percentages), right, top, bottom (the dates). */
const PAD = { left: 40, right: 8, top: 8, bottom: 24 };

/**
 * The plot's height for a chart `width` pixels wide: a quarter of it, but at least 140 (a phone, where
 * the line would otherwise lie flat) and at most 190 (as tall as the desktop chart was).
 */
export function chartHeight(width: number): number {
  return Math.round(Math.min(190, Math.max(140, width / 4)));
}

/** The width of an element in CSS pixels, followed as it changes (0 until measured). */
function useWidth() {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => setWidth(Math.round(el.clientWidth));
    update();
    if (typeof ResizeObserver === "undefined") return;
    const watch = new ResizeObserver(update);
    watch.observe(el);
    return () => watch.disconnect();
  }, []);
  return [ref, width] as const;
}

// Drawn at its measured width, one SVG unit per CSS pixel, so labels and lines keep their size on
// a phone instead of shrinking with a scaled picture.
function Chart({ series, days, last }: { series: TrendPoint[]; days: number; last: string }) {
  const [box, width] = useWidth();
  const w = Math.max(width - PAD.left - PAD.right, 100);
  const h = chartHeight(width);
  const [vw, vh] = [w + PAD.left + PAD.right, h + PAD.top + PAD.bottom];
  const end = Date.parse(last);
  const x = (day: string) => w - ((end - Date.parse(day)) / DAY / Math.max(days - 1, 1)) * w;
  return (
    <div ref={box} className="trend-chart">
      {width > 0 && (
        <svg width={vw} height={vh} viewBox={`${-PAD.left} ${-PAD.top} ${vw} ${vh}`} role="img" aria-label={t("Compliant devices per day, as a share of the devices that reported")}>
          {[0, 50, 100].map((g) => (
            <g key={g}>
              <line x1={0} x2={w} y1={h - (g / 100) * h} y2={h - (g / 100) * h} className="trend-grid" />
              <text x={-8} y={h - (g / 100) * h + 4} className="trend-axis" textAnchor="end">
                {g} %
              </text>
            </g>
          ))}
          <path d={linePath(series, last, days, w, h)} className="trend-line" />
          {series.map((p) => {
            const r = percent(p);
            if (r == null || end - Date.parse(p.day) >= days * DAY) return null;
            // Dots only where they stay apart (a month); on longer ranges a day's column of the
            // chart still carries its hover label.
            const col = w / Math.max(days - 1, 1);
            return (
              <g key={p.day} className="trend-day">
                {days <= DOT_DAYS && <circle cx={x(p.day)} cy={h - (r / 100) * h} r={4} className="trend-dot" />}
                <rect x={x(p.day) - col / 2} y={0} width={col} height={h} className="trend-hit">
                  <title>{t("{day}: {rate} % compliant ({compliant} of {devices}; {silent} not reporting)", { day: fmtDay(p.day), rate: r, compliant: p.compliant, devices: p.devices, silent: p.not_reporting })}</title>
                </rect>
              </g>
            );
          })}
          <text x={0} y={h + 18} className="trend-axis">
            {fmtDay(new Date(end - (days - 1) * DAY).toISOString().slice(0, 10))}
          </text>
          <text x={w} y={h + 18} className="trend-axis" textAnchor="end">
            {fmtDay(last)}
          </text>
        </svg>
      )}
    </div>
  );
}

/**
 * A summary day (`YYYY-MM-DD`, a UTC day as the server writes it) in the reader's date format. Read
 * at noon local time: `new Date("YYYY-MM-DD")` is midnight UTC, which is the day before west of UTC.
 */
export function fmtDay(day: string): string {
  return fmtDate(`${day}T12:00:00`);
}

export function ComplianceTrend() {
  const [groups] = useLoad<Group[]>("/device-groups");
  const [group, setGroup] = useKept("complianceTrend.group", "", groups && ["", ...groups.map((g) => g.id)]);
  const [platform, setPlatform] = useKept("complianceTrend.platform", "", ["", ...PLATFORMS]);
  const [days, setDays] = useKeptNumber("complianceTrend.days", 90, RANGES);
  const f = { group, platform, days };
  const [profile, setProfile] = useKept("complianceTrend.profile", "");
  const q = new URLSearchParams({ days: String(f.days) });
  if (f.group) q.set("group_id", f.group);
  if (f.platform) q.set("platform", f.platform);
  const [tr, err] = useLoad<Trend>(`/compliance/trend?${q}`, [f.group, f.platform, f.days]);
  const profiles = [...new Set((tr?.points ?? []).map((p) => p.profile_id))].sort();
  // The chosen profile stays in the list after a filter change, even when the new answer has
  // no point for it, so the list never shows one profile while the page is empty for another.
  const options = [...new Set(["", profile, ...profiles])].sort();
  const series = tr ? seriesOf(tr.points, profile) : [];
  const today = new Date().toISOString().slice(0, 10);
  // Newest day first, a page at a time like every console list (a year is 365 rows).
  const { page: rows, pager } = usePaged([...series].reverse(), "compliance-trend");
  return (
    <Section title={t("Compliance over time")} icon={TrendingUp}>
      <div className="buttons">
        <select aria-label={t("Profile")} value={profile} onChange={(e) => setProfile(e.target.value)}>
          {options.map((p) => (
            <option key={p} value={p}>
              {profileLabel(p)}
            </option>
          ))}
        </select>
        <select aria-label={t("Group")} value={f.group} onChange={(e) => setGroup(e.target.value)}>
          <option value="">{t("All groups")}</option>
          {(groups ?? []).map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
        <select aria-label={t("Platform")} value={f.platform} onChange={(e) => setPlatform(e.target.value)}>
          <option value="">{t("All platforms")}</option>
          {PLATFORMS.map((p) => (
            <option key={p} value={p}>
              {platformLabel(p)}
            </option>
          ))}
        </select>
        <select aria-label={t("Time range")} value={f.days} onChange={(e) => setDays(Number(e.target.value))}>
          {RANGES.map((d) => (
            <option key={d} value={d}>
              {t("Last {n} days", { n: d })}
            </option>
          ))}
        </select>
      </div>
      {err && <Note tone="bad">{err}</Note>}
      {!tr ? (
        !err && <p className="muted">{t("Loading…")}</p>
      ) : !tr.first_day ? (
        <Empty icon={TrendingUp}>{t("The trend starts with the first daily summary, written once a day after the cleanup hour. Come back tomorrow.")}</Empty>
      ) : series.length === 0 ? (
        <Empty icon={TrendingUp}>{t("No devices in this selection reported on these days.")}</Empty>
      ) : (
        <>
          <p className="hint">
            {t("The share of devices that reported and were compliant, per day since {first}. Devices that sent no report are counted apart and never as failing.", { first: fmtDay(tr.first_day) })}
          </p>
          <Chart series={series} days={f.days} last={today} />
          <table>
            <thead>
              <tr>
                <th>{t("Day")}</th>
                <th>{t("Compliant")}</th>
                <th>{t("Not compliant")}</th>
                <th>{t("Unknown")}</th>
                <th>{t("Reported")}</th>
                <th>{t("Not reporting")}</th>
                <th>{t("Rate")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((p) => (
                <tr key={p.day}>
                  <td>{fmtDay(p.day)}</td>
                  <td>{p.compliant}</td>
                  <td>{p.non_compliant}</td>
                  <td>{p.unknown ?? p.devices - p.compliant - p.non_compliant}</td>
                  <td>{p.devices}</td>
                  <td>{p.not_reporting}</td>
                  <td>{percent(p) == null ? "—" : `${percent(p)} %`}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {pager}
        </>
      )}
    </Section>
  );
}
