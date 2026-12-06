// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Server sizing panel (PLAN.md, "Server sizing and feature recommendations"): a vertical stacked
// memory bar with one segment per feature that is on, the memory target and the headroom, and a
// list of features with toggles that update the estimate live, each with its disk, network and
// disk-speed checks and a plain-language reason. Shown on the Settings page under "Server sizing";
// the same component is the sizing step of first-run setup (it needs only the supervisor's
// /system/v1/resources and the five sizing values, no admin API).

import { useEffect, useMemo, useState } from "react";
import { Gauge, RotateCcw, Sparkles } from "lucide-react";
import { Note, Section } from "./ui";
import { t } from "./i18n";
import { getToken } from "./api";
import { defaultsOn, detectOn, plan, type Advice, type Inputs, type Issue, type Plan, type Resources, type Row, type Switch } from "./sizing";

/** Load the supervisor's figures; refreshes every 15 seconds. `null` while unknown. */
export function useResources(): { resources: Resources | null; error: boolean } {
  const [resources, setResources] = useState<Resources | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    let stop = false;
    const load = async () => {
      try {
        // Only for a signed-in admin: the supervisor checks the token with the admin API.
        const token = getToken();
        const r = await fetch("/system/v1/resources", { cache: "no-store", headers: token ? { Authorization: `Bearer ${token}` } : {} }); // i18n-ignore
        if (!r.ok) throw new Error(String(r.status));
        const body = (await r.json()) as Resources;
        if (!stop) {
          setResources(body);
          setError(false);
        }
      } catch {
        if (!stop) setError(true);
      }
    };
    load();
    const timer = setInterval(load, 15000);
    return () => {
      stop = true;
      clearInterval(timer);
    };
  }, []);
  return { resources, error };
}

/** Read the five sizing values from the Settings page's list. */
export function inputsFrom(values: Record<string, unknown>): Inputs {
  const n = (k: string, d: number) => (typeof values[k] === "number" ? (values[k] as number) : d);
  return {
    targetMb: n("sizing.memory_target_mb", 4096),
    devices: n("sizing.devices", 500),
    internetMbps: n("sizing.internet_mbps", 0),
    lanMbps: n("sizing.lan_mbps", 0),
    diskMbps: n("sizing.disk_mbps", 0),
  };
}

function mb(n: number): string {
  return n >= 1024 ? t("{n} GB", { n: (n / 1024).toFixed(1) }) : t("{n} MB", { n: Math.round(n) });
}

function issueText(i: Issue): string {
  const p = i.params;
  switch (i.code) {
    case "needs_feature":
      return t("Needs {feature} on.", { feature: t(String(p.feature)) });
    case "internet_unknown":
      return t("Downloads from the internet: needs at least {need} Mbit/s. Enter the internet speed above to check.", p);
    case "internet_slow":
      return t("The internet link ({have} Mbit/s) is below the {need} Mbit/s it needs: downloads will be slow. Keep it on only if they can run overnight.", p);
    case "lan_slow":
      return t("The local network ({have} Mbit/s) is below the {need} Mbit/s it needs: installs over the network will be slow.", p);
    case "disk_slow":
      return t("The disk writes {have} MB/s, below the {need} MB/s it needs: imports and the database will be slow.", p);
    case "disk_full":
      return t("Needs {need} GB of disk; only {free} GB are left for it.", p);
    case "disk_low_auto":
      return t("Only {free} GB are free on the content volume, below {below} GB: the server turns this on by itself to save disk.", p);
    case "memory_short":
      return t("Needs about {need} MB; only {left} MB are left under the memory target.", p);
  }
}

function adviceLabel(a: Advice): { text: string; tone: string } {
  switch (a) {
    case "required":
      return { text: t("Always on"), tone: "neutral" };
    case "keep":
      return { text: t("Keep on"), tone: "ok" };
    case "turn_off":
      return { text: t("Turn off"), tone: "bad" };
    case "turn_on":
      return { text: t("Turn on"), tone: "ok" };
    case "can_turn_on":
      return { text: t("Fits if needed"), tone: "info" };
    case "leave_off":
      return { text: t("Leave off"), tone: "warn" };
  }
}

function switchText(s: Switch): string {
  switch (s) {
    case "service":
      return t("Its own service: turning it off frees its memory.");
    case "restart":
      return t("Part of another service: turning it off restarts that service.");
    case "on_demand":
      return t("Uses memory only while it imports or syncs.");
    case "external":
      return t("Runs in its own container beside mdm.");
  }
}

/** Vertical stacked bar: segments bottom-up, headroom band under the target line. */
function MemoryBar({ p, colorOf }: { p: Plan; colorOf: (id: string) => number }) {
  const H = 320;
  const W = 92;
  const top = Math.max(p.targetMb, p.totalMb, p.containerLimitMb ?? 0) * 1.08;
  const y = (v: number) => H - (v / top) * H;
  const on = p.rows.filter((r) => r.on);
  let at = 0;
  const segs = on.map((r) => {
    const s = { r, from: at, to: at + r.memMb };
    at += r.memMb;
    return s;
  });
  const budget = p.targetMb - p.headroomMb;
  return (
    <svg className="sizing-bar" viewBox={`0 0 ${W + 140} ${H + 8}`} width={W + 140} height={H + 8} role="img" aria-label={t("Estimated memory {used} of {target}", { used: mb(p.totalMb), target: mb(p.targetMb) })}>
      <rect x={1} y={1} width={W} height={H} className="sizing-track" rx={6} />
      <rect x={1} y={y(p.targetMb)} width={W} height={y(budget) - y(p.targetMb)} className="sizing-headroom" />
      {segs.map((s) => (
        <rect key={s.r.feature.id} x={1} y={y(s.to)} width={W} height={Math.max(1, y(s.from) - y(s.to))} className={`sizing-seg seg-${colorOf(s.r.feature.id)}${s.r.advice === "turn_off" ? " sizing-off" : ""}`}>
          <title>{`${t(s.r.feature.name)}: ${mb(s.r.memMb)}`}</title>
        </rect>
      ))}
      {p.totalMb > p.targetMb && <rect x={1} y={y(p.totalMb)} width={W} height={y(p.targetMb) - y(p.totalMb)} className="sizing-over" />}
      <line x1={0} x2={W + 8} y1={y(p.targetMb)} y2={y(p.targetMb)} className="sizing-target" />
      <text x={W + 12} y={y(p.targetMb) + 4} className="sizing-label">
        {t("Target {mb}", { mb: mb(p.targetMb) })}
      </text>
      <text x={W + 12} y={Math.min(H - 4, (y(budget) + y(p.targetMb)) / 2 + 16)} className="sizing-label muted-fill">
        {t("Headroom {mb}", { mb: mb(p.headroomMb) })}
      </text>
      {p.containerLimitMb && p.containerLimitMb !== p.targetMb && (
        <>
          <line x1={0} x2={W + 8} y1={y(p.containerLimitMb)} y2={y(p.containerLimitMb)} className="sizing-limit" />
          <text x={W + 12} y={y(p.containerLimitMb) + 4} className="sizing-label">
            {t("Container limit {mb}", { mb: mb(p.containerLimitMb) })}
          </text>
        </>
      )}
      <text x={W + 12} y={Math.max(12, Math.min(H - 4, y(p.totalMb) + 4))} className="sizing-label strong-fill">
        {t("Estimate {mb}", { mb: mb(p.totalMb) })}
      </text>
    </svg>
  );
}

function FeatureRow({ r, color, onToggle }: { r: Row; color: number; onToggle: (on: boolean) => void }) {
  const a = adviceLabel(r.advice);
  const f = r.feature;
  return (
    <tr className={r.on ? "" : "sizing-row-off"}>
      <td>
        <input type="checkbox" checked={r.on} disabled={f.required} onChange={(e) => onToggle(e.target.checked)} aria-label={t(f.name)} />
      </td>
      <td>
        <span className={`sizing-swatch seg-${color}`} aria-hidden="true" />
      </td>
      <td>
        <strong>{t(f.name)}</strong>
        {f.availability === "planned" && <span className="status status-neutral sizing-planned">{t("Planned")}</span>}
        <div className="hint">{t(f.what)}</div>
        <div className="hint">
          {switchText(f.switch)} {t("How: {how}", { how: t(f.how) })}
        </div>
        {r.issues.map((i, n) => (
          <div key={n} className={`sizing-issue tone-${i.tone}`}>
            {issueText(i)}
          </div>
        ))}
      </td>
      <td className="num">
        ≈ {mb(r.memMb)}
        {r.measuredMb !== undefined && <div className="hint">{t("measured {mb}", { mb: mb(r.measuredMb) })}</div>}
      </td>
      <td className="num">{t("{n} GB", { n: r.diskGb })}</td>
      <td>
        <span className={`status status-${a.tone}`}>{a.text}</span>
      </td>
    </tr>
  );
}

function speed(v: number | undefined, unit: string, override: number, measured: boolean): string {
  if (v === undefined) return t("unknown");
  const src = override > 0 ? t("set") : measured ? t("measured") : "";
  return `${v} ${unit}${src ? ` (${src})` : ""}`;
}

/**
 * The panel. `inputs` are the saved sizing values; `resources` the supervisor's figures (null when
 * unavailable: estimates only). Toggles are a plan: they change the estimate, not the server.
 */
export function SizingPanel({ inputs, resources, resourcesError }: { inputs: Inputs; resources: Resources | null; resourcesError?: boolean }) {
  const [on, setOn] = useState<Record<string, boolean> | null>(null);
  const current = useMemo(() => on ?? detectOn(resources), [on, resources]);
  const p = useMemo(() => plan(inputs, current, resources), [inputs, current, resources]);
  const order = p.rows.map((r) => r.feature.id);
  const colorOf = (id: string) => (order.indexOf(id) % 11) + 1;
  const apply = () => {
    const next = { ...current };
    for (const r of p.rows) {
      if (r.advice === "turn_off") next[r.feature.id] = false;
      if (r.advice === "turn_on") next[r.feature.id] = true;
    }
    setOn(next);
  };
  const pending = p.rows.some((r) => (r.on && r.advice === "turn_off") || (!r.on && r.advice === "turn_on"));
  const targetNote =
    p.targetSource === "container"
      ? t("The container's memory limit ({mb}) is lower than the target, so it is used instead.", { mb: mb(p.targetMb) })
      : p.targetSource === "host"
        ? t("The host has {mb} of memory, which is used as the target.", { mb: mb(p.targetMb) })
        : p.targetSource === "default"
          ? t("The server's figures aren't available; the default target is used.")
          : null;
  return (
    <Section
      title={t("Memory, disk and network by feature")}
      icon={Gauge}
      actions={
        <>
          <button type="button" onClick={() => setOn(defaultsOn())}>
            <RotateCcw aria-hidden="true" /> {t("Defaults")}
          </button>
          <button type="button" onClick={() => setOn(null)}>
            <RotateCcw aria-hidden="true" /> {t("What runs now")}
          </button>
          <button type="button" className="primary" disabled={!pending} onClick={apply}>
            <Sparkles aria-hidden="true" /> {t("Apply recommendations")}
          </button>
        </>
      }
    >
      <p className="hint">
        {t("All memory figures are estimates: idle use measured in a lab container plus room for peaks, scaled by the number of devices. Where a feature's service runs, its measured memory is shown and used when higher. The toggles only change the estimate; the How line says where each feature is switched.")}
      </p>
      {resourcesError && <Note>{t("The server's measurements aren't available, so only estimates are shown.")}</Note>}
      {targetNote && <Note>{targetNote}</Note>}
      <Note tone={p.fits ? "ok" : "bad"}>
        {p.fits
          ? t("Fits: about {used} of {target}, with {head} kept free for peaks.", { used: mb(p.totalMb), target: mb(p.targetMb), head: mb(p.headroomMb) })
          : t("Too much: about {used} for a target of {target} (keep {head} free). Turn off the features marked Turn off, or raise the memory target.", { used: mb(p.totalMb), target: mb(p.targetMb), head: mb(p.headroomMb) })}
      </Note>
      <div className="sizing">
        <MemoryBar p={p} colorOf={colorOf} />
        <div className="sizing-facts">
          <dl className="kv">
            <dt>{t("Memory target")}</dt>
            <dd>{mb(p.targetMb)}</dd>
            {resources?.memory.used_mb != null && (
              <>
                <dt>{t("Container uses now")}</dt>
                <dd>{mb(resources.memory.used_mb)}</dd>
              </>
            )}
            {resources && (
              <>
                <dt>{t("Host memory")}</dt>
                <dd>{t("{total}, {free} available", { total: mb(resources.memory.host_total_mb), free: mb(resources.memory.host_available_mb) })}</dd>
              </>
            )}
            <dt>{t("Disk needed")}</dt>
            <dd>{p.freeGb !== undefined ? t("{need} GB of {free} GB free", { need: p.diskGb, free: p.freeGb }) : t("{n} GB", { n: p.diskGb })}</dd>
            <dt>{t("Disk write speed")}</dt>
            <dd>{speed(p.diskMbps, "MB/s", inputs.diskMbps, resources?.disk?.write_mbps != null)}</dd>
            <dt>{t("Local network")}</dt>
            <dd>{speed(p.lanMbps, "Mbit/s", inputs.lanMbps, resources?.network.link_mbps != null)}</dd>
            <dt>{t("Internet")}</dt>
            <dd>{speed(p.internetMbps, "Mbit/s", inputs.internetMbps, false)}</dd>
            <dt>{t("Devices planned for")}</dt>
            <dd>{inputs.devices}</dd>
          </dl>
        </div>
      </div>
      <div className="table-wrap">
        <table className="sizing-table">
          <thead>
            <tr>
              <th>{t("On")}</th>
              <th />
              <th>{t("Feature")}</th>
              <th className="num">{t("Memory")}</th>
              <th className="num">{t("Disk")}</th>
              <th>{t("Recommendation")}</th>
            </tr>
          </thead>
          <tbody>
            {p.rows.map((r) => (
              <FeatureRow key={r.feature.id} r={r} color={colorOf(r.feature.id)} onToggle={(v) => setOn({ ...current, [r.feature.id]: v })} />
            ))}
          </tbody>
        </table>
      </div>
    </Section>
  );
}

/** Settings page wrapper: the saved sizing values plus the supervisor's live figures. */
export function SizingSection({ values }: { values: Record<string, unknown> }) {
  const { resources, error } = useResources();
  const inputs = useMemo(() => inputsFrom(values), [values]);
  return <SizingPanel inputs={inputs} resources={resources} resourcesError={error} />;
}
