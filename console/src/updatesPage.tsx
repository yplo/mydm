// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Agent and server updates (PLAN.md, "Agent and server updates from the console"): the server's
// own container image (approved here, carried out by the host updater), signed agent releases and
// how they roll out (automatic, manual with Update now, paused, per group), and the agent packages
// the publisher's signed index lists, downloaded only when first needed.
import { useState } from "react";
import { Download, Upload, Zap, PackageCheck, Pause, Play, RefreshCw, Rocket, Server, Users } from "lucide-react";
import { isReplaced, ReplacedToggle } from "./agentPackages";
import { api } from "./api";
import { Err, useLoad } from "./pages";
import { Empty, Note, ObjLink, Section, Status } from "./ui";
import { fmtDate, fmtDateTime, t, tn } from "./i18n";
import { AgentVersion } from "./onDevices";
import { Picker } from "./picker";
import { once } from "./knownPicker";
import { useKeptFlag } from "./place";

interface Release {
  version: string;
  created_at: string;
  created_by: string;
  /** `publisher`: released automatically from the publisher's index, not signed here. */
  source?: string;
  expires_at: string;
  expired: boolean;
  halted_at?: string | null;
  rollout_starts_at: string;
  rollout_percent: number;
  rollout?: {
    phase: string;
    since: string;
    percent: number;
    promoted_at?: string | null;
    stats: { updated?: number; failed?: number; trial_updated?: number; failure_percent?: number; a?: { devices: number; compliant_percent?: number | null }; b?: { devices: number; compliant_percent?: number | null } };
  } | null;
  packages: { flavour: string; sha256: string; size: number }[];
}

interface GroupRule {
  device_group_id: string;
  mode?: string | null;
  extra_delay_hours: number;
  pin_version?: string | null;
}

/** An operating system a package is made for (`SupportedOs` in mdm-core's updates.rs). */
export interface SupportedOs {
  id: string;
  name: string;
  min_version?: string | null;
  min_name?: string | null;
  max_version?: string | null;
  max_name?: string | null;
}

export interface SourcePackage {
  sha256: string;
  version: string;
  flavour: string;
  size: number;
  state: string;
  error?: string | null;
  cached_at?: string | null;
  supports?: SupportedOs[];
}

export interface Overview {
  settings: {
    mode: string;
    delay_hours: number;
    spread_days: number;
    source_url: string;
    source_keys_set: boolean;
    /** An ML-DSA publisher key is pinned (absent from older servers). */
    source_pq_keys_set?: boolean;
    prefetch: boolean;
    trial_group?: string;
    trial_group_found?: boolean;
    trial_hours?: number;
    trial_min_devices?: number;
    ab_percent?: number;
    ab_hours?: number;
    require_promotion?: boolean;
    stages?: number[];
    max_failure_percent?: number;
    auto_release?: boolean;
    auto_release_wait_hours?: number;
  };
  /** Whether new versions can go out without a release signed here (docs/design/automatic-agent-releases.md). */
  auto_release?: { state: string; devices_need_signed: number };
  releases: Release[];
  groups: GroupRule[];
  versions: { platform: string; agent_version?: string | null; devices: number }[];
  source?: { url: string; serial?: number | null; checked_at?: string | null; error?: string | null; refresh_requested_at?: string | null } | null;
  packages: SourcePackage[];
}

interface ServerUpdate {
  running: string;
  mode: string;
  hour_utc: number;
  available?: { version: string; image: string; digest: string; notes?: string | null; published_at?: string | null; min_from?: string | null; direct: boolean } | null;
  requests: { id: string; version: string; status: string; message?: string | null; automatic: boolean; created_by: string; created_at: string; updated_at: string }[];
}

export interface Group {
  id: string;
  name: string;
}

const MODES = (): [string, string][] => [
  ["", t("As in Settings")],
  ["automatic", t("Automatic")],
  ["manual", t("Manual (Update now only)")],
  ["paused", t("Paused")],
];

function modeLabel(m?: string | null): string {
  return MODES().find(([k]) => k === (m ?? ""))?.[1] ?? m ?? "";
}

function mb(n: number): string {
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function UpdatesPage() {
  const [ov, err, reload] = useLoad<Overview>("/agent-updates");
  const [su, suErr, reloadSu] = useLoad<ServerUpdate>("/server-update");
  const [groups] = useLoad<Group[]>("/device-groups");
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async (f: () => Promise<unknown>, done?: string) => {
    setBusy(true);
    setMsg(null);
    try {
      await f();
      if (done) setMsg(done);
      reload();
      reloadSu();
    } catch (e) {
      setMsg((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Err msg={err ?? suErr} />
      {msg && <Note>{msg}</Note>}
      <ServerSection su={su} busy={busy} run={run} />
      {ov && <ReleasesSection ov={ov} groups={groups ?? []} busy={busy} run={run} />}
      {ov && <GroupsSection ov={ov} groups={groups ?? []} busy={busy} run={run} />}
      <DeploymentsSection busy={busy} run={run} />
      {ov && <PackagesSection ov={ov} busy={busy} run={run} />}
    </>
  );
}

type Run = (f: () => Promise<unknown>, done?: string) => Promise<void>;

function ServerSection({ su, busy, run }: { su: ServerUpdate | null; busy: boolean; run: Run }) {
  if (!su) return null;
  const open = su.requests.find((r) => r.status === "approved" || r.status === "started");
  return (
    <Section title={t("Server")} icon={Server}>
      <dl className="kv">
        <div>
          <dt>{t("Running")}</dt>
          <dd className="mono">{su.running}</dd>
        </div>
        <div>
          <dt>{t("Updates")}</dt>
          <dd>{su.mode === "automatic" ? t("Automatic, at {hour}:00 UTC", { hour: su.hour_utc }) : t("When an Owner starts them here")}</dd>
        </div>
        <div>
          <dt>{t("Available")}</dt>
          <dd>
          {su.available ? (
            <>
              <span className="mono">{su.available.version}</span> {su.available.notes && <span className="muted">{su.available.notes}</span>}
              <div className="muted small-text mono">
                {su.available.image}@{su.available.digest.slice(0, 19)}…
              </div>
            </>
          ) : (
            <span className="muted">{t("This server is up to date with the agent index.")}</span>
          )}
          </dd>
        </div>
      </dl>
      {su.available && !su.available.direct && <Note tone="bad">{t("Update to {version} first; this version can't be skipped.", { version: su.available.min_from ?? "" })}</Note>}
      {su.available && su.available.direct && !open && (
        <button disabled={busy} onClick={() => run(() => api.post("/server-update", { version: su.available!.version }), t("Approved. The updater on the container host installs it within a few minutes."))}>
          <Rocket size={16} /> {t("Update now")}
        </button>
      )}
      {open && (
        <Note>
          {open.status === "started" ? t("Updating to {version}…", { version: open.version }) : t("Waiting for the updater on the container host to install {version}.", { version: open.version })}{" "}
          {open.status === "approved" && (
            <button className="small" disabled={busy} onClick={() => run(() => api.post(`/server-update/${open.id}/cancel`))}>
              {t("Cancel")}
            </button>
          )}
        </Note>
      )}
      <p className="muted small-text">{t("The server can't replace its own container. A small updater on the container host (deploy/mdm-host-update.sh) backs up the database, pulls the approved image by its digest, restarts the server and goes back to the previous version if the new one doesn't start.")}</p>
      {su.requests.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Version")}</th>
              <th>{t("State")}</th>
              <th>{t("Approved by")}</th>
              <th>{t("Last change")}</th>
            </tr>
          </thead>
          <tbody>
            {su.requests.map((r) => (
              <tr key={r.id}>
                <td className="mono">{r.version}</td>
                <td>
                  <Status value={r.status} />
                  {r.message && <div className="muted small-text">{r.message}</div>}
                </td>
                <td>{r.automatic ? t("Automatic") : r.created_by}</td>
                <td className="small-text">{fmtDateTime(r.updated_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}

function ReleasesSection({ ov, groups, busy, run }: { ov: Overview; groups: Group[]; busy: boolean; run: Run }) {
  const [target, setTarget] = useState<Record<string, string>>({});
  const s = ov.settings;
  return (
    <Section title={t("Agent releases")} icon={PackageCheck}>
      <p className="muted">
        {s.mode === "automatic"
          ? t("New releases roll out automatically: {delay} hours after publishing, spread over {days} days.", { delay: s.delay_hours, days: s.spread_days })
          : s.mode === "manual"
            ? t("Manual rollout: devices update only when you send a version with Update now.")
            : t("Rollout is paused for every group without its own rule.")}{" "}
        {t("Change this under Settings, Agent updates.")}
      </p>
      {s.mode === "automatic" && <Strategy s={s} />}
      <AutoRelease ov={ov} />
      {ov.versions.length > 0 && (
        <p className="small-text">
          {t("In use:")}{" "}
          {ov.versions.map((v) => (
            <AgentVersion key={`${v.platform}-${v.agent_version}`} v={v} />
          ))}
        </p>
      )}
      {ov.releases.length === 0 ? (
        <Empty icon={PackageCheck}>{t("No signed agent releases yet. Sign one offline with mdmctl keytool release-sign and add it under Apps.")}</Empty>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Version")}</th>
              <th>{t("Rollout")}</th>
              <th>{t("Packages")}</th>
              <th>{t("Update now")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {ov.releases.map((r) => (
              <tr key={r.version}>
                <td>
                  <span className="mono">{r.version}</span>
                  <div className="muted small-text">{fmtDate(r.created_at)}</div>
                  {r.source === "publisher" && <div className="muted small-text">{t("Released automatically")}</div>}
                </td>
                <td>
                  {r.halted_at ? (
                    <Status value="halted" label={t("Halted")} />
                  ) : r.expired ? (
                    <Status value="expired" label={t("Expired")} />
                  ) : s.mode === "automatic" && r.rollout ? (
                    <RolloutCell r={r} busy={busy} run={run} />
                  ) : s.mode === "automatic" ? (
                    t("{percent}% of devices", { percent: r.rollout_percent })
                  ) : (
                    <span className="muted">{t("Update now only")}</span>
                  )}
                </td>
                <td className="small-text">{r.packages.map((p) => p.flavour).join(", ")}</td>
                <td>
                  {!r.halted_at && !r.expired && (
                    <div className="row">
                      <select value={target[r.version] ?? ""} onChange={(e) => setTarget({ ...target, [r.version]: e.target.value })} aria-label={t("Group")}>
                        <option value="">{t("Choose a group…")}</option>
                        {groups.map((g) => (
                          <option key={g.id} value={g.id}>
                            {g.name}
                          </option>
                        ))}
                      </select>
                      <button
                        className="small"
                        disabled={busy || !target[r.version]}
                        onClick={() =>
                          run(
                            () => api.post<{ commands_sent: number }>("/agent-updates/now", { version: r.version, group_ids: [target[r.version]] }),
                            t("Sent. The group's devices update in their next round."),
                          )
                        }
                      >
                        <Download size={14} /> {t("Update now")}
                      </button>
                    </div>
                  )}
                </td>
                <td>
                  {r.halted_at ? (
                    <button className="small" disabled={busy} onClick={() => run(() => api.post(`/agent-updates/releases/${encodeURIComponent(r.version)}/resume`))}>
                      <Play size={14} /> {t("Resume")}
                    </button>
                  ) : (
                    <button className="small danger" disabled={busy} onClick={() => run(() => api.post(`/agent-updates/releases/${encodeURIComponent(r.version)}/halt`))}>
                      <Pause size={14} /> {t("Halt")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}

/** What automatic releases do now, or what is missing to turn them on. */
export function autoReleaseText(ov: Overview): string {
  const on = !!ov.settings.auto_release;
  const state = ov.auto_release?.state;
  if (on && state === "ready") return t("New versions are released automatically, {hours} hours after the server finds them. Press Halt before that to stop one.", { hours: ov.settings.auto_release_wait_hours ?? 0 });
  if (!on && state === "ready") return t("Every new version waits for a release you sign. Automatic releases are ready to be turned on.");
  if (!on) return t("Every new version waits for a release you sign. To release them automatically, allow the publisher's key first.");
  switch (state) {
    case "dual_signing":
      return t("Automatic releases stopped: this server needs your own ML-DSA-65 signature on agent releases, which automatic ones don't have.");
    case "no_index":
      return t("Automatic releases wait for the publisher's list of versions, which the server hasn't read yet.");
    case "no_second_signature":
      return t("Automatic releases stopped: the publisher's list of versions has no valid ML-DSA signature, which this server requires. Check for new versions again.");
    case "bad_index":
      return t("Automatic releases stopped: the publisher's list of versions has expired or can't be read.");
    default:
      return t("Automatic releases stopped: the publisher's key isn't in the key manifest any more.");
  }
}

function AutoRelease({ ov }: { ov: Overview }) {
  if (!ov.auto_release) return null;
  const on = !!ov.settings.auto_release;
  const state = ov.auto_release.state;
  const old = ov.auto_release.devices_need_signed;
  const body = (
    <>
      {autoReleaseText(ov)} {(state === "no_key" || state === "not_in_manifest") && <a href="#/settings/signing-keys">{t("Signing keys")}</a>}
      {state === "ready" && <a href="#/settings/agent_updates">{t("Agent updates")}</a>}
      {on && old > 0 && <> {tn(old, "{n} device has an older agent and needs one more release signed by you.", "{n} devices have an older agent and need one more release signed by you.")}</>}
    </>
  );
  return on && state !== "ready" ? <Note tone="bad">{body}</Note> : <p className="small-text">{body}</p>;
}

const PHASES = (): Record<string, string> => ({
  waiting: t("Waiting to start"),
  trial: t("Trial group"),
  ab_test: t("A/B test"),
  awaiting_promotion: t("Waiting for Promote"),
  gradual: t("Rolling out"),
  complete: t("Everyone"),
  halted: t("Halted"),
});

/** The deployment options in one line: trial, A/B test, promotion, stages, failure limit. */
function Strategy({ s }: { s: Overview["settings"] }) {
  const parts: string[] = [];
  if (s.trial_group) {
    parts.push(
      s.trial_group_found
        ? t("Trial: group {group} for {hours} hours, at least {n} devices.", { group: s.trial_group, hours: s.trial_hours ?? 0, n: s.trial_min_devices ?? 0 })
        : t("Trial group {group} doesn't exist, so there is no trial.", { group: s.trial_group }),
    );
  }
  if (s.ab_percent && s.ab_hours) parts.push(t("A/B test: {percent}% of devices for {hours} hours.", { percent: s.ab_percent, hours: s.ab_hours }));
  if (s.require_promotion) parts.push(t("Then waits for Promote."));
  parts.push(
    s.stages && s.stages.length > 0
      ? t("Gradual: {stages} over {days} days.", { stages: s.stages.map((x) => `${x}%`).join(" → "), days: s.spread_days })
      : t("Gradual: over {days} days.", { days: s.spread_days }),
  );
  parts.push(t("Halts by itself when more than {percent}% of updates roll back.", { percent: s.max_failure_percent ?? 0 }));
  return <p className="small-text">{parts.join(" ")}</p>;
}

function RolloutCell({ r, busy, run }: { r: Release; busy: boolean; run: Run }) {
  const ro = r.rollout!;
  const st = ro.stats ?? {};
  const label = PHASES()[ro.phase] ?? ro.phase;
  const tone = ro.phase === "complete" ? "ready" : ro.phase === "halted" ? "failed" : ro.phase === "awaiting_promotion" ? "pending" : "active";
  return (
    <div>
      <Status value={tone} label={ro.phase === "gradual" ? `${label}: ${ro.percent}%` : label} />
      {ro.phase === "waiting" && <div className="muted small-text">{t("Starts {time}", { time: fmtDateTime(r.rollout_starts_at) })}</div>}
      <div className="muted small-text">
        {t("{updated} running it, {failed} rolled back", { updated: st.updated ?? 0, failed: st.failed ?? 0 })}
      </div>
      {(ro.phase === "ab_test" || ro.phase === "awaiting_promotion") && st.a && st.b && (
        <div className="muted small-text">
          {t("Compliant: B (new) {b}, A (current) {a}", {
            b: st.b.compliant_percent == null ? "—" : `${st.b.compliant_percent}%`,
            a: st.a.compliant_percent == null ? "—" : `${st.a.compliant_percent}%`,
          })}
        </div>
      )}
      {!ro.promoted_at && ["trial", "ab_test", "awaiting_promotion"].includes(ro.phase) && (
        <button className="small" disabled={busy} onClick={() => run(() => api.post(`/agent-updates/releases/${encodeURIComponent(r.version)}/promote`), t("Promoted. It goes to everyone once the trial and A/B test have passed."))}>
          <Rocket size={14} /> {t("Promote")}
        </button>
      )}
      {["waiting", "trial", "ab_test", "awaiting_promotion", "gradual"].includes(ro.phase) && (
        <button
          className="small"
          disabled={busy}
          onClick={() => {
            if (window.confirm(t("Roll {item} out to every device now, skipping the trial, A/B test and stages?", { item: r.version })))
              run(() => api.post(`/agent-updates/releases/${encodeURIComponent(r.version)}/rollout-now`), t("Rolling out to everyone now."));
          }}
        >
          <Zap size={14} /> {t("Roll out now")}
        </button>
      )}
    </div>
  );
}

interface DeploymentOptions {
  active: boolean;
  trial_group: string;
  trial_group_found: boolean;
  trial_hours: number;
  trial_min_devices: number;
  ab_percent: number;
  ab_hours: number;
  require_promotion: boolean;
  stages: number[];
  spread_days: number;
  max_failure_percent: number;
}

interface DeploymentRow {
  kind: string;
  item_id: string;
  label?: string | null;
  phase: string;
  phase_started_at: string;
  promoted_at?: string | null;
  stats: { updated?: number; failed?: number; groups?: number; a?: { devices: number; compliant_percent?: number | null }; b?: { devices: number; compliant_percent?: number | null } };
}

/** App versions and Windows updates under trial, A/B and gradual deployment. */
function DeploymentsSection({ busy, run }: { busy: boolean; run: Run }) {
  const [d, err, reload] = useLoad<{ options: Record<string, DeploymentOptions>; rollouts: DeploymentRow[] }>("/deployments");
  if (err) return <Err msg={err} />;
  if (!d) return null;
  const kinds: [string, string][] = [
    ["app", t("Apps")],
    ["os_update", t("Windows updates")],
  ];
  return (
    <Section title={t("App and Windows update deployment")} icon={Rocket}>
      {kinds.map(([kind, title]) => {
        const o = d.options[kind];
        const rows = d.rollouts.filter((r) => r.kind === kind);
        return (
          <div key={kind}>
            <h4>{title}</h4>
            {!o?.active ? (
              <p className="muted small-text">
                {kind === "app"
                  ? t("Approved versions go to every group at once. Set a trial group, an A/B test, Promote by hand or stages under Settings, App deployment.")
                  : t("Approved updates go to every device at once. Set a trial group, an A/B test, Promote by hand or stages under Settings, Windows update deployment.")}
              </p>
            ) : (
              <Strategy
                s={{
                  mode: "automatic",
                  delay_hours: 0,
                  source_url: "",
                  source_keys_set: true,
                  prefetch: false,
                  ...o,
                }}
              />
            )}
            {rows.length > 0 && (
              <table>
                <thead>
                  <tr>
                    <th>{kind === "app" ? t("App version") : t("Update")}</th>
                    <th>{t("Rollout")}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => {
                    const label = PHASES()[r.phase] ?? r.phase;
                    const tone = r.phase === "complete" ? "ready" : r.phase === "halted" ? "failed" : r.phase === "awaiting_promotion" ? "pending" : "active";
                    const st = r.stats ?? {};
                    return (
                      <tr key={r.item_id}>
                        <td>{r.label ?? r.item_id}</td>
                        <td>
                          <Status value={tone} label={label} />
                          <div className="muted small-text">
                            {kind === "app"
                              ? tn(st.groups ?? 0, "{n} group has it", "{n} groups have it")
                              : t("{updated} installed, {failed} failed", { updated: st.updated ?? 0, failed: st.failed ?? 0 })}
                          </div>
                          {kind === "app" && st.a && st.b && (r.phase === "ab_test" || r.phase === "awaiting_promotion") && (
                            <div className="muted small-text">
                              {t("Compliant: B (new) {b}, A (current) {a}", {
                                b: st.b.compliant_percent == null ? "—" : `${st.b.compliant_percent}%`,
                                a: st.a.compliant_percent == null ? "—" : `${st.a.compliant_percent}%`,
                              })}
                            </div>
                          )}
                        </td>
                        <td>
                          {["waiting", "trial", "ab_test", "awaiting_promotion", "gradual"].includes(r.phase) && (
                            <button
                              className="small"
                              disabled={busy}
                              onClick={() => {
                                if (window.confirm(t("Roll {item} out to every device now, skipping the trial, A/B test and stages?", { item: r.label ?? r.item_id })))
                                  run(async () => {
                                    await api.post(`/deployments/${kind}/${encodeURIComponent(r.item_id)}/rollout-now`);
                                    reload();
                                  }, t("Rolling out to everyone now."));
                              }}
                            >
                              <Zap size={14} /> {t("Roll out now")}
                            </button>
                          )}
                          {!r.promoted_at && ["trial", "ab_test", "awaiting_promotion"].includes(r.phase) && (
                            <button
                              className="small"
                              disabled={busy}
                              onClick={() =>
                                run(async () => {
                                  await api.post(`/deployments/${kind}/${encodeURIComponent(r.item_id)}/promote`);
                                  reload();
                                }, t("Promoted. It goes to everyone once the trial and A/B test have passed."))
                              }
                            >
                              <Rocket size={14} /> {t("Promote")}
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        );
      })}
    </Section>
  );
}

function GroupsSection({ ov, groups, busy, run }: { ov: Overview; groups: Group[]; busy: boolean; run: Run }) {
  const rules = Object.fromEntries(ov.groups.map((g) => [g.device_group_id, g]));
  const [edit, setEdit] = useState<Record<string, GroupRule>>({});
  const versions = once([...ov.releases, ...ov.packages].map((r) => ({ value: r.version, label: r.version })));
  if (groups.length === 0) return null;
  return (
    <Section title={t("Rollout per group")} icon={Users}>
      <table>
        <thead>
          <tr>
            <th>{t("Group")}</th>
            <th>{t("Rollout")}</th>
            <th>{t("Extra wait (hours)")}</th>
            <th>{t("Stay at or below version")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {groups.map((g) => {
            const cur = edit[g.id] ?? rules[g.id] ?? { device_group_id: g.id, mode: null, extra_delay_hours: 0, pin_version: null };
            const set = (p: Partial<GroupRule>) => setEdit({ ...edit, [g.id]: { ...cur, ...p } });
            return (
              <tr key={g.id}>
                <td><ObjLink kind="group" id={g.id}>{g.name}</ObjLink></td>
                <td>
                  <select value={cur.mode ?? ""} onChange={(e) => set({ mode: e.target.value || null })} aria-label={t("Rollout")}>
                    {MODES().map(([k, l]) => (
                      <option key={k} value={k}>
                        {l}
                      </option>
                    ))}
                  </select>
                </td>
                <td>
                  <input type="number" min={0} max={2160} value={cur.extra_delay_hours} onChange={(e) => set({ extra_delay_hours: Number(e.target.value) || 0 })} aria-label={t("Extra wait (hours)")} />
                </td>
                <td>
                  <Picker label={t("Stay at or below version")} none={t("Newest")} other choices={versions} value={cur.pin_version ?? ""} onChange={(v) => set({ pin_version: v || null })} />
                </td>
                <td>
                  {edit[g.id] && (
                    <button
                      className="small"
                      disabled={busy}
                      onClick={() =>
                        run(async () => {
                          await api.put(`/agent-updates/groups/${g.id}`, { mode: cur.mode ?? null, extra_delay_hours: cur.extra_delay_hours, pin_version: cur.pin_version ?? null });
                          const next = { ...edit };
                          delete next[g.id];
                          setEdit(next);
                        }, t("Saved: {group} uses {mode}.", { group: g.name, mode: modeLabel(cur.mode) }))
                      }
                    >
                      {t("Save")}
                    </button>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </Section>
  );
}

function PackagesSection({ ov, busy, run }: { ov: Overview; busy: boolean; run: Run }) {
  const src = ov.source;
  const configured = !!ov.settings.source_url || src?.url === "bundle";
  const [showReplaced, setShowReplaced] = useKeptFlag("publisherPackages.replaced");
  const packages = showReplaced ? ov.packages : ov.packages.filter((p) => !isReplaced(p));
  return (
    <Section
      title={t("Agent packages from the publisher")}
      icon={Download}
      actions={
        <>
          <label className="button small">
            <Upload size={14} /> {t("Upload offline bundle")}
            <input
              type="file"
              accept=".tar,.tgz,.gz,application/x-tar,application/gzip"
              hidden
              disabled={busy}
              onChange={(e) => {
                const f = e.target.files?.[0];
                e.target.value = "";
                if (f) run(async () => {
                  const r = await api.upload<{ stored: unknown[] }>("/agent-source/bundle", f);
                  return r;
                }, t("Bundle checked against the publisher's signature; its packages are stored."));
              }}
            />
          </label>
          {configured && (
            <button className="small" disabled={busy} onClick={() => run(() => api.post("/agent-source/refresh"), t("Asked for a check of the agent index."))}>
              <RefreshCw size={14} /> {t("Check now")}
            </button>
          )}
        </>
      }
    >
      {!configured ? (
        <Note>{t("No agent index is configured. Set Settings, Agent packages, Agent index, or run the -agents image, which brings every package with it.")}</Note>
      ) : (
        <p className="muted small-text">
          {src?.url === "bundle" ? t("Bundled in the server image.") : <span className="mono">{ov.settings.source_url}</span>}{" "}
          {src?.checked_at && t("Checked {when}.", { when: fmtDateTime(src.checked_at) })}{" "}
          {!ov.settings.source_keys_set && t("No publisher key is pinned, so nothing can be verified.")}
        </p>
      )}
      {src?.error && <Note tone="bad">{src.error}</Note>}
      <p className="muted small-text">{t("No internet access? Upload the offline bundle from the release (agent packages with the signed agent-index.json); desktop machines get the agent and its desktop add-on together.")}</p>
      <p className="muted small-text">{t("A package is downloaded only when something needs it: a device or install script asks for it, a signed release names it, or you fetch it here. Its hash must match the signed index.")}</p>
      <ReplacedToggle count={ov.packages.filter(isReplaced).length} shown={showReplaced} onChange={setShowReplaced} />
      {packages.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Version")}</th>
              <th>{t("Package")}</th>
              <th>{t("Size")}</th>
              <th>{t("State")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {packages.map((p) => (
              <tr key={p.sha256}>
                <td className="mono">{p.version}</td>
                <td className="mono">{p.flavour}</td>
                <td>{mb(p.size)}</td>
                <td>
                  <Status
                    value={p.state === "cached" ? "ready" : p.state === "failed" ? "failed" : p.state === "wanted" ? "pending" : "available"}
                    label={p.state === "cached" ? t("Stored") : p.state === "failed" ? t("Download failed") : p.state === "wanted" ? t("Downloading") : isReplaced(p) ? t("Replaced") : t("Listed")}
                  />
                  {p.error && <div className="muted small-text">{p.error}</div>}
                </td>
                <td>
                  {(p.state === "available" || p.state === "failed" || isReplaced(p)) && (
                    <button className="small" disabled={busy} onClick={() => run(() => api.post(`/agent-source/packages/${p.sha256}/fetch`))}>
                      <Download size={14} /> {t("Fetch")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}
