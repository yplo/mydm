// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Readiness report (docs/design/dependency-checks-and-automatic-setup.md, "Build spec, step 1"):
// in the policy editor, which devices can carry out each setting before it is published, with
// server gaps first; on a device's Effective policy tab, what blocks it. Never blocks a publish.

import { Fragment, useState } from "react";
import { ClipboardList, PackageCheck, RefreshCw } from "lucide-react";
import { api, type Setting } from "./api";
import { rangeWords } from "./appDependencies";
import { t, tn } from "./i18n";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, Note, Section, Status } from "./ui";

export type ReadinessState = "ready" | "setup" | "not_reported" | "blocked" | "unknown";

export interface Outcome {
  id: string;
  title: string;
  state: ReadinessState;
  reason?: string;
  fix?: string;
  restart: boolean;
  /** What the agent can set up by itself (contract §48), and where that stands. */
  recipe?: string;
  recipe_state?: string;
}

/** A recipe's state in words, where it says more than the reason; null otherwise. */
export function recipeLabel(state: string | undefined): string | null {
  switch (state) {
    case "waiting_approval":
      return t("waiting for approval");
    case "waiting_time":
      return t("waiting for the allowed hours");
    case "setting_up":
      return t("being set up");
    case "waiting_restart":
      return t("waiting for a restart");
    case "failed":
      return t("setup failed, will be tried again");
    default:
      return null;
  }
}

/** The recipes of a device's report an admin can approve now, each once. */
export function toApprove(r: Readiness): string[] {
  const ids = r.settings.flatMap((s) => (s.outcomes ?? []).filter((o) => o.recipe && o.recipe_state === "waiting_approval").map((o) => o.recipe!));
  return [...new Set(ids)].sort();
}

interface DeviceEntry {
  device_id: string;
  hostname?: string | null;
  platform: string;
  requirements: Outcome[];
}

interface SettingReadiness {
  type: string;
  id: string;
  title?: string | null;
  requirements: { id: string; title: string; where: string; fix: string }[];
  server_state: ReadinessState;
  server: Outcome[];
  devices: number;
  counts: { ready: number; setup: number; blocked: number; not_reported: number };
  blocked: DeviceEntry[];
  setup: DeviceEntry[];
  // Only on a device's report.
  state?: ReadinessState;
  outcomes?: Outcome[];
}

export interface Readiness {
  server_state: ReadinessState;
  server: Outcome[];
  devices: number;
  evaluated: number;
  too_many_devices: boolean;
  settings: SettingReadiness[];
  /** Apps that need the same thing in versions that don't go together (docs/design/app-dependencies.md). */
  app_conflicts?: AppConflict[];
}

export interface AppConflict {
  app_id: string;
  name: string;
  other_app_id: string;
  other_name: string;
  package_id: string;
  range?: string | null;
  other_range?: string | null;
}

/** Apps of the policy or device that need another version of the same thing; nothing when none. */
export function AppConflicts({ list }: { list?: AppConflict[] }) {
  if (!list?.length) return null;
  return (
    <Note>
      {t("These apps need another version of the same thing. Devices keep the newer one, so one of the two apps may not work. Avoid putting both on the same devices.")}
      <ul className="small-text">
        {list.map((c) => (
          <li key={`${c.app_id} ${c.other_app_id} ${c.package_id}`}>
            <strong>{c.package_id}</strong>: <InnerLink href={`#/app/${c.app_id}`}>{c.name}</InnerLink> ({rangeWords(c.range)}), <InnerLink href={`#/app/${c.other_app_id}`}>{c.other_name}</InnerLink> ({rangeWords(c.other_range)})
          </li>
        ))}
      </ul>
    </Note>
  );
}

/** The status pill tone for a readiness state. */
export function stateStatus(s: ReadinessState): { value: string; label: string } {
  switch (s) {
    case "ready":
      return { value: "compliant", label: t("Ready") };
    case "setup":
      return { value: "pending", label: t("Will be set up") };
    case "blocked":
      return { value: "failed", label: t("Blocked") };
    default:
      return { value: "unknown", label: t("Not reported") };
  }
}

function OutcomeLine({ o }: { o: Outcome }) {
  const setup = recipeLabel(o.recipe_state);
  return (
    <li>
      <strong>{o.title}</strong>
      {o.reason ? `: ${o.reason}` : ""}
      {o.fix && <span className="muted"> · {o.fix}</span>}
      {o.restart && <span className="muted"> · {t("needs a restart")}</span>}
      {setup && <span className="muted"> · {setup}</span>}
    </li>
  );
}

function ServerGaps({ r }: { r: Readiness }) {
  const gaps = r.server.filter((o) => o.state === "blocked");
  if (gaps.length === 0) return null;
  return (
    <Note tone="bad">
      {t("The server isn't ready for some of these settings:")}
      <ul>
        {gaps.map((o) => (
          <OutcomeLine key={o.id} o={o} />
        ))}
      </ul>
    </Note>
  );
}

/** Policy editor panel: check the editor's settings against the devices they would reach. */
export function PolicyReadiness({ policyId, settings }: { policyId: string; settings: Setting[] }) {
  const [r, setR] = useState<Readiness | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const [open, setOpen] = useState<string | null>(null);
  const check = async () => {
    setBusy(true);
    setMsg(null);
    try {
      setR(await api.post<Readiness>("/readiness", { policy_id: policyId, settings }));
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const interesting = r?.settings.filter((s) => s.counts.blocked + s.counts.setup > 0 || s.server_state === "blocked" || s.requirements.length > 0) ?? [];
  return (
    <Section
      title={t("Readiness")}
      icon={ClipboardList}
      actions={
        <button onClick={() => void check()} disabled={busy || settings.length === 0}>
          <RefreshCw aria-hidden="true" />
          {r ? t("Check again") : t("Check readiness")}
        </button>
      }
    >
      <p className="hint">
        {t("Which devices can carry out these settings, from what they last reported, before you publish. Devices of the groups this policy is assigned to are checked, or every device when it isn't assigned yet. Devices that don't report something are counted apart, never as blocked. Publishing is never held back by this check.")}
      </p>
      <Msg msg={msg} />
      {r && (
        <>
          <ServerGaps r={r} />
          <AppConflicts list={r.app_conflicts} />
          {r.too_many_devices && <Note>{t("Too many devices to check one by one: assign the policy to a group and check again.")}</Note>}
          <p className="muted small-text">{tn(r.evaluated, "One device checked.", "{n} devices checked.")}</p>
          {interesting.length === 0 ? (
            <Note tone="ok">{t("Every device these settings reach can carry them out, as far as they report.")}</Note>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>{t("Setting")}</th>
                  <th>{t("Ready")}</th>
                  <th>{t("Will be set up")}</th>
                  <th>{t("Blocked")}</th>
                  <th>{t("Not reported")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {interesting.map((s) => {
                  const k = `${s.type}#${s.id}`;
                  return (
                    <Fragment key={k}>
                      <tr>
                        <td>
                          {s.title ?? s.type}
                          {s.id !== "default" && <small className="muted"> {s.id}</small>}
                          {s.server_state === "blocked" && (
                            <>
                              {" "}
                              <Status value="failed" label={t("Server not ready")} />
                            </>
                          )}
                        </td>
                        <td>{s.counts.ready}</td>
                        <td>{s.counts.setup}</td>
                        <td>{s.counts.blocked}</td>
                        <td>{s.counts.not_reported}</td>
                        <td>
                          {s.blocked.length + s.setup.length > 0 && (
                            <button className="link" onClick={() => setOpen(open === k ? null : k)}>
                              {open === k ? t("Hide devices") : t("Show devices")}
                            </button>
                          )}
                        </td>
                      </tr>
                      {open === k && (
                        <tr>
                          <td colSpan={6}>
                            <ul>
                              {[...s.blocked, ...s.setup].map((d) => (
                                <li key={d.device_id}>
                                  <InnerLink href={`#/device/${d.device_id}`}>{d.hostname ?? d.device_id}</InnerLink>
                                  <ul>
                                    {d.requirements.map((o) => (
                                      <OutcomeLine key={o.id} o={o} />
                                    ))}
                                  </ul>
                                </li>
                              ))}
                            </ul>
                            {s.counts.blocked > s.blocked.length && <p className="muted small-text">{t("Only the first 200 blocked devices are listed.")}</p>}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          )}
        </>
      )}
    </Section>
  );
}

/** Device page: what keeps this device from carrying out its effective policy; nothing when all is ready. */
export function DeviceReadinessSection({ deviceId, canSetup = false }: { deviceId: string; canSetup?: boolean }) {
  const [r] = useLoad<Readiness>(`/devices/${deviceId}/readiness`, [deviceId]);
  const [msg, setMsg] = useState<Flash>(null);
  const [sent, setSent] = useState(false);
  if (!r) return null;
  const notReady = r.settings.filter((s) => s.state && s.state !== "ready");
  const serverGaps = r.server.some((o) => o.state === "blocked");
  if (notReady.length === 0 && !serverGaps && !r.app_conflicts?.length) return null;
  const waiting = toApprove(r);
  const approve = async () => {
    setSent(true);
    setMsg(null);
    try {
      await api.post(`/devices/${deviceId}/setup`, { recipes: waiting });
      setMsg(t("Approved. The device installs this at its next sync."));
    } catch (e) {
      setSent(false);
      setMsg(fail(e));
    }
  };
  return (
    <Section
      title={t("Readiness")}
      icon={ClipboardList}
      actions={
        canSetup &&
        waiting.length > 0 && (
          <button onClick={() => void approve()} disabled={sent}>
            <PackageCheck aria-hidden="true" />
            {t("Set up {what}", { what: waiting.join(", ") })}
          </button>
        )
      }
    >
      <Msg msg={msg} />
      <ServerGaps r={r} />
      <AppConflicts list={r.app_conflicts} />
      {notReady.length > 0 && (
      <table className="data-table">
        <thead>
          <tr>
            <th>{t("Setting")}</th>
            <th>{t("State")}</th>
            <th>{t("Why")}</th>
          </tr>
        </thead>
        <tbody>
          {notReady.map((s) => {
            const st = stateStatus(s.state!);
            return (
              <tr key={`${s.type}#${s.id}`}>
                <td>{s.title ?? s.type}</td>
                <td>
                  <Status value={st.value} label={st.label} />
                </td>
                <td>
                  <ul>
                    {(s.outcomes ?? [])
                      .filter((o) => o.state !== "ready")
                      .map((o) => (
                        <OutcomeLine key={o.id} o={o} />
                      ))}
                  </ul>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      )}
    </Section>
  );
}
