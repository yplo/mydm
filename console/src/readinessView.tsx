// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Readiness report (docs/design/dependency-checks-and-automatic-setup.md, "Build spec, step 1"):
// in the policy editor, which devices can carry out each setting before it is published, with
// server gaps first; on a device's Effective policy tab, what blocks it. Never blocks a publish.

import { Fragment, useState } from "react";
import { ClipboardList, RefreshCw } from "lucide-react";
import { api, type Setting } from "./api";
import { t, tn } from "./i18n";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Note, Section, Status } from "./ui";

export type ReadinessState = "ready" | "setup" | "not_reported" | "blocked" | "unknown";

export interface Outcome {
  id: string;
  title: string;
  state: ReadinessState;
  reason?: string;
  fix?: string;
  restart: boolean;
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
  return (
    <li>
      <strong>{o.title}</strong>
      {o.reason ? `: ${o.reason}` : ""}
      {o.fix && <span className="muted"> · {o.fix}</span>}
      {o.restart && <span className="muted"> · {t("needs a restart")}</span>}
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
                                  <a href={`#/device/${d.device_id}`}>{d.hostname ?? d.device_id}</a>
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
export function DeviceReadinessSection({ deviceId }: { deviceId: string }) {
  const [r] = useLoad<Readiness>(`/devices/${deviceId}/readiness`, [deviceId]);
  if (!r) return null;
  const notReady = r.settings.filter((s) => s.state && s.state !== "ready");
  const serverGaps = r.server.some((o) => o.state === "blocked");
  if (notReady.length === 0 && !serverGaps) return null;
  return (
    <Section title={t("Readiness")} icon={ClipboardList}>
      <ServerGaps r={r} />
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
    </Section>
  );
}
