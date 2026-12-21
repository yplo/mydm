// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Compliance actions (docs/design/compliance-configuration.md, "Actions when a device isn't
// compliant"): per device group, steps after a device has been non-compliant for a while (tell
// the user, quarantine, lock), the devices non-compliant or quarantined now with Release, and
// how a RADIUS server or NAC reads the quarantine. Devices that report nothing are never acted on.
import { useState } from "react";
import { Bell, Lock, Network, Play, Plus, ShieldOff, Trash2, Unlock } from "lucide-react";
import { api, type Group } from "./api";
import { fail, type Flash, Msg, useLoad } from "./pages";
import { Empty, Note, ObjLink, Section } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";
import type { Change } from "./changes";
import { SaveBar } from "./saveBar";
import { Paged } from "./readable";

export type ActionKind = "notify" | "quarantine" | "lock" | "pause_work_apps";

export interface Step {
  after_hours: number;
  action: ActionKind;
  message?: string;
  vlan?: string;
}

interface Plan {
  device_group_id: string;
  enabled: boolean;
  steps: Step[];
  updated_by: string;
  updated_at: string;
}

interface DeviceState {
  device_id: string;
  hostname?: string;
  platform: string;
  device_group_id?: string;
  since?: string;
  steps_done: number[];
  quarantined_at?: string;
  quarantine_vlan?: string;
  quarantine_source?: "plan" | "manual";
  quarantine_reason?: string;
}

/** A wait in words: "at once", "after 3 days", "after 5 hours". */
export function waitLabel(h: number): string {
  if (h === 0) return t("at once");
  if (h % 24 === 0) return tn(h / 24, "after {n} day", "after {n} days");
  return tn(h, "after {n} hour", "after {n} hours");
}

export function actionLabel(a: ActionKind): string {
  switch (a) {
    case "notify":
      return t("Tell the user");
    case "quarantine":
      return t("Quarantine network");
    case "pause_work_apps":
      return t("Pause work apps (Android)");
    default:
      return t("Lock the device");
  }
}

/** Problems that stop a plan from being saved (the server checks the same). */
export function planProblems(steps: Step[]): string[] {
  const out: string[] = [];
  if (steps.length === 0) out.push(t("Add at least one step."));
  if (steps.length > 10) out.push(t("A plan has at most 10 steps."));
  for (const s of steps) {
    if (!Number.isInteger(s.after_hours) || s.after_hours < 0 || s.after_hours > 8760) out.push(t("Waits are 0 to 8760 hours (a year)."));
    if (s.vlan && !/^[A-Za-z0-9._-]{1,64}$/.test(s.vlan)) out.push(t("A network name has up to 64 letters, digits, dots, dashes or underscores."));
  }
  return [...new Set(out)];
}

function clean(steps: Step[]): Step[] {
  return steps.map((s) => ({
    after_hours: s.after_hours,
    action: s.action,
    ...(s.action === "notify" && s.message?.trim() ? { message: s.message.trim() } : {}),
    ...(s.action === "quarantine" && s.vlan?.trim() ? { vlan: s.vlan.trim() } : {}),
  }));
}

/** The steps in words, one per step, for the list of unsaved changes. */
export function planChanges(before: { enabled: boolean; steps: Step[] }, after: { enabled: boolean; steps: Step[] }): Change[] {
  const text = (s?: Step) => s && `${waitLabel(s.after_hours)}: ${[actionLabel(s.action), s.message, s.vlan].filter(Boolean).join(", ")}`;
  const [a, b] = [clean(before.steps), clean(after.steps)];
  const out: Change[] = before.enabled === after.enabled ? [] : [{ label: t("On"), from: before.enabled ? t("Yes") : t("No"), to: after.enabled ? t("Yes") : t("No") }];
  for (let i = 0; i < Math.max(a.length, b.length); i++) if (text(a[i]) !== text(b[i])) out.push({ label: t("Step {n}", { n: i + 1 }), from: text(a[i]), to: text(b[i]) });
  return out;
}

function PlanEditor({ group, plan, reload }: { group: Group; plan?: Plan; reload: () => void }) {
  const [steps, setSteps] = useState<Step[]>(plan?.steps ?? []);
  const [enabled, setEnabled] = useState(plan?.enabled ?? true);
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState(false);
  const problems = planProblems(steps);
  const saved = { enabled: plan?.enabled ?? true, steps: plan?.steps ?? [] };
  const changes = planChanges(saved, { enabled, steps });
  const url = `/device-groups/${group.id}/compliance-actions`;
  const change = (i: number, p: Partial<Step>) => setSteps(steps.map((s, j) => (j === i ? { ...s, ...p } : s)));

  async function save() {
    setBusy(true);
    setMsg(null);
    try {
      await api.put(url, { enabled, steps: clean(steps) });
      setMsg(t("Saved."));
      reload();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  }
  async function remove() {
    setBusy(true);
    try {
      await api.del(url);
      setSteps([]);
      setEnabled(true);
      reload();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <fieldset className="boxed">
      <legend className="label">{group.name}</legend>
      {steps.length === 0 && <p className="muted">{t("No actions: non-compliant devices are only reported.")}</p>}
      {steps.map((s, i) => (
        <div key={i} className="row steps">
          <label className="field">
            <span className="label">{t("Hours after it turned non-compliant")}</span>
            <input type="number" min={0} max={8760} value={s.after_hours} onChange={(e) => change(i, { after_hours: Number(e.target.value) })} />
          </label>
          <label className="field">
            <span className="label">{t("Action")}</span>
            <select value={s.action} onChange={(e) => change(i, { action: e.target.value as ActionKind })}>
              {(["notify", "quarantine", "pause_work_apps", "lock"] as ActionKind[]).map((a) => (
                <option key={a} value={a}>
                  {actionLabel(a)}
                </option>
              ))}
            </select>
          </label>
          {s.action === "notify" && (
            <label className="field grow">
              <span className="label">{t("Message (optional)")}</span>
              <input value={s.message ?? ""} maxLength={1000} onChange={(e) => change(i, { message: e.target.value })} />
            </label>
          )}
          {s.action === "pause_work_apps" && (
            <span className="muted">{t("Android phones only; the apps come back once the phone is compliant again.")}</span>
          )}
          {s.action === "quarantine" && (
            <label className="field">
              <span className="label">{t("Network (VLAN, optional)")}</span>
              <input value={s.vlan ?? ""} maxLength={64} onChange={(e) => change(i, { vlan: e.target.value })} />
            </label>
          )}
          <span className="muted">{waitLabel(s.after_hours)}</span>
          <button className="icon-only" title={t("Remove step")} aria-label={t("Remove step")} onClick={() => setSteps(steps.filter((_, j) => j !== i))}>
            <Trash2 size={16} aria-hidden="true" />
          </button>
        </div>
      ))}
      <div className="row">
        <button disabled={steps.length >= 10} onClick={() => setSteps([...steps, { after_hours: steps.length ? 72 : 0, action: "notify" }])}>
          <Plus size={16} aria-hidden="true" /> {t("Add step")}
        </button>
        <label className="check">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> {t("On")}
        </label>
        {plan && (
          <button disabled={busy} onClick={remove}>
            {t("Remove plan")}
          </button>
        )}
      </div>
      {steps.length > 0 && problems.map((p) => <Note key={p} tone="bad">{p}</Note>)}
      <SaveBar
        title={group.name}
        open={changes.length > 0}
        changes={changes}
        onDiscard={() => {
          setSteps(saved.steps);
          setEnabled(saved.enabled);
        }}
        busy={busy}
        msg={msg}
        onCloseMsg={() => setMsg(null)}
      >
        <button className="primary" disabled={busy || problems.length > 0} onClick={save}>
          {t("Save")}
        </button>
      </SaveBar>
    </fieldset>
  );
}

export function ComplianceActions() {
  const [data, err, reload] = useLoad<{ plans: Plan[]; devices: DeviceState[] }>("/compliance/actions");
  const [groups] = useLoad<Group[]>("/device-groups");
  const [msg, setMsg] = useState<Flash>(null);
  const groupName = (id?: string) => groups?.find((g) => g.id === id)?.name ?? "—";

  async function run() {
    try {
      const r = await api.post<{ notified: number; quarantined: number; apps_paused?: number; apps_resumed?: number; locked: number; released: number; failed: number }>(
        "/compliance/actions/run",
      );
      setMsg(
        t("Round done: {notified} told, {quarantined} quarantined, {paused} apps paused, {resumed} apps resumed, {locked} locked, {released} released, {failed} failed.", {
          ...r,
          paused: r.apps_paused ?? 0,
          resumed: r.apps_resumed ?? 0,
        }),
      );
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  }
  async function release(id: string) {
    try {
      await api.del(`/devices/${id}/quarantine`);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  }

  return (
    <>
      {err && <Note tone="bad">{err}</Note>}
      <Section title={t("Devices not compliant or in quarantine")} icon={ShieldOff}>
        <div className="row">
          <button onClick={run}>
            <Play size={16} aria-hidden="true" /> {t("Run now")}
          </button>
        </div>
        <Msg msg={msg} />
        {data && data.devices.length === 0 ? (
          <Empty icon={ShieldOff}>{t("No device is non-compliant or quarantined.")}</Empty>
        ) : (
          <Paged rows={data?.devices ?? []} list="complianceActionDevices">
            {(page) => (
              <table>
                <thead>
                  <tr>
                    <th>{t("Device")}</th>
                    <th>{t("Group")}</th>
                    <th>{t("Not compliant since")}</th>
                    <th>{t("Quarantine")}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {page.map((d) => (
                    <tr key={d.device_id}>
                      <td>
                        <ObjLink kind="device" id={d.device_id}>
                          {d.hostname ?? d.device_id}
                        </ObjLink>
                      </td>
                      <td>
                        <ObjLink kind="group" id={groups?.some((g) => g.id === d.device_group_id) ? d.device_group_id : null}>
                          {groupName(d.device_group_id)}
                        </ObjLink>
                      </td>
                      <td>{d.since ? fmtDateTime(d.since) : "—"}</td>
                      <td>
                        {d.quarantined_at
                          ? `${fmtDateTime(d.quarantined_at)}${d.quarantine_vlan ? ` · ${d.quarantine_vlan}` : ""} · ${d.quarantine_source === "manual" ? t("by hand") : t("by the plan")}`
                          : "—"}
                      </td>
                      <td>
                        {d.quarantined_at && (
                          <button onClick={() => release(d.device_id)}>
                            <Unlock size={16} aria-hidden="true" /> {t("Release")}
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Paged>
        )}
      </Section>
      <Section title={t("Actions per device group")} icon={Bell}>
        <p className="muted">
          {t(
            "Steps for devices that stay non-compliant: tell the user, move the device to a quarantine network, lock it. Each waits the hours you set after the device was first reported non-compliant; a device compliant again leaves quarantine by itself. Devices that report no compliance, such as an older agent, are never acted on.",
          )}
        </p>
        {(groups ?? []).map((g) => (
          <PlanEditor key={`${g.id}-${data?.plans.find((p) => p.device_group_id === g.id)?.updated_at ?? ""}`} group={g} plan={data?.plans.find((p) => p.device_group_id === g.id)} reload={reload} />
        ))}
      </Section>
      <Section title={t("Quarantine on the network")} icon={Network}>
        <p className="muted">
          {t(
            "MyDM doesn't change switches or access points itself. Your RADIUS server or network access control asks it, by MAC address, certificate or serial number, and puts quarantined devices in their network:",
          )}
        </p>
        <pre className="mono">{"GET /api/v1/nac/lookup?mac=00:1a:2b:3c:4d:5e\n{\"access\": \"quarantine\", \"vlan\": \"quarantine-99\", …}" /* i18n-ignore */}</pre>
        <p className="muted">
          {t("Give it an API token with the Read-only role. The Web admin guide has a FreeRADIUS example; GET /api/v1/nac/quarantined lists every quarantined device for systems that sync a list.")}
        </p>
        <p className="muted">
          <Lock size={14} aria-hidden="true" /> {t("A lock step locks the screen through the agent, like the Lock command.")}
        </p>
      </Section>
    </>
  );
}
