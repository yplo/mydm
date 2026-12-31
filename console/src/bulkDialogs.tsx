// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What can be done with the ticked apps of the catalog (docs/design/several-apps-at-once.md): add them to a
// policy, take them out of their policies, give them one approval rule, or deploy them urgently. Each is one
// request for all of them; the dialog then lists what became of every app that didn't go as asked.
import { useEffect, useId, useState, type ReactNode } from "react";
import { FileMinus, Plus, Send, ShieldCheck, Zap } from "lucide-react";
import { api } from "./api";
import { installOnlySource } from "./appUpdates";
import type { CatalogApp } from "./apps";
import { chosenApps, isWorkload, policyPlatforms, proposed, whereLive, type Choice, type Ticked } from "./bulkApps";
import { packageText } from "./feedPackage";
import { t, tn } from "./i18n";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { forApp, unconfirmed, type AppChoices } from "./appChoices";
import { canLeave, ModeChoice, type AppMode } from "./policyAppRow";
import { Dialog } from "./trackedApps";
import { Note, PlatformIcon, platformLabel, Status } from "./ui";

interface Result {
  app_id: string;
  name: string;
  status: string;
  error?: string;
}

/** The apps that weren't done, each with the reason. */
function Failures({ list, title }: { list: { app_id: string; name: string; error?: string }[]; title?: string }) {
  if (!list.length) return null;
  return (
    <div className="bulk-failures">
      <Note tone="bad">{title ?? tn(list.length, "{n} app was left out:", "{n} apps were left out:")}</Note>
      <ul>
        {list.map((r) => (
          <li key={r.app_id}>
            <strong>{r.name || r.app_id}</strong>: {r.error}
          </li>
        ))}
      </ul>
    </div>
  );
}

const names = (list: { name: string }[]) => [...new Set(list.map((a) => a.name))].join(", ");

/** "Windows · winget community · 7zip.7zip" of a package, for a list to choose from. */
const packageLabel = (a: CatalogApp) => [packageText(a), a.sources?.length && !a.sources[0].approved_version && t("No approved version yet")].filter(Boolean).join(" · ");

/** Whether an app can only be installed: its packages have no upgrade or App Store setting. */
const installOnly = (a: CatalogApp) => installOnlySource(a.sources?.[0]);

/** The mode one app gets: Alpine and FreeBSD packages, zip files, single programs and MSIX packages can only be installed. */
export function modeFor(a: CatalogApp, mode: string): string {
  return installOnly(a) ? "install" : mode;
}

/** Whether an app's setting can leave copies alone that MyDM didn't install: Windows and Linux packages. */
export const mayLeave = (a: CatalogApp, mode: string): boolean => canLeave(modeFor(a, mode)) && !installOnly(a) && a.platform !== "android";

/** Add the ticked apps to one policy. */
export function BulkAddDialog({ ticked, catalog, go, onClose, onDone }: { ticked: Ticked[]; catalog: CatalogApp[]; go: (r: string) => void; onClose: () => void; onDone: () => void }) {
  const [policies] = useLoad<{ id: string; name: string; managed_group_id?: string | null }[]>("/policies");
  const [policy, setPolicy] = useState("");
  const [mode, setMode] = useState("upgrade");
  const [leave, setLeave] = useState(false);
  const [version, setVersion] = useState<Partial<AppChoices>>({});
  const [choices, setChoices] = useState<Choice[]>(() => proposed(ticked, catalog, ""));
  const all = [...new Set(choices.flatMap((c) => c.platforms.map((p) => p.platform)))];
  const [platforms, setPlatforms] = useState<string[]>(all);
  const [move, setMove] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const [done, setDone] = useState<{ version?: number; results: Result[] } | null>(null);
  const name = policies?.find((p) => p.id === policy)?.name ?? "";
  const pickPolicy = (id: string) => {
    setPolicy(id);
    setDone(null);
    setMsg(null);
    const next = proposed(ticked, catalog, id);
    setChoices(next);
    const has = policyPlatforms(catalog, id).filter((p) => all.includes(p));
    setPlatforms(has.length ? has : all);
  };
  const chosen = chosenApps(choices, platforms);
  const workloads = ticked.flatMap((e) => e.apps).filter(isWorkload);
  const kinds = [...new Set(chosen.map((a) => a.platform))];
  const mixed = kinds.length > 1;
  const others = chosen.filter((a) => modeFor(a, mode) !== mode);
  const setChosen = (key: string, platform: string, chosen: string[]) => setChoices(choices.map((c) => (c.key !== key ? c : { ...c, platforms: c.platforms.map((p) => (p.platform === platform ? { ...p, chosen } : p)) })));
  const add = async () => {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.post<{ version?: number; groups_moved: number; results: Result[] }>("/apps/add-to-policy", {
        policy_id: policy,
        mode,
        when_approved: true,
        move_groups: move,
        apps: chosen.map((a) => ({ app_id: a.id, mode: modeFor(a, mode), leave_manual_copies: leave && mayLeave(a, mode), ...forApp(version, mode as AppMode, modeFor(a, mode) as AppMode, a.platform, mixed) })),
      });
      const count = (s: string) => r.results.filter((x) => x.status === s).length;
      setDone(r);
      setMsg(
        [
          r.version && tn(count("added"), "{n} app added to {policy} as version {version}.", "{n} apps added to {policy} as version {version}.", { policy: name, version: r.version }),
          r.groups_moved > 0 && tn(r.groups_moved, "{n} group has the new version.", "{n} groups have the new version."),
          !!r.version && r.groups_moved === 0 && t("Not live yet: devices get them once you assign the new version to a device group."),
          count("waiting") > 0 && tn(count("waiting"), "{n} app goes in once a version is approved.", "{n} apps go in once a version is approved."),
          count("has") > 0 && tn(count("has"), "{n} app was in the policy already.", "{n} apps were in the policy already."),
        ]
          .filter(Boolean)
          .join(" ") || null,
      );
      onDone();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog title={tn(ticked.length, "Add {n} app to a policy", "Add {n} apps to a policy")} onClose={onClose} wide>
      <label className="field">
        <span className="label">{t("Policy")}</span>
        <select value={policy} onChange={(e) => pickPolicy(e.target.value)} autoFocus>
          <option value="">{t("Choose a policy…")}</option>
          {(policies ?? [])
            .filter((p) => !p.managed_group_id)
            .map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
        </select>
      </label>
      {all.length > 1 && (
        <fieldset className="choices bulk-platforms">
          <legend>{t("Platforms")}</legend>
          {all.map((p) => (
            <label key={p} className="check">
              <input type="checkbox" checked={platforms.includes(p)} onChange={(e) => setPlatforms(e.target.checked ? [...platforms, p] : platforms.filter((x) => x !== p))} />{" "}
              <span>
                <PlatformIcon platform={p} size={14} /> {platformLabel(p)}
              </span>
            </label>
          ))}
        </fieldset>
      )}
      <div className="table-scroll bulk-list">
        <table>
          <thead>
            <tr>
              <th>{t("App")}</th>
              <th>{t("Package")}</th>
            </tr>
          </thead>
          <tbody>
            {choices.map((c) => (
              <tr key={c.key}>
                <td>
                  <strong>{c.name}</strong>
                </td>
                <td>
                  {c.platforms
                    .filter((p) => platforms.includes(p.platform))
                    .map((p) => (
                      <div key={p.platform} className="device-cell bulk-package">
                        <PlatformIcon platform={p.platform} size={14} />
                        {p.options.length === 1 || p.chosen.length > 1 ? (
                          <span className="small-text">{p.options.filter((o) => p.chosen.includes(o.id)).map(packageLabel).join("; ")}</span>
                        ) : (
                          <select aria-label={t("Package of {name} for {platform}", { name: c.name, platform: platformLabel(p.platform) })} value={p.chosen[0] ?? ""} onChange={(e) => setChosen(c.key, p.platform, e.target.value ? [e.target.value] : [])}>
                            {p.options.map((o) => (
                              <option key={o.id} value={o.id}>
                                {packageLabel(o)}
                              </option>
                            ))}
                            <option value="">{t("Leave out")}</option>
                          </select>
                        )}
                      </div>
                    ))}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <ModeChoice modes={["upgrade", "install", "store"]} value={mode} onChange={setMode} platforms={kinds.length ? kinds : platforms} androidApps={[...new Set(chosen.filter((a) => a.platform === "android").map((a) => a.name))]} choices={version} onChoices={setVersion} leave={leave} onLeave={setLeave} />
      {workloads.length > 0 && <Note>{t("Left out, because Helm charts and container images are managed on the device that runs them: {apps}", { apps: names(workloads) })}</Note>}
      {others.length > 0 && <Note>{t("Always installed, because their packages have no other way: {apps}", { apps: names(others) })}</Note>}
      <label className="check">
        <input type="checkbox" checked={move} onChange={(e) => setMove(e.target.checked)} />{" "}
        <span>{t("Give the new version to the device groups that have this policy now. Otherwise you assign it on the policy's page.")}</span>
      </label>
      <Msg msg={msg} />
      {done && <Failures list={done.results.filter((r) => r.status === "failed")} />}
      <div className="row">
        <button className="primary" disabled={!policy || busy || !chosen.length || !!done || unconfirmed(version, kinds)} onClick={() => void add()}>
          <Plus size={16} aria-hidden="true" /> {tn(chosen.length, "Add {n} package", "Add {n} packages")}
        </button>
        {done && (
          <button onClick={() => go(`policy/${policy}`)}>
            <Send size={16} aria-hidden="true" /> {t("Open {policy}", { policy: name })}
          </button>
        )}
        <button onClick={onClose}>{done ? t("Close") : t("Cancel")}</button>
      </div>
    </Dialog>
  );
}

interface PolicyLeft {
  policy_id: string;
  policy_name: string;
  apps: { app_id: string; name: string; uninstalls: boolean; waiting: boolean }[];
  groups: { id: string; name: string; devices: number; moves: boolean }[];
  version?: number;
  error?: string;
}

const devicesText = (n: number) => tn(n, "{n} device", "{n} devices");

/** What became of one policy: published, and on which device groups it is live. */
function LeftNow({ p, moved, go }: { p: PolicyLeft; moved: boolean; go: (r: string) => void }) {
  const { live, held } = whereLive(p.groups, moved);
  return (
    <div className="bulk-left">
      <strong>{p.policy_name}</strong> {p.version && <span className="muted small-text">v{p.version}</span>}
      {live.length > 0 && <div>{t("Live now: {groups}", { groups: names(live) })}</div>}
      {held.length > 0 && p.version && (
        <div className="warn-text">{t("Not live yet: {groups} keep the apps until you assign version {version}.", { groups: names(held), version: p.version })}</div>
      )}
      {p.groups.length === 0 && <div className="muted small-text">{t("No device group has this policy, so nothing changes on devices.")}</div>}
      {held.length > 0 && (
        <div>
          <button onClick={() => go(`policy/${p.policy_id}`)}>
            <Send size={16} aria-hidden="true" /> {t("Open {policy}", { policy: p.policy_name })}
          </button>
        </div>
      )}
    </div>
  );
}

/** Take the ticked apps out of the policies that have them, after showing which those are. */
export function BulkRemoveDialog({ ticked, go, onClose, onDone }: { ticked: Ticked[]; go: (r: string) => void; onClose: () => void; onDone: () => void }) {
  const ids = ticked.flatMap((e) => e.apps.map((a) => a.id));
  const [plan, setPlan] = useState<{ policies: PolicyLeft[] } | null>(null);
  const [off, setOff] = useState<string[]>([]);
  const [move, setMove] = useState(true);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const [done, setDone] = useState(false);
  useEffect(() => {
    let on = true;
    api
      .post<{ policies: PolicyLeft[] }>("/apps/remove-from-policies", { app_ids: ids, preview: true })
      .then((r) => on && setPlan(r))
      .catch((e) => on && setMsg(fail(e)));
    return () => {
      on = false;
    };
  }, []); // the dialog keeps the apps it opened with
  const able = plan?.policies.filter((p) => !p.error) ?? [];
  const chosen = able.filter((p) => !off.includes(p.policy_id));
  const uninstalled = [...new Map(chosen.flatMap((p) => p.apps.filter((a) => a.uninstalls)).map((a) => [a.app_id, a])).values()];
  const moving = chosen.flatMap((p) => p.groups.filter((g) => g.moves));
  const run = async () => {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.post<{ policies: PolicyLeft[] }>("/apps/remove-from-policies", { app_ids: ids, policy_ids: chosen.map((p) => p.policy_id), move_groups: move && moving.length > 0 });
      const ok = r.policies.filter((p) => !p.error);
      setPlan(r);
      setDone(true);
      if (ok.length) setMsg(tn(ok.length, "Removed and published in {n} policy.", "Removed and published in {n} policies."));
      onDone();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog title={tn(ticked.length, "Remove {n} app from its policies", "Remove {n} apps from their policies")} onClose={onClose} wide>
      {!plan && !msg && <p className="muted">{t("Loading…")}</p>}
      {plan && plan.policies.length === 0 && <Note>{t("No policy has these apps.")}</Note>}
      {plan && plan.policies.length > 0 && !done && (
        <>
          <div className="table-scroll bulk-list">
            <table>
              <thead>
                <tr>
                  <th />
                  <th>{t("Policy")}</th>
                  <th>{t("Apps that leave it")}</th>
                  <th>{t("Device groups")}</th>
                </tr>
              </thead>
              <tbody>
                {plan.policies.map((p) => (
                  <tr key={p.policy_id}>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={t("Remove from {policy}", { policy: p.policy_name })}
                        disabled={!!p.error}
                        checked={!p.error && !off.includes(p.policy_id)}
                        onChange={(e) => setOff(e.target.checked ? off.filter((x) => x !== p.policy_id) : [...off, p.policy_id])}
                      />
                    </td>
                    <td>
                      <strong>{p.policy_name}</strong>
                      {p.error && <div className="small-text bad-text">{p.error}</div>}
                    </td>
                    <td>
                      {names(p.apps.filter((a) => !a.waiting))}
                      {p.apps.some((a) => a.waiting) && <div className="muted small-text">{t("No longer waiting to go in: {apps}", { apps: names(p.apps.filter((a) => a.waiting)) })}</div>}
                    </td>
                    <td>{p.groups.length ? p.groups.map((g) => <div key={g.id}>{`${g.name} (${devicesText(g.devices)})`}{!g.moves && <div className="muted small-text">{t("Held on an older version: keeps the apps")}</div>}</div>) : <span className="muted">—</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Note>{t("Copies already on devices stay. MyDM no longer installs or updates these apps through the policies.")}</Note>
          {uninstalled.length > 0 && <Note tone="bad">{t("Devices uninstall {apps}, because the policy says so: \"Uninstall when this setting is removed\" is on.", { apps: names(uninstalled) })}</Note>}
          {moving.length > 0 && (
            <label className="check">
              <input type="checkbox" checked={move} onChange={(e) => setMove(e.target.checked)} />{" "}
              <span>{t("Give the new policy versions to these device groups now. Otherwise they keep the apps until you assign them.")}</span>
            </label>
          )}
        </>
      )}
      <Msg msg={msg} />
      {done && plan?.policies.filter((p) => !p.error).map((p) => <LeftNow key={p.policy_id} p={p} moved={move} go={go} />)}
      {done && <Failures title={t("Not changed:")} list={(plan?.policies ?? []).filter((p) => p.error).map((p) => ({ app_id: p.policy_id, name: p.policy_name, error: p.error }))} />}
      <div className="row">
        {!done && (
          <button className="danger" disabled={busy || !chosen.length} onClick={() => void run()}>
            <FileMinus size={16} aria-hidden="true" /> {tn(chosen.length, "Remove from {n} policy", "Remove from {n} policies")}
          </button>
        )}
        <button onClick={onClose}>{done || plan?.policies.length === 0 ? t("Close") : t("Cancel")}</button>
      </div>
    </Dialog>
  );
}

type Rule = "default" | "manual" | "after_quarantine" | "immediate";

/** Give the ticked apps the same approval rule. */
export function BulkRuleDialog({ ticked, onClose, onDone }: { ticked: Ticked[]; onClose: () => void; onDone: () => void }) {
  const apps = ticked.flatMap((e) => e.apps);
  const radio = useId();
  const [rule, setRule] = useState<Rule | "">("");
  const [sure, setSure] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const [done, setDone] = useState<Result[] | null>(null);
  const waiting = apps.reduce((n, a) => n + (a.sources?.[0]?.pending ?? 0), 0);
  const rules: { id: Rule; label: string; hint: ReactNode }[] = [
    { id: "default", label: t("Server setting"), hint: t("They follow Settings, App updates, also when it changes later.") },
    { id: "manual", label: t("Manual"), hint: t("A person approves every new version.") },
    { id: "after_quarantine", label: t("Automatic after the quarantine"), hint: t("New versions wait first, so a bad release can be withdrawn before your devices get it.") },
    { id: "immediate", label: t("Automatic straight away"), hint: t("New versions go to devices as soon as they are published, without a waiting time.") },
  ];
  const run = async () => {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.post<{ results: Result[] }>("/apps/approval-rule", { app_ids: apps.map((a) => a.id), rule });
      const n = r.results.filter((x) => x.status !== "failed").length;
      setDone(r.results);
      if (n) setMsg(tn(n, "{n} package has this rule now.", "{n} packages have this rule now."));
      onDone();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog title={tn(ticked.length, "Approval rule for {n} app", "Approval rule for {n} apps")} onClose={onClose}>
      <fieldset className="choices" disabled={!!done}>
        <legend>{t("New versions are approved")}</legend>
        {rules.map((r) => (
          <label key={r.id}>
            <input
              type="radio"
              name={radio}
              checked={rule === r.id}
              onChange={() => {
                setRule(r.id);
                setSure(false);
              }}
            />
            <span>
              <strong>{r.label}</strong>
              <span className="small-text muted mode-hint">{r.hint}</span>
            </span>
          </label>
        ))}
      </fieldset>
      {rule === "immediate" && !done && (
        <>
          <Note tone="bad">
            {t("Nobody checks these versions before devices install them. A faulty or tampered release reaches every device group that updates automatically within minutes. Only the malware scan, if one is set up, and versions marked for review still stop a release.")}
            {waiting > 0 && <> {tn(waiting, "{n} version that waits now is approved too.", "{n} versions that wait now are approved too.")}</>}
          </Note>
          <label className="check">
            <input type="checkbox" checked={sure} onChange={(e) => setSure(e.target.checked)} /> <span>{t("I want these apps to update without a check")}</span>
          </label>
        </>
      )}
      <Msg msg={msg} />
      {done && <Failures list={done.filter((r) => r.status === "failed")} />}
      <div className="row">
        {!done && (
          <button className={rule === "immediate" ? "danger" : "primary"} disabled={busy || !rule || (rule === "immediate" && !sure)} onClick={() => void run()}>
            <ShieldCheck size={16} aria-hidden="true" /> {t("Set rule")}
          </button>
        )}
        <button onClick={onClose}>{done ? t("Close") : t("Cancel")}</button>
      </div>
    </Dialog>
  );
}

interface UrgentGroup {
  id: string;
  name: string;
  devices: number;
  from?: string;
}

interface UrgentResult extends Result {
  version?: string;
  approves: boolean;
  in_quarantine: boolean;
  groups: UrgentGroup[];
  pinned: UrgentGroup[];
}

/** Deploy the newest versions of the ticked apps now, once. */
export function BulkUrgentDialog({ ticked, onClose, onDone }: { ticked: Ticked[]; onClose: () => void; onDone: () => void }) {
  const [plan, setPlan] = useState<{ results: UrgentResult[]; devices: number } | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const [done, setDone] = useState(false);
  useEffect(() => {
    let on = true;
    api
      .post<{ results: UrgentResult[]; devices: number }>("/apps/urgent", { apps: ticked.flatMap((e) => e.apps.map((a) => ({ app_id: a.id }))), preview: true })
      .then((r) => on && setPlan(r))
      .catch((e) => on && setMsg(fail(e)));
    return () => {
      on = false;
    };
  }, []); // the dialog keeps the apps it opened with
  const go = plan?.results.filter((r) => r.status === "deployed") ?? [];
  const current = plan?.results.filter((r) => r.status === "current") ?? [];
  const platform = new Map(ticked.flatMap((e) => e.apps.map((a) => [a.id, a.platform] as const)));
  const run = async () => {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.post<{ results: UrgentResult[]; devices: number }>("/apps/urgent", { apps: go.map((x) => ({ app_id: x.app_id, version: x.version })), reason });
      const n = r.results.filter((x) => x.status === "deployed").length;
      setPlan(r);
      setDone(true);
      if (n) setMsg([tn(n, "{n} app is being deployed.", "{n} apps are being deployed."), devicesText(r.devices)].join(" · "));
      onDone();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog title={tn(ticked.length, "Urgent deployment of {n} app", "Urgent deployment of {n} apps")} onClose={onClose} wide>
      {!plan && !msg && <p className="muted">{t("Loading…")}</p>}
      {plan && !done && (
        <>
          <p>{t("The newest version of each app is approved now, whatever is left of its quarantine, and goes to every group below at once. This happens once: the approval rules stay as they are.")}</p>
          {go.length > 0 && (
            <div className="table-scroll bulk-list">
              <table>
                <thead>
                  <tr>
                    <th>{t("App")}</th>
                    <th>{t("Version")}</th>
                    <th>{t("Device groups that get it")}</th>
                  </tr>
                </thead>
                <tbody>
                  {go.map((r) => (
                    <tr key={r.app_id}>
                      <td>
                        <strong>{r.name}</strong>
                        <div className="muted small-text">{platformLabel(platform.get(r.app_id) ?? "")}</div>
                      </td>
                      <td>
                        <span className="mono">{r.version}</span>
                        {r.approves && (
                          <div>
                            <Status value={r.in_quarantine ? "failed" : "pending"} label={r.in_quarantine ? t("Still in quarantine") : t("Not approved yet")} />
                          </div>
                        )}
                      </td>
                      <td>
                        {r.groups.map((g) => (
                          <div key={g.id}>
                            {g.name} ({devicesText(g.devices)}){g.from && <span className="muted small-text"> {t("from {version}", { version: g.from })}</span>}
                          </div>
                        ))}
                        {r.groups.length === 0 && <span className="muted">{t("No group has it in a policy: it is only approved.")}</span>}
                        {r.pinned.length > 0 && <div className="muted small-text">{t("Pinned, so left as they are: {groups}", { groups: names(r.pinned) })}</div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {current.length > 0 && <Note>{t("Nothing newer to deploy: {apps}", { apps: names(current.map((r) => ({ name: `${r.name} (${platformLabel(platform.get(r.app_id) ?? "")})` }))) })}</Note>}
          {go.length > 0 && (
            <label className="field">
              <span className="label">{t("Why can't it wait? (kept in the audit log)")}</span>
              <input value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} />
            </label>
          )}
        </>
      )}
      {plan && <Failures list={plan.results.filter((r) => r.status === "failed")} />}
      <Msg msg={msg} />
      <div className="row">
        {!done && go.length > 0 && (
          <button className="danger" disabled={busy || !reason.trim()} onClick={() => void run()}>
            <Zap size={16} aria-hidden="true" /> {tn(plan!.devices, "Deploy now to {n} device", "Deploy now to {n} devices")}
          </button>
        )}
        <button onClick={onClose}>{done || (plan && !go.length) ? t("Close") : t("Cancel")}</button>
      </div>
    </Dialog>
  );
}

