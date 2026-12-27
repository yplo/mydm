// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Remove via policy (docs/design/remove-installed-apps.md): from an installed app to a policy that
// uninstalls it and keeps it uninstalled. The dialog asks the server for a preview first
// (`POST /api/v1/installed-apps/remove` with `dry_run`), which says what is reached and what stands
// in the way.
import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { Send, Trash2, X } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, Note } from "./ui";
import { t, tn } from "./i18n";

/** What the server says a removal does, or would do. */
export interface Removal {
  policy_name: string;
  version?: number;
  pattern?: string;
  reaches: { app_key: string; name: string; publisher?: string | null; devices: number; policy_devices: number }[];
  replaces: string[];
  conflicts: { policy_id: string; policy_name: string; group_name: string }[];
  already?: string;
  uninstallers?: { silent: number; asks: number; none: number; not_reported: number };
  suggested_switches: string[];
  /** The maker with a removal tool somebody at the PC can open. */
  removal_tool?: string;
  has_removal_tool?: boolean;
  /** A program known to refuse a silent removal. */
  wants_a_person?: boolean;
  asks_person?: boolean;
  groups: { id: string; name: string; version: number; moves: boolean }[];
  moved: number;
}

export interface RemovableApp {
  platform: string;
  app_key: string;
  name: string;
  /** Where the app came from: `os` is part of the system on Android. */
  source?: string | null;
}

/** Whether to offer the removal at all; the server refuses the rest with its reason. */
export function removable(a: RemovableApp): boolean {
  if (/^mydm([ -]|$)/i.test(a.name) || a.app_key === "net.yplo.mydm.agent") return false;
  if (a.platform === "android") return a.source !== "os";
  return a.platform === "windows" || /^(deb|rpm|pkg):/.test(a.app_key);
}

/** Whether the removal can be published as the preview stands. */
export function canRemove(p: Removal | null, switches: string[] = [], tool = false, ask = false): boolean {
  if (!p || p.conflicts.length > 0 || !switches.every(validSwitch)) return false;
  // A removal that is there already can still get switches, the maker's tool or the question to the person.
  return !p.already || switches.length > 0 || (tool && !p.has_removal_tool) || (ask && !p.asks_person);
}

/** A switch the server takes (`mdm_core::uninstall::valid_switch`). */
export function validSwitch(s: string): boolean {
  return /^[A-Za-z0-9_/=.:-]{1,64}$/.test(s);
}

export function splitSwitches(s: string): string[] {
  return s.split(/\s+/).filter(Boolean);
}

/** Whether some device may need switches: its uninstaller asks questions, or the agent is too old to say. */
export function needsSwitches(p: Removal): boolean {
  return !p.wants_a_person && !!p.uninstallers && (p.uninstallers.asks > 0 || (p.uninstallers.silent === 0 && p.uninstallers.not_reported > 0));
}

/** Whether to offer that the person at the PC uninstalls it. */
export function mayNeedPerson(p: Removal): boolean {
  return !!p.wants_a_person || !!p.asks_person || needsSwitches(p);
}

/** The button for a row of installed apps, with its dialog. */
export function RemoveAppButton({ app }: { app: RemovableApp }) {
  const [open, setOpen] = useState(false);
  if (!removable(app)) return null;
  return (
    <>
      <button onClick={() => setOpen(true)} title={t("Uninstall {name} from the devices of a policy, and keep it uninstalled", { name: app.name })}>
        <Trash2 size={16} aria-hidden="true" /> {t("Remove via policy")}
      </button>
      {open && createPortal(<RemoveAppDialog app={app} onClose={() => setOpen(false)} />, document.body)}
    </>
  );
}

/** Its dialog. */
export function RemoveAppDialog({ app, onClose }: { app: RemovableApp; onClose: () => void }) {
  const [policies] = useLoad<{ id: string; name: string; managed_group_id?: string | null }[]>("/policies");
  const [policy, setPolicy] = useState("");
  const [others, setOthers] = useState(false);
  const [move, setMove] = useState(true);
  const [silent, setSilent] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [tool, setTool] = useState(false);
  const [ask, setAsk] = useState(false);
  const [plan, setPlan] = useState<Removal | null>(null);
  const [done, setDone] = useState<Removal | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const body = { platform: app.platform, app_key: app.app_key, policy_id: policy, other_versions: others };
  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose(); // i18n-ignore
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onClose]);
  useEffect(() => {
    setPlan(null);
    setMsg(null);
    setConfirmed(false);
    if (!policy) return;
    let live = true;
    api
      .post<Removal>("/installed-apps/remove", { ...body, dry_run: true })
      .then((r) => live && (setPlan(r), setTool(false), setAsk(!!r.wants_a_person), setSilent(r.suggested_switches.join(" "))))
      .catch((e) => live && setMsg(fail(e)));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [policy, others]);
  const remove = async () => {
    setBusy(true);
    try {
      setDone(await api.post<Removal>("/installed-apps/remove", { ...body, switches, removal_tool: tool && !!plan?.removal_tool, ask_person: ask && !!plan && mayNeedPerson(plan), replace: true, move_groups: move && moving.length > 0 }));
      setMsg(null);
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  // Only confirmed switches are sent: the agent then runs the program's own uninstaller with them.
  const switches = confirmed ? splitSwitches(silent) : [];
  const moving = plan?.groups.filter((g) => g.moves) ?? [];
  const behind = plan?.groups.filter((g) => !g.moves) ?? [];
  const names = (list: { name: string }[]) => list.map((g) => g.name).join(", ");
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={t("Remove {name} through a policy", { name: app.name })} onClick={(e) => e.stopPropagation()}>
        <header className="row">
          <h2>{t("Remove {name} through a policy", { name: app.name })}</h2>
          <button className="icon-only" aria-label={t("Close")} onClick={onClose}>
            <X size={16} aria-hidden="true" />
          </button>
        </header>
        {done ? (
          <>
            <Note tone="ok">
              {t("Version {version} of {policy} removes {name}.", { version: done.version ?? "", policy: done.policy_name, name: app.name })}{" "}
              {done.moved > 0
                ? tn(done.moved, "{n} group has it now: its devices uninstall the app at their next sync.", "{n} groups have it now: their devices uninstall the app at their next sync.")
                : t("Nothing is uninstalled until you give a device group this version, on the policy's page.")}
            </Note>
            <div className="row">
              <InnerLink className="button" href={`#/policy/${policy}`}>
                <Send size={16} aria-hidden="true" /> {t("Open {policy}", { policy: done.policy_name })}
              </InnerLink>
              <button onClick={onClose}>{t("Close")}</button>
            </div>
          </>
        ) : (
          <>
            <p className="hint">
              {t("Devices with the policy uninstall the app, and uninstall it again if someone puts it back. Taking the entry out of the policy later doesn't reinstall it.")}
              {app.platform === "linux" || app.platform === "freebsd" ? ` ${t("Packages that need it are removed with it.")}` : ""}
            </p>
            <label className="field">
              <span className="label">{t("Policy")}</span>
              <select value={policy} onChange={(e) => setPolicy(e.target.value)} autoFocus>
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
            {app.platform === "windows" && (
              <label className="check">
                <input type="checkbox" checked={others} onChange={(e) => setOthers(e.target.checked)} /> {t("Also other versions, when the name contains the version")}
              </label>
            )}
            {plan && (
              <>
                {plan.pattern && (
                  <p className="small-text">
                    {t("Installed name it looks for:")} <span className="mono">{plan.pattern}</span>
                  </p>
                )}
                <ul className="small-text">
                  {plan.reaches.map((r) => (
                    <li key={r.app_key}>
                      <strong>{r.name}</strong>: {tn(r.policy_devices, "{n} device with this policy has it", "{n} devices with this policy have it")}
                      {r.devices > r.policy_devices ? `, ${t("{n} in all", { n: r.devices })}` : ""}
                    </li>
                  ))}
                </ul>
                {needsSwitches(plan) && (
                  <fieldset>
                    <legend>{t("This program's uninstaller asks questions")}</legend>
                    <p className="hint">
                      {t("It registered no silent uninstaller, so the program stays unless you say which switches make its own one silent.")}
                    </p>
                    <label className="check">
                      <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />{" "}
                      {t("Run its uninstaller as SYSTEM with these switches")}
                    </label>
                    <label className="field">
                      <span className="label">{t("Switches")}</span>
                      <input className="mono" value={silent} disabled={!confirmed} placeholder="/S" onChange={(e) => setSilent(e.target.value)} />
                    </label>
                    {confirmed && !switches.every(validSwitch) && (
                      <Note tone="bad">{t("Separate switches with spaces; each has only letters, digits and - _ / = . :")}</Note>
                    )}
                    <p className="hint">
                      {t("Devices run it only when the program is installed for the whole PC and ordinary users can't change its files. Devices with an older agent report that the program stays.")}
                    </p>
                  </fieldset>
                )}
                {mayNeedPerson(plan) && (
                  <fieldset>
                    <legend>{t("Uninstalled by the person at the PC")}</legend>
                    {plan.wants_a_person && <p className="hint">{t("This program refuses to be removed silently.")}</p>}
                    <label className="check">
                      <input type="checkbox" checked={ask || !!plan.asks_person} disabled={!!plan.asks_person} onChange={(e) => setAsk(e.target.checked)} />{" "}
                      {t("Where it can't be removed silently, ask the person at the PC to uninstall it")}
                    </label>
                    <p className="hint">
                      {t("They get a message and open the program's own uninstaller from the MyDM menu. Windows asks for an administrator first. MyDM then checks that the program is gone.")}
                    </p>
                  </fieldset>
                )}
                {plan.removal_tool && (
                  <fieldset>
                    <legend>{t("{maker}'s removal tool", { maker: plan.removal_tool })}</legend>
                    <label className="check">
                      <input type="checkbox" checked={tool || !!plan.has_removal_tool} disabled={!!plan.has_removal_tool} onChange={(e) => setTool(e.target.checked)} />{" "}
                      {t("Offer {maker}'s own removal tool instead, for when its uninstaller fails", { maker: plan.removal_tool })}
                    </label>
                    <p className="hint">
                      {t("They get a message, open the tool from the MyDM menu and follow it. Windows asks for an administrator first. MyDM then checks that the program is gone.")}
                    </p>
                  </fieldset>
                )}
                {(plan.uninstallers?.none ?? 0) > 0 && (
                  <Note>{tn(plan.uninstallers!.none, "{n} device has it without any uninstaller, so it stays there.", "{n} devices have it without any uninstaller, so it stays there.")}</Note>
                )}
                {plan.already && <Note>{t("This policy removes the app already.")}</Note>}
                {plan.conflicts.map((c) => (
                  <Note key={c.policy_id} tone="bad">
                    {t("The policy {policy} installs this app on {group}. Take it out there first, or devices would install and remove it in turns.", { policy: c.policy_name, group: c.group_name })}{" "}
                    <InnerLink href={`#/policy/${c.policy_id}`}>{t("Open {policy}", { policy: c.policy_name })}</InnerLink>
                  </Note>
                ))}
                {plan.replaces.length > 0 && <Note>{t("This policy installs or updates the app today. That entry is taken out.")}</Note>}
                {moving.length > 0 && (
                  <label className="check">
                    <input type="checkbox" checked={move} onChange={(e) => setMove(e.target.checked)} /> {t("Apply it now to: {groups}", { groups: names(moving) })}
                  </label>
                )}
                {behind.length > 0 && <Note>{t("These groups have an older version of the policy and keep it: {groups}. Move them on the policy's page.", { groups: names(behind) })}</Note>}
                {plan.groups.length === 0 && <Note>{t("No device group has this policy yet. Assign it on the policy's page afterwards.")}</Note>}
              </>
            )}
            <div className="row">
              <button className="danger" disabled={busy || !canRemove(plan, switches, tool, ask && !!plan && mayNeedPerson(plan))} onClick={() => void remove()}>
                <Trash2 size={16} aria-hidden="true" /> {t("Remove app")}
              </button>
              <button onClick={onClose}>{t("Cancel")}</button>
            </div>
          </>
        )}
        <Msg msg={msg} />
      </div>
    </div>
  );
}
