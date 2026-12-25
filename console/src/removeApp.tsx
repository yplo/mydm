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
export function canRemove(p: Removal | null): boolean {
  return !!p && !p.already && p.conflicts.length === 0;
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

function RemoveAppDialog({ app, onClose }: { app: RemovableApp; onClose: () => void }) {
  const [policies] = useLoad<{ id: string; name: string; managed_group_id?: string | null }[]>("/policies");
  const [policy, setPolicy] = useState("");
  const [others, setOthers] = useState(false);
  const [move, setMove] = useState(true);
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
    if (!policy) return;
    let live = true;
    api
      .post<Removal>("/installed-apps/remove", { ...body, dry_run: true })
      .then((r) => live && setPlan(r))
      .catch((e) => live && setMsg(fail(e)));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [policy, others]);
  const remove = async () => {
    setBusy(true);
    try {
      setDone(await api.post<Removal>("/installed-apps/remove", { ...body, replace: true, move_groups: move && moving.length > 0 }));
      setMsg(null);
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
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
              <button className="danger" disabled={busy || !canRemove(plan)} onClick={() => void remove()}>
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
