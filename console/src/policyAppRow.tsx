// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A tracked app in the policy editor as one short row (docs/design/app-lifecycle-and-internal-app-store.md,
// "Console flow"): the app holds its details, package and approval, so the policy only chooses what
// happens on devices. Everything else of the setting stays behind Advanced.
import { useId, type ReactNode } from "react";
import { Trash2 } from "lucide-react";
import type { Setting } from "./api";
import type { CatalogApp } from "./apps";
import { AppIcon } from "./appIcon";
import { PackageName } from "./feedPackage";
import { t, tn } from "./i18n";
import { InnerLink } from "./ui";

/** What a policy does with an app on devices. */
export type AppMode = "install" | "upgrade" | "store" | "remove" | "vm";

const DESKTOP: Record<string, AppMode> = {
  "desktop.applications@1": "install",
  "desktop.app_upgrade@1": "upgrade",
  "desktop.store_app@1": "store",
};
const OWN_TYPE = ["linux.apk_package@1", "freebsd.pkg_package@1", "windows.msix_app@1"];
const ANDROID: Partial<Record<AppMode, string>> = { install: "FORCE_INSTALLED", store: "AVAILABLE", remove: "BLOCKED" };

type Value = Record<string, unknown>;

/** The mode of an app's setting; null for one the short row has no choice for (virtual machines,
 * shared runtimes, Android's rarer install types): it then only says what the setting does. */
export function modeOf(s: Setting): AppMode | null {
  const v = (s.value ?? {}) as Value;
  if (s.type === "android.applications@1") return (Object.keys(ANDROID) as AppMode[]).find((m) => ANDROID[m] === v.installType) ?? null;
  if (OWN_TYPE.includes(s.type)) return v.action === "remove" ? "remove" : "install";
  if (s.type === "desktop.applications@1" && v.action === "remove") return "remove";
  return DESKTOP[s.type] ?? null;
}

/** The modes this app's setting can change to. The agent can't remove what an EXE installed. */
export function modesFor(s: Setting): AppMode[] {
  const now = modeOf(s);
  if (!now) return [];
  if (OWN_TYPE.includes(s.type)) return ["install", "remove"];
  if (s.type === "android.applications@1") return ["install", "store", "remove"];
  const exe = (s.value as Value | null)?.format === "exe";
  return ["install", "upgrade", "store", ...(!exe || now === "remove" ? (["remove"] as const) : [])];
}

/** The setting with another mode: the package fields stay, only the setting type and what the mode
 * itself needs change, as mdm-api's add_app_setting makes them. */
export function withMode(s: Setting, mode: AppMode): Setting {
  const v = { ...((s.value ?? {}) as Value) };
  if (s.type === "android.applications@1") return { ...s, value: { ...v, installType: ANDROID[mode] } };
  if (OWN_TYPE.includes(s.type)) return { ...s, value: { ...v, action: mode } };
  delete v.action;
  delete v.detect;
  // Only installing and upgrading change what is there already.
  if (mode === "store" || mode === "remove") {
    delete v.leave_manual_copies;
    delete v.remove_user_copies;
  }
  if (mode === "store") return { ...s, type: "desktop.store_app@1", value: v };
  if (mode === "upgrade") {
    delete v.uninstall_on_removal;
    const names = [v.display_name, v.name].filter((n): n is string => typeof n === "string" && n !== "");
    v.detect = { display_names: [...new Set(names)], match: "prefix", ...(v.package_name ? { package_name: v.package_name } : {}) };
    return { ...s, type: "desktop.app_upgrade@1", value: v };
  }
  return { ...s, type: "desktop.applications@1", value: { ...v, action: mode } };
}

export function modeLabel(m: AppMode): string {
  switch (m) {
    case "install":
      return t("Install everywhere");
    case "upgrade":
      return t("Upgrade where installed");
    case "store":
      return t("Offer in the app store");
    case "remove":
      return t("Remove from devices");
    case "vm":
      return t("Virtual machines only");
  }
}

/** What a mode does on a device that has the app and on one that doesn't, in a line. */
export function modeHint(m: AppMode): string {
  switch (m) {
    case "install":
      return t("Devices without the app get it. Devices with an older version are updated automatically.");
    case "upgrade":
      return t("Devices with an older version are updated automatically. Devices without the app don't get it.");
    case "store":
      return t("Nothing happens automatically. People install the app from the app store, and later its updates.");
    case "remove":
      return t("Devices with the app uninstall it. Devices without it don't change.");
    case "vm":
      return t("Virtual machines on the matching hypervisor get the app and its updates. Other devices don't.");
  }
}

/** Whether a setting of this mode can leave copies alone that MyDM didn't install
 * (docs/design/leave-manual-copies.md): only what installs or upgrades by itself changes them. */
export const canLeave = (m: string | null): boolean => m === "install" || m === "upgrade";

/** The setting with copies that MyDM didn't install left alone, or not. */
export function withLeave(s: Setting, leave: boolean): Setting {
  const v = { ...((s.value ?? {}) as Value) };
  delete v.leave_manual_copies;
  return { ...s, value: leave ? { ...v, leave_manual_copies: true } : v };
}

function LeaveCopies({ checked, onChange }: { checked: boolean; onChange: (on: boolean) => void }) {
  return (
    <label className="leave-copies">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        {t("Leave copies installed by hand alone")}
        <span className="small-text muted mode-hint">{t("Where someone else installed the app, it stays as it is. Needs the newest MyDM agent; older ones still update it.")}</span>
      </span>
    </label>
  );
}

/** What a device can hold when the policy arrives, for the table that compares the modes. */
export const APP_CASES = ["missing", "older", "newer", "uninstalled"] as const;
export type AppCase = (typeof APP_CASES)[number];

function caseLabel(c: AppCase): string {
  switch (c) {
    case "missing":
      return t("App is missing");
    case "older":
      return t("Older version");
    case "newer":
      return t("Newer version");
    case "uninstalled":
      return t("Someone uninstalls it");
  }
}

/** The modes the table compares: the others only narrow one of these to some devices. */
const COMPARED = ["upgrade", "install", "store"] as const;
type Compared = (typeof COMPARED)[number];

/** What the agent does in each case (agent/mdm-agent/src/plugins/applications.rs: `Applications` and
 * `AppUpgrade`). It goes by the version found, never by who installed the app. */
export function outcome(m: Compared, c: AppCase): string {
  switch (c) {
    case "missing":
      return m === "install" ? t("Installed automatically") : m === "store" ? t("People install it") : t("Nothing happens");
    case "older":
      return m === "store" ? t("People update it") : t("Updated automatically");
    case "newer":
      return m === "install" ? t("Back to the policy's version") : t("Left alone");
    case "uninstalled":
      return m === "install" ? t("Installed again") : t("Stays uninstalled");
  }
}

/** The modes side by side, the chosen one marked. */
function ModeTable({ modes, value, leave }: { modes: AppMode[]; value: string; leave: boolean }) {
  const shown = COMPARED.filter((m) => modes.includes(m));
  if (shown.length < 2) return null;
  const mark = (m: AppMode) => (m === value ? "chosen" : undefined);
  return (
    <>
      <div className="table-scroll">
        <table className="mode-table">
          <thead>
            <tr>
              <th scope="col">{t("On the device")}</th>
              {shown.map((m) => (
                <th key={m} scope="col" className={mark(m)}>
                  {modeLabel(m)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {APP_CASES.map((c) => (
              <tr key={c}>
                <th scope="row">{caseLabel(c)}</th>
                {shown.map((m) => (
                  <td key={m} className={mark(m)}>
                    {outcome(m, c)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="hint">{leave ? t("This is for copies MyDM installed; others stay as they are. An app that may update itself keeps its newer version.") : t("A copy that someone installed by hand is treated the same way. An app that may update itself keeps its newer version.")}</p>
    </>
  );
}

/** The choice of a mode with what each does beside it, for the dialogs that add an app to a policy. */
export function ModeChoice({ modes, value, onChange, leave, onLeave }: { modes: AppMode[]; value: string; onChange: (m: AppMode) => void; leave: boolean; /** Without it the choice isn't offered: the package's setting type has no such field. */ onLeave?: (on: boolean) => void }) {
  const name = useId();
  return (
    <fieldset className="choices">
      <legend>{t("On devices")}</legend>
      {modes.map((m) => (
        <label key={m}>
          <input type="radio" name={name} checked={value === m} onChange={() => onChange(m)} />
          <span>
            <strong>{modeLabel(m)}</strong>
            <span className="small-text muted mode-hint">{modeHint(m)}</span>
          </span>
        </label>
      ))}
      <ModeTable modes={modes} value={value} leave={leave && canLeave(value)} />
      {onLeave && canLeave(value) && <LeaveCopies checked={leave} onChange={onLeave} />}
    </fieldset>
  );
}

/** One tracked app's setting. `children` is the full form, shown behind Advanced; `fallback` says
 * what a setting without a choice of modes does. */
export function PolicyAppRow({ s, app, state, fallback, onChange, onRemove, children }: { s: Setting; app: CatalogApp; state: string; fallback: string; onChange: (s: Setting) => void; onRemove: () => void; children: ReactNode }) {
  const src = app.sources?.[0];
  const mode = modeOf(s);
  const version = (s.value as Value | null)?.version;
  return (
    <>
      <div className="policy-app-row">
        <AppIcon appId={app.id} sha={app.icon_sha256} size={28} />
        <div className="policy-app-name">
          <InnerLink href={`#/app/${app.id}`}>
            <strong>{app.name}</strong>
          </InnerLink>
          <div className="small-text">
            <PackageName app={app} />
          </div>
          <div className="small-text muted">
            {[typeof version === "string" && version ? version : src?.approved_version, state, (src?.pending ?? 0) > 0 && tn(src!.pending, "{n} waiting", "{n} waiting")].filter(Boolean).join(" · ")}
          </div>
        </div>
        {mode ? (
          <select aria-label={t("What happens with {name} on devices", { name: app.name })} value={mode} onChange={(e) => onChange(withMode(s, e.target.value as AppMode))}>
            {modesFor(s).map((m) => (
              <option key={m} value={m}>
                {modeLabel(m)}
              </option>
            ))}
          </select>
        ) : (
          <span>{fallback}</span>
        )}
        <button className="icon-only" title={t("Remove from this policy (publish to apply)")} aria-label={t("Remove {name} from this policy", { name: app.name })} onClick={onRemove}>
          <Trash2 aria-hidden="true" />
        </button>
        {mode && <div className="small-text muted mode-hint">{modeHint(mode)}</div>}
        {canLeave(mode) && DESKTOP[s.type] && <LeaveCopies checked={(s.value as Value | null)?.leave_manual_copies === true} onChange={(on) => onChange(withLeave(s, on))} />}
      </div>
      <details>
        <summary>{t("Advanced")}</summary>
        {children}
      </details>
    </>
  );
}
