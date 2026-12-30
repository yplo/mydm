// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What a policy does with an app on devices, as four questions that are the same on every platform
// (docs/design/app-version-choices.md): the answers in a setting, the form that asks them and the short
// text for lists.
import { useId, useRef, useState } from "react";
import type { Setting } from "./api";
import { asked, choiceTitle, choicesFor, choicesOf, defaultChoices, madeChoices, onPlatform, PlatformNote, VersionChoices, withChoices, type AppChoices, type ChoiceKey } from "./appChoices";
import { t } from "./i18n";
import { platformLabel } from "./ui";

/** What a policy does with an app on devices. */
export type AppMode = "install" | "upgrade" | "store" | "remove" | "vm";

const DESKTOP: Record<string, AppMode> = {
  "desktop.applications@1": "install",
  "desktop.app_upgrade@1": "upgrade",
  "desktop.store_app@1": "store",
};
const OWN_TYPE = ["linux.apk_package@1", "freebsd.pkg_package@1", "windows.msix_app@1", "windows.archive_app@1"];
const ANDROID: Partial<Record<AppMode, string>> = { install: "FORCE_INSTALLED", store: "AVAILABLE", remove: "BLOCKED" };

type Value = Record<string, unknown>;
const androidApp = (s: Setting) => s.type === "android.applications@1" || s.type === "android.play_app@1";

/** The mode the choices of a setting go by: virtual machine guests have them too. */
export const choiceMode = (s: Setting): AppMode | null => (s.type === "windows.vm_guest_app@1" ? "vm" : modeOf(s));

/** The mode of an app's setting; null for one the short row has no choice for (virtual machines,
 * shared runtimes, Android's rarer install types): it then only says what the setting does. */
export function modeOf(s: Setting): AppMode | null {
  const v = (s.value ?? {}) as Value;
  // Phones have no type for this one: offered, but only shown where the app is there.
  if (androidApp(s) && v.installType === "AVAILABLE" && (v.mdm as Value | undefined)?.when_missing === "nothing") return "upgrade";
  if (androidApp(s)) return (Object.keys(ANDROID) as AppMode[]).find((m) => ANDROID[m] === v.installType) ?? null;
  if (OWN_TYPE.includes(s.type)) return v.action === "remove" ? "remove" : "install";
  if (s.type === "desktop.applications@1" && v.action === "remove") return "remove";
  return DESKTOP[s.type] ?? null;
}

/** The modes this app's setting can change to. The agent can't remove what an EXE installed. */
export function modesFor(s: Setting): AppMode[] {
  const now = modeOf(s);
  if (!now) return [];
  if (OWN_TYPE.includes(s.type)) return ["install", "remove"];
  if (androidApp(s)) return ["upgrade", "store", "install", "remove"];
  const exe = (s.value as Value | null)?.format === "exe";
  return ["install", "upgrade", "store", ...(!exe || now === "remove" ? (["remove"] as const) : [])];
}

/** The setting with another mode: the package fields stay, only the setting type and what the mode
 * itself needs change, as mdm-api's add_app_setting makes them. */
export function withMode(s: Setting, mode: AppMode): Setting {
  return withChoices(modeOnly(s, mode), mode);
}

function modeOnly(s: Setting, mode: AppMode): Setting {
  const v = { ...((s.value ?? {}) as Value) };
  if (androidApp(s)) {
    const mdm = { ...((v.mdm ?? {}) as Value) };
    delete mdm.when_missing;
    if (mode === "upgrade") mdm.when_missing = "nothing";
    return { ...s, value: { ...v, installType: mode === "upgrade" ? "AVAILABLE" : ANDROID[mode], ...(v.mdm || mode === "upgrade" ? { mdm } : {}) } };
  }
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

/** What a policy does with an app, in a few words for lists. */
export function modeLabel(m: AppMode): string {
  switch (m) {
    case "install":
      return t("Installed automatically");
    case "upgrade":
      return t("Only where it is installed already");
    case "store":
      return t("Offered in the app store");
    case "remove":
      return t("Removed from devices");
    case "vm":
      return t("Installed on virtual machines");
  }
}

/** A mode as the answer to "When a device doesn't have the app". */
export function missingLabel(m: AppMode): string {
  switch (m) {
    case "install":
      return t("Install it automatically");
    case "upgrade":
      return t("Do nothing");
    case "store":
      return t("Offer it in the app store");
    case "vm":
      return t("Install it on virtual machines only");
    case "remove":
      return t("Uninstall the app from every device");
  }
}

export function modeHint(m: AppMode): string {
  switch (m) {
    case "install":
      return t("Every device gets the app by itself.");
    case "upgrade":
      return t("MyDM only looks after devices that have the app already. If someone installs it later, that device is looked after too.");
    case "store":
      return t("People choose the app in the app store. Nothing is installed until someone asks for it.");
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

/** What a device can hold when the policy arrives, for the table of what happens. */
export const APP_CASES = ["missing", "older", "newer", "uninstalled"] as const;
export type AppCase = (typeof APP_CASES)[number];

function caseLabel(c: AppCase): string {
  switch (c) {
    case "missing":
      return t("When a device doesn't have the app");
    case "older":
      return choiceTitle("when_older");
    case "newer":
      return choiceTitle("when_newer");
    case "uninstalled":
      return choiceTitle("when_uninstalled");
  }
}

type Compared = Exclude<AppMode, "remove">;

/** What the agent does in each case (agent/mdm-agent/src/plugins/applications.rs: `Applications` and
 * `AppUpgrade`; Android's AppInstaller). It goes by the version found, never by who installed the app. */
export function outcome(m: Compared, c: AppCase, choices: AppChoices = defaultChoices(m, false)): string {
  switch (c) {
    case "missing":
      return m === "vm" ? t("Installed on virtual machines only") : m === "install" ? t("Installed automatically") : m === "store" ? t("People install it") : t("Nothing happens");
    case "older":
      return choices.when_older === "offer" ? t("People update it") : t("Updated automatically");
    case "newer":
      return choices.when_newer === "restore" ? t("Back to the approved version") : t("Newer version stays");
    case "uninstalled":
      return m !== "install" && m !== "vm" ? t("Stays uninstalled") : choices.when_uninstalled === "block" ? t("Uninstalling is blocked") : t("Installed again");
  }
}

/** The situations as short row titles: the questions above say them in full. */
function caseTitle(c: AppCase): string {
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

const ASKS: Record<AppCase, keyof AppChoices | null> = { missing: null, older: "when_older", newer: "when_newer", uninstalled: "when_uninstalled" };

/** What the platforms do in one situation: what most of them do, and those that do something else. */
export function cellOf(mode: Compared, c: AppCase, choices: Partial<AppChoices>, platforms: string[], types?: string[]): { text: string; others: { platform: string; text: string }[] } {
  const mixed = platforms.length > 1;
  const all = platforms.map((p) => {
    const text = outcome(mode, c, onPlatform(choices, mode, p, mixed, types));
    return { platform: p, text: p === "linux" && text === t("Uninstalling is blocked") ? t("Uninstalling is blocked; on Alpine and openSUSE installed again") : text };
  });
  const count = (x: string) => all.filter((y) => y.text === x).length;
  const text = all.reduce((best, x) => (count(x.text) > count(best) ? x.text : best), all[0]?.text ?? "");
  return { text, others: all.filter((x) => x.text !== text) };
}

/** Every answer to the first question side by side, the chosen one marked: what devices then do in each
 * situation with the other answers given. `unset`: for several apps, where an answer may be left out. */
export function ModeTable({ modes, value, leave, choices, platforms, types, unset }: { modes: AppMode[]; value?: AppMode; leave: boolean; choices: Partial<AppChoices>; platforms: string[]; types?: string[]; unset?: boolean }) {
  const shown = ORDER.filter((m): m is Compared => modes.includes(m));
  const columns: (Compared | null)[] = unset ? [null, ...shown] : shown;
  const mark = (m: Compared | null) => (m === (value ?? null) ? "chosen" : undefined);
  const cell = (m: Compared | null, c: AppCase) => {
    const k = ASKS[c];
    const open = unset && (k ? !choices[k] && (m === null || asked(m).includes(k as ChoiceKey)) : m === null);
    if (open) return t("Not changed");
    const { text, others } = cellOf(m ?? "install", c, choices, platforms, types);
    return (
      <>
        {text}
        {others.map((x) => (
          <span key={x.platform} className="differs">
            {platformLabel(x.platform)}: {x.text}
          </span>
        ))}
      </>
    );
  };
  return (
    <div className="mode-outcome">
      <div className="table-scroll">
        <table className="mode-table">
          <caption>{t("What happens with these choices")}</caption>
          <thead>
            <tr>
              <th scope="col">{t("On the device")}</th>
              {columns.map((m) => (
                <th key={m ?? "-"} scope="col" className={mark(m)}>
                  {m ? missingLabel(m) : t("Don't change")}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {APP_CASES.map((c) => (
              <tr key={c}>
                <th scope="row">{caseTitle(c)}</th>
                {columns.map((m) => (
                  <td key={m ?? "-"} className={mark(m)}>
                    {cell(m, c)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="hint">{leave ? t("This is for copies MyDM installed; others stay as they are. An app that may update itself keeps its newer version.") : t("A copy that someone installed by hand is treated the same way. An app that may update itself keeps its newer version.")}</p>
    </div>
  );
}

/** The order of the answers, from the one that changes least. */
const ORDER: AppMode[] = ["upgrade", "store", "install", "vm"];

/** What happens with an app on devices, as one question for each situation. For the dialogs that add
 * an app to a policy and the places that change it there. */
export function ModeChoice({
  modes,
  value,
  onChange,
  platforms,
  types,
  androidApps,
  choices,
  onChoices,
  leave,
  onLeave,
}: {
  modes: AppMode[];
  value: string;
  onChange: (m: AppMode) => void;
  /** The platforms the choice is for: their limits are said beside the options. */
  platforms: string[];
  /** The setting types it is for, where one of them has fewer choices. */
  types?: string[];
  androidApps?: string[];
  /** The choices somebody made; the others follow the first answer. */
  choices: Partial<AppChoices>;
  onChoices: (c: Partial<AppChoices>) => void;
  leave: boolean;
  /** Without it the choice isn't offered: the package's setting type has no such field. */
  onLeave?: (on: boolean) => void;
}) {
  const name = useId();
  const [before, setBefore] = useState<AppMode>(modes.includes("install") ? "install" : (modes[0] ?? "install"));
  const removes = value === "remove";
  return (
    <>
      {!removes && (
        <>
          <fieldset className="choices">
            <legend>{caseLabel("missing")}</legend>
            {ORDER.filter((m) => m !== "vm" || modes.includes(m)).map((m) => (
              <label key={m} className={modes.includes(m) ? undefined : "unavailable"}>
                <input type="radio" name={name} checked={value === m} disabled={!modes.includes(m)} onChange={() => onChange(m)} />
                <span>
                  <strong>{missingLabel(m)}</strong>
                  <span className="small-text muted mode-hint">{modes.includes(m) ? modeHint(m) : t("Not possible: this kind of package can only be installed automatically.")}</span>
                  {m === "install" && platforms.includes("android") && (
                    <PlatformNote platform="android">{types?.includes("android.play_app@1") ? t("Google Play installs it: the person is asked until the app is there.") : t("Installs silently on fully managed devices. In a work profile Android may ask the person to confirm.")}</PlatformNote>
                  )}
                </span>
              </label>
            ))}
          </fieldset>
          <VersionChoices mode={value as AppMode} types={types} platforms={platforms} androidApps={androidApps} value={choices} onChange={(c) => onChoices({ ...choices, ...c })} />
          {onLeave && canLeave(value) && <LeaveCopies checked={leave} onChange={onLeave} />}
          <ModeTable modes={modes} value={value as AppMode} leave={leave && canLeave(value)} choices={choices} platforms={platforms} types={types} />
        </>
      )}
      {modes.includes("remove") && (
        <label className="leave-copies">
          <input type="checkbox" checked={removes} onChange={(e) => (e.target.checked ? (setBefore(value as AppMode), onChange("remove")) : onChange(before))} />
          <span>
            {missingLabel("remove")}
            <span className="small-text muted mode-hint">{modeHint("remove")}</span>
          </span>
        </label>
      )}
    </>
  );
}

/** A setting's answers as the dialogs show them, changing the setting. */
export function SettingChoice({ s, platforms, onChange }: { s: Setting; platforms: string[]; onChange: (s: Setting) => void }) {
  const mode = choiceMode(s);
  // An answer that another first answer doesn't have comes back with it.
  const made = useRef(madeChoices(s));
  if (!mode) return null;
  const modes = modesFor(s);
  return (
    <ModeChoice
      modes={modes.length ? modes : [mode]}
      value={mode}
      onChange={(m) => onChange(withChoices(withMode(s, m), m, made.current))}
      platforms={platforms}
      types={[s.type]}
      choices={madeChoices(s)}
      onChoices={(c) => {
        made.current = { ...made.current, ...c };
        onChange(withChoices(s, mode, c));
      }}
      leave={(s.value as Value | null)?.leave_manual_copies === true}
      onLeave={DESKTOP[s.type] ? (on) => onChange(withLeave(s, on)) : undefined}
    />
  );
}

/** What a setting does, in a few words: "Installed automatically, people update it". */
export function shortSummary(s: Setting): string {
  const mode = choiceMode(s);
  if (!mode) return "";
  if (mode === "remove") return modeLabel(mode);
  const c = choicesOf(s, mode);
  const has = choicesFor(mode, [s.type]);
  const d = defaultChoices(mode, s.type.startsWith("android."), [s.type]);
  return [
    s.type === "android.play_app@1" && mode === "install" ? t("People are asked to install it from Google Play") : modeLabel(mode),
    has.includes("when_older") && (c.when_older === "offer" ? t("people update it") : t("updates by itself")),
    has.includes("when_newer") && c.when_newer !== d.when_newer && (c.when_newer === "keep" ? t("newer versions stay") : t("goes back from newer versions")),
    has.includes("when_uninstalled") && c.when_uninstalled === "block" && t("uninstalling is blocked"),
  ]
    .filter(Boolean)
    .join(", ");
}
