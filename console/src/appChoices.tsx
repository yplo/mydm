// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What a policy does with an older version, a newer version and an app someone uninstalled
// (docs/design/app-version-choices.md): the values in a setting, the default of each mode, and the
// choices with their full descriptions and Android's limits beside them.
import { useId, type ReactNode } from "react";
import type { Setting } from "./api";
import { t } from "./i18n";
import type { AppMode } from "./policyAppRow";
import { PlatformIcon, platformLabel } from "./ui";

export interface AppChoices {
  /** An older version: updated by itself, or when the person on the device asks for it. */
  when_older: "update" | "offer";
  /** A newer version: put back to the approved one, or left alone. */
  when_newer: "restore" | "keep";
  /** Someone uninstalls it: installed again, or uninstalling is blocked. */
  when_uninstalled: "reinstall" | "block";
  /** Confirmed that going back deletes the app's data on Android. Without it Android keeps the newer version. */
  android_data_loss?: boolean;
}
export type ChoiceKey = "when_older" | "when_newer" | "when_uninstalled";
export const CHOICE_KEYS: ChoiceKey[] = ["when_older", "when_newer", "when_uninstalled"];

const PLAY = "android.play_app@1";
const MSIX = "windows.msix_app@1";
const ARCHIVE = "windows.archive_app@1";
const only = (types: string[], type: string) => types.length > 0 && types.every((x) => x === type);

/** What a mode does where the setting names no choice, as agents did before there were any. Android
 * never went back to an older version: that deletes the app's data. */
export function defaultChoices(mode: AppMode, android: boolean, types: string[] = []): AppChoices {
  return {
    when_older: mode === "store" ? "offer" : "update",
    when_newer: android || only(types, MSIX) || (mode !== "install" && mode !== "vm") ? "keep" : "restore",
    when_uninstalled: "reinstall",
  };
}

/** Which choices a mode asks about: the same on every platform. */
export function asked(mode: AppMode | null): ChoiceKey[] {
  if (!mode || mode === "remove") return [];
  return CHOICE_KEYS.filter((k) => k !== "when_uninstalled" || mode === "install" || mode === "vm");
}

/** Which of them a setting of these types can hold. */
export function choicesFor(mode: AppMode | null, types: string[] = []): ChoiceKey[] {
  if (only(types, PLAY)) return mode === "install" ? ["when_uninstalled"] : [];
  return asked(mode).filter((k) => (k === "when_newer" ? !only(types, MSIX) : k === "when_uninstalled" ? !only(types, ARCHIVE) : true));
}

/** Why a platform can't do what an option says, and what it does instead. */
export function instead(o: ChoiceValue, platform: string, types: string[] = []): string | null {
  if (o === "offer" && platform === "freebsd") return t("There is no app store window, so updates install automatically.");
  if (o === "offer" && only(types, PLAY)) return t("Google Play updates its apps by itself.");
  if (o === "restore" && only(types, PLAY)) return t("Google Play only has the newest version, so it stays.");
  if (o === "restore" && only(types, MSIX)) return t("Windows can't put an older version of this kind of package over a newer one, so the newer version stays.");
  if (o === "block" && only(types, ARCHIVE)) return t("This app has no uninstaller. MyDM puts its files back when they are deleted.");
  return null;
}

/** What one platform does with the choices, where it can't do them all. */
export function onPlatform(made: Partial<AppChoices>, mode: AppMode, platform: string, mixed: boolean, types: string[] = []): AppChoices {
  const c = { ...defaultChoices(mode, platform === "android", types), ...made };
  if (platform === "android" && mixed && !made.android_data_loss) c.when_newer = "keep";
  if (instead(c.when_older, platform, types)) c.when_older = "update";
  if (instead(c.when_newer, platform, types)) c.when_newer = "keep";
  if (instead(c.when_uninstalled, platform, types)) c.when_uninstalled = "reinstall";
  return c;
}

type Value = Record<string, unknown>;
const isAndroid = (s: Setting) => s.type === "android.applications@1" || s.type === PLAY;
const mdmOf = (v: Value) => (v.mdm ?? {}) as Value;

/** The choices a setting makes, the mode's defaults filled in. */
export function choicesOf(s: Setting, mode: AppMode): AppChoices {
  const v = (s.value ?? {}) as Value;
  const at = isAndroid(s) ? mdmOf(v) : v;
  const d = defaultChoices(mode, isAndroid(s), [s.type]);
  const pick = <T extends string>(x: unknown, known: readonly T[], or: T): T => known.find((k) => k === x) ?? or;
  return {
    when_older: pick(at.when_older, ["update", "offer"], d.when_older),
    when_newer: pick(at.when_newer, ["restore", "keep"], d.when_newer),
    when_uninstalled: isAndroid(s) ? (at.uninstallBlocked === true ? "block" : "reinstall") : pick(at.when_uninstalled, ["reinstall", "block"], d.when_uninstalled),
  };
}

/** The choices somebody made in a setting; the others follow what happens where the app is missing. */
export function madeChoices(s: Setting): Partial<AppChoices> {
  const v = (s.value ?? {}) as Value;
  const at = isAndroid(s) ? mdmOf(v) : v;
  const made: Record<string, unknown> = {};
  for (const k of CHOICE_KEYS) {
    if (isAndroid(s) && k === "when_uninstalled") {
      if (at.uninstallBlocked === true) made[k] = "block";
    } else if ((OPTIONS[k] as readonly unknown[]).includes(at[k])) made[k] = at[k];
  }
  if (isAndroid(s) && at.downgrade_deletes_data === true) made.android_data_loss = true;
  return made as Partial<AppChoices>;
}

/** Whether these choices can't be saved yet: only Android apps, going back, and nobody confirmed that
 * their data is deleted. Among other platforms Android then keeps the newer version. */
export function unconfirmed(made: Partial<AppChoices>, platforms: string[]): boolean {
  return platforms.length > 0 && platforms.every((p) => p === "android") && made.when_newer === "restore" && !made.android_data_loss;
}

/** The setting with these choices besides the ones it makes. What nobody chose stays out, so a policy
 * nobody changed stays as it was, and so does what the mode doesn't have. */
export function withChoices(s: Setting, mode: AppMode | null, change: Partial<AppChoices> = {}): Setting {
  const has = choicesFor(mode, [s.type]);
  const android = isAndroid(s);
  const v = { ...((s.value ?? {}) as Value) };
  const at = android ? { ...mdmOf(v) } : v;
  const made = { ...madeChoices(s), ...change };
  for (const k of CHOICE_KEYS) {
    if (android && k === "when_uninstalled") {
      // An older setting of its own, also for apps in the app store: only an explicit choice changes it.
      if (change.when_uninstalled === "block") at.uninstallBlocked = true;
      else if (change.when_uninstalled) delete at.uninstallBlocked;
      continue;
    }
    delete at[k];
    if (has.includes(k) && made[k]) at[k] = made[k];
  }
  if (android) {
    delete at.downgrade_deletes_data;
    if (at.when_newer === "restore" && made.android_data_loss) at.downgrade_deletes_data = true;
  }
  return { ...s, value: android ? { ...v, ...(v.mdm || Object.keys(at).length ? { mdm: at } : {}) } : at };
}

/** What the screen shows for several apps, for one of them: only choices its own mode has, and an
 * Android app among others never goes back to an older version, which would delete its data. */
export function forApp(picked: Partial<AppChoices>, mode: AppMode, own: AppMode, platform: string, mixed: boolean): Partial<AppChoices> {
  const android = platform === "android";
  const all: Partial<AppChoices> = { ...picked };
  // The screen shows the defaults of `mode`; an app that gets another one is told where they differ.
  const [shown, mine] = [defaultChoices(mode, android), defaultChoices(own, android)];
  if (shown.when_older !== mine.when_older) all.when_older ??= shown.when_older;
  if (shown.when_newer !== mine.when_newer) all.when_newer ??= shown.when_newer;
  if (android && mixed && !all.android_data_loss) delete all.when_newer;
  if (!android) delete all.android_data_loss;
  if (!choicesFor(own).includes("when_uninstalled")) delete all.when_uninstalled;
  return all;
}

export function choiceTitle(k: ChoiceKey): string {
  switch (k) {
    case "when_older":
      return t("When a device has an older version");
    case "when_newer":
      return t("When a device has a newer version");
    case "when_uninstalled":
      return t("When someone uninstalls it");
  }
}

export const OPTIONS: { [K in ChoiceKey]: readonly AppChoices[K][] } = {
  when_older: ["update", "offer"],
  when_newer: ["restore", "keep"],
  when_uninstalled: ["reinstall", "block"],
};
export type ChoiceValue = AppChoices[ChoiceKey];

export function choiceLabel(o: ChoiceValue): string {
  switch (o) {
    case "update":
      return t("Update automatically");
    case "offer":
      return t("People update it");
    case "restore":
      return t("Go back to the approved version");
    case "keep":
      return t("Keep the newer version");
    case "reinstall":
      return t("Install it again");
    case "block":
      return t("Block uninstalling");
  }
}

/** What an option does on the device, in full. */
export function choiceText(o: ChoiceValue, mode: AppMode, android = false): string {
  switch (o) {
    case "update":
      return mode === "store"
        ? t("MyDM installs the approved version by itself on devices that already have the app, within the update times you set. Where the app is missing, people still choose it in the app store.")
        : t("MyDM installs the approved version by itself, within the update times you set. Nobody on the device has to do anything.");
    case "offer":
      if (mode === "upgrade")
        return t("Nothing changes by itself. On a device with an older version the app is listed in the app store with an Update button, and the person installs the update when it suits them. Devices without the app don't see it there. Until then the older version stays and the device still counts as meeting the policy.");
      return t("Nothing changes by itself. The approved version is shown as an update in the app store on the device, and the person installs it when it suits them. Until then the older version stays and the device still counts as meeting the policy.");
    case "restore":
      return android
        ? t("MyDM takes the newer version away and installs the approved one.")
        : t("MyDM installs the approved version in place of the newer one. The app's data usually stays, but the older version may not be able to read it.");
    case "keep":
      return t("MyDM does nothing. The newer version stays and the device still counts as meeting the policy. Updates go on once you approve a version that is newer than the one on the device.");
    case "reinstall":
      return t("People can uninstall the app, and MyDM installs it again the next time the device checks in.");
    case "block":
      return t("The usual ways to uninstall the app are closed. MyDM can still update it, and removes the block when the app leaves the policy or the device leaves MyDM. Someone with administrator rights can get round it: MyDM then installs the app again.");
  }
}

/** What differs on some platforms, for the platforms the choice is for. */
function notes(k: ChoiceKey, o: ChoiceValue, platforms: string[], mode: AppMode): { platform: string; text: string; strong?: boolean }[] {
  const all: { platform: string; text: string; strong?: boolean }[] = [];
  if (k === "when_older" && o === "update")
    all.push({ platform: "android", text: t("Installs silently on fully managed devices. In a work profile Android may ask the person to confirm; from Android 12 on, updates of apps MyDM installed go in silently.") });
  if (k === "when_older" && o === "offer") {
    all.push({ platform: "linux", text: t("Needs a desktop with the MyDM app. On servers and on Alpine, someone updates the package on the device.") });
  }
  if (o === "restore") all.push({ platform: "windows", text: t("Some installers refuse to go back. The newer version then stays, and the device reports the app as failed.") });
  if (o === "restore")
    all.push({ platform: "android", strong: true, text: t("Android can't put an older version over a newer one. MyDM uninstalls the app first, which deletes its data and sign-ins on this device, and then installs the approved version. It does this once for each newer version. Apps that came with the device keep the newer version, and so does every app in a work profile.") });
  if (o === "reinstall" && mode !== "store") all.push({ platform: "android", text: t("The app comes back without its data: uninstalling deleted it.") });
  if (o === "block") {
    all.push({ platform: "windows", text: t("The Uninstall button in Settings and Control Panel goes away.") });
    all.push({ platform: "linux", text: t("apt, dnf and yum refuse to remove the package. Alpine and SUSE have no such block, so there the app is installed again.") });
    all.push({ platform: "freebsd", text: t("The package is locked, so pkg refuses to remove it.") });
    all.push({ platform: "android", text: t("Uninstalling is switched off, on fully managed devices and in work profiles. On a personal phone people can still remove the whole work profile.") });
  }
  return all.filter((n) => platforms.includes(n.platform));
}

/** One platform's difference, beside the option it belongs to. */
export function PlatformNote({ platform, strong, children }: { platform: string; strong?: boolean; children: ReactNode }) {
  return (
    <span className={strong ? "platform-note strong" : "platform-note"}>
      <PlatformIcon platform={platform} size={14} />
      <span>
        <strong>{platformLabel(platform)}:</strong> {children}
      </span>
    </span>
  );
}

/** One question with its options, each with what it does and what differs on the platforms it is for.
 * An option only stays out of reach when none of them can do it. `unset` adds "Don't change", for
 * several apps at once. */
export function ChoiceField({ k, mode, made, value, platforms, types, androidApps, onChange, unset }: { k: ChoiceKey; mode: AppMode; made: Partial<AppChoices>; value: ChoiceValue | undefined; platforms: string[]; types?: string[]; androidApps?: string[]; onChange: (change: Partial<AppChoices>) => void; unset?: boolean }) {
  const name = useId();
  const mixed = platforms.length > 1 && platforms.includes("android");
  return (
    <fieldset className="choices version-choice">
      <legend>{choiceTitle(k)}</legend>
      {unset && (
        <label>
          <input type="radio" name={name} checked={value === undefined} onChange={() => onChange({ [k]: undefined })} />
          <span>
            <strong>{t("Don't change")}</strong>
          </span>
        </label>
      )}
      {OPTIONS[k].map((o) => {
        const not = platforms.map((p) => ({ p, why: instead(o, p, types) })).filter((x) => x.why);
        const none = not.length > 0 && not.length === platforms.length;
        return (
          <div key={o}>
            <label className={none ? "unavailable" : undefined}>
              <input type="radio" name={name} checked={value === o} disabled={none} onChange={() => onChange({ [k]: o })} />
              <span>
                <strong>{choiceLabel(o)}</strong>
                {!none && <span className="small-text muted mode-hint">{choiceText(o, mode, platforms.every((p) => p === "android"))}</span>}
                {not.map((x) => (
                  <PlatformNote key={x.p} platform={x.p} strong>
                    {t("not possible.")} {x.why}
                  </PlatformNote>
                ))}
                {notes(k, o, platforms.filter((p) => !not.some((x) => x.p === p)), mode).map((n) => (
                  <PlatformNote key={n.platform} platform={n.platform} strong={n.strong}>
                    {n.text}
                  </PlatformNote>
                ))}
              </span>
            </label>
            {o === "restore" && value === "restore" && platforms.includes("android") && !none && !not.some((x) => x.p === "android") && (
              <label className="android-too">
                <input type="checkbox" checked={!!made.android_data_loss} onChange={(e) => onChange({ android_data_loss: e.target.checked })} />
                <span>
                  <strong>{t("I understand that this deletes the app's data on Android devices")}</strong>
                  <span className="small-text muted mode-hint">
                    {mixed ? t("Android goes back only with this ticked. Without it, Android devices keep the newer version and the others go back.") : t("Needed before you can save this choice.")}
                    {androidApps?.length ? " " + t("Android apps: {apps}", { apps: androidApps.join(", ") }) : ""}
                  </span>
                </span>
              </label>
            )}
          </div>
        );
      })}
    </fieldset>
  );
}

/** All the choices a mode has: older and newer side by side, uninstalling under them. */
export function VersionChoices({ mode, types, platforms, androidApps, value, onChange }: { mode: AppMode; types?: string[]; /** Names for the confirmation, where several apps are changed at once. */ androidApps?: string[]; platforms: string[]; value: Partial<AppChoices>; onChange: (change: Partial<AppChoices>) => void }) {
  const d = defaultChoices(mode, platforms.every((p) => p === "android"), types);
  return (
    <div className="version-choices">
      {asked(mode).map((k) => (
        <ChoiceField key={k} k={k} mode={mode} platforms={platforms} types={types} androidApps={androidApps} made={value} value={value[k] ?? d[k]} onChange={onChange} />
      ))}
    </div>
  );
}
