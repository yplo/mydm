// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A reinstall that starts the computer from the network by itself, once (UEFI's BootNext): the
// choice on the Reinstall page, why a computer can't do it, and where the start stands
// (GET /api/v1/devices/{id}/reinstall).

import { Note } from "./ui";
import { t } from "./i18n";

export interface ReinstallView {
  armed_until: string | null;
  obstacle: string | null;
  obstacle_text: string | null;
  entry: { number: string; name: string; ip?: number; mac?: string } | null;
  reported_at: string | null;
  network_start: { state: string; restart: string; detail: string | null; asked_at: string } | null;
}

/** `now`: MyDM restarts it; `next`: from the network at its next restart; `hand`: somebody starts it. */
export type StartChoice = "now" | "next" | "hand";

/** What a choice adds to the request; by hand is the plain reinstall of older releases. */
export function startBody(c: StartChoice) {
  return c === "hand" ? {} : { network_start: true, restart: c === "now" ? "now" : "never" };
}

/** Until the page knows that this computer can, somebody starts it by hand; also for a role that may
 * not wipe devices, since nobody at the computer could stop it. */
export function usableChoice(c: StartChoice, v: ReinstallView | null, canWipe: boolean): StartChoice {
  return canWipe && v && !v.obstacle ? c : "hand";
}

export function obstacleText(o: string): string {
  switch (o) {
    case "not_reported":
      return t("The agent hasn't told MyDM yet whether this computer can start from the network by itself. Update the agent if it is older than the server.");
    case "legacy_bios":
      return t("This computer starts through an older BIOS, which has no way to choose the next start.");
    case "secure_boot":
      return t("Secure Boot is on, and MyDM's network boot doesn't work with it yet. Turn Secure Boot off in the firmware setup for the reinstall.");
    case "no_network_entry":
      return t("This computer's firmware offers no network boot. Turn on network boot (PXE) in its setup, then start the computer again.");
    default:
      return t("The agent could not read this computer's firmware settings.");
  }
}

export function confirmText(c: StartChoice): string {
  if (c === "now")
    return t(
      "The computer restarts in a minute. Then this device's disk is erased and its OS reinstalled. Its group, name, policies, apps and accounts come back; user files do not. Continue?",
    );
  if (c === "next")
    return t(
      "The next time this computer restarts, its disk is erased and its OS reinstalled. Its group, name, policies, apps and accounts come back; user files do not. Continue?",
    );
  return t(
    "At its next network boot this device's disk is erased and its OS reinstalled. Its group, name, policies, apps and accounts come back; user files do not. Continue?",
  );
}

export function buttonText(c: StartChoice): string {
  if (c === "now") return t("Restart and reinstall now");
  if (c === "next") return t("Reinstall at the next restart");
  return t("Reinstall at next network boot");
}

/** Where an armed reinstall stands, and what to do. */
export function startStatus(v: ReinstallView): { tone: "info" | "bad"; text: string } {
  const s = v.network_start;
  switch (s?.state) {
    case "waiting":
      return { tone: "info", text: t("Waiting for the device to connect. It then starts from the network by itself.") };
    case "set":
      return {
        tone: "info",
        text: s.restart === "now" ? t("The device restarts and starts from the network.") : t("The next restart starts this device from the network."),
      };
    case "missed":
      return {
        tone: "bad",
        text: t("The device restarted but didn't reach MyDM's boot menu. Check the network cable and your router's network boot settings, then cancel and try again."),
      };
    case "failed":
      return {
        tone: "bad",
        text: t("The device could not set the start from the network: {reason}. Start it from the network by hand.", { reason: s.detail ?? "?" }),
      };
    default:
      return { tone: "info", text: t("Start the device from the network (PXE) to reinstall it.") };
  }
}

export function StartChoices({ view, value, canWipe, onChange }: { view: ReinstallView | null; value: StartChoice; canWipe: boolean; onChange: (c: StartChoice) => void }) {
  const chosen = usableChoice(value, view, canWipe);
  const can = canWipe && !!view && !view.obstacle;
  const option = (c: StartChoice, label: string) => (
    <label>
      <input type="radio" name="network-start" disabled={c !== "hand" && !can} checked={chosen === c} onChange={() => onChange(c)} /> {label}
    </label>
  );
  return (
    <fieldset className="choices">
      <legend>{t("How it starts from the network")}</legend>
      {option("now", t("MyDM restarts it now"))}
      {option("next", t("By itself, the next time somebody restarts it"))}
      {option("hand", t("Somebody starts it from the network by hand"))}
      {!canWipe ? <Note>{t("Your role can't start a reinstall remotely: that needs the permission to wipe devices.")}</Note> : view?.obstacle && <Note>{obstacleText(view.obstacle)}</Note>}
      {can && view.entry && (
        <p className="hint">
          {t("It uses the firmware's entry {name}, once. The normal boot order stays as it is.", { name: view.entry.name })}
        </p>
      )}
    </fieldset>
  );
}

export function StartStatus({ view }: { view: ReinstallView }) {
  const s = startStatus(view);
  return <Note tone={s.tone}>{s.text}</Note>;
}
