// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Administrator rights for an app of a policy (docs/design/app-elevation.md, contract §87): its own
// setting `windows.app_elevation@1` beside the app's, shown in the app's row. Switching it on needs
// the permission policy.app_elevation, a choice of programs, the warning and a reason.

import { useState } from "react";
import { ShieldAlert } from "lucide-react";
import type { Setting } from "./api";
import type { CatalogApp } from "./apps";
import { t, tn } from "./i18n";
import { useLoad } from "./pages";
import { Dialog } from "./trackedApps";
import { Note } from "./ui";

export const ELEVATION = "windows.app_elevation@1";

interface Program {
  file: string;
  publisher: string;
  product: string;
}

interface Candidate extends Program {
  path: string;
  devices: number;
  refused?: string;
}

interface Value {
  app?: string;
  mdm?: { app_id?: string };
  programs?: Program[];
  reason?: string;
}

const appIdOf = (s: Setting) => ((s.value ?? {}) as Value).mdm?.app_id?.toLowerCase();

/** The app's elevation setting in the policy, if any. */
export function elevationOf(settings: Setting[], appId: string): Setting | undefined {
  return settings.find((s) => s.type === ELEVATION && appIdOf(s) === appId.toLowerCase());
}

/** The settings with the app's elevation replaced, added, or (null) taken out. */
export function withElevation(settings: Setting[], appId: string, next: Setting | null): Setting[] {
  const rest = settings.filter((s) => !(s.type === ELEVATION && appIdOf(s) === appId.toLowerCase()));
  return next ? [...rest, next] : rest;
}

/** Whether a policy entry is an elevation setting: shown in its app's row, never as a row of its own. */
export const isElevation = (s: Setting) => s.type === ELEVATION;

/** The shield on an app's row. */
export function ElevationMark({ s }: { s?: Setting }) {
  if (!s) return null;
  const v = (s.value ?? {}) as Value;
  const files = (v.programs ?? []).map((p) => p.file).join(", ");
  return (
    <span className="elevation-mark" title={t("Starts as administrator without asking: {files}", { files })}>
      <ShieldAlert size={16} aria-label={t("Starts as administrator without asking")} />
    </span>
  );
}

/** The choice below an app's version choices. */
export function ElevationChoice({ app, current, canChange, onChange }: { app: CatalogApp; current?: Setting; canChange: boolean; onChange: (s: Setting | null) => void }) {
  const [asking, setAsking] = useState(false);
  const on = !!current;
  return (
    <div className="field elevation-choice">
      <label className="field">
        <span className="label">{t("Administrator rights")}</span>
        <select
          value={on ? "start" : "ask"}
          disabled={!canChange}
          onChange={(e) => (e.target.value === "start" ? setAsking(true) : onChange(null))}
        >
          <option value="ask">{t("Ask as usual")}</option>
          <option value="start">{t("Start without asking")}</option>
        </select>
      </label>
      {!canChange && <p className="hint">{t("Only Owners and Admins can change this (permission policy.app_elevation).")}</p>}
      {on && <p className="hint">{t("Reason: {reason}", { reason: ((current!.value ?? {}) as Value).reason ?? "" })}</p>}
      {asking && (
        <ElevationDialog
          app={app}
          onClose={() => setAsking(false)}
          onDone={(s) => {
            setAsking(false);
            onChange(s);
          }}
        />
      )}
    </div>
  );
}

function ElevationDialog({ app, onClose, onDone }: { app: CatalogApp; onClose: () => void; onDone: (s: Setting) => void }) {
  const [list, err] = useLoad<{ items: Candidate[] }>(`/apps/${app.id}/elevation-programs`);
  const [picked, setPicked] = useState<string[]>([]);
  const [reason, setReason] = useState("");
  const [understood, setUnderstood] = useState(false);
  const items = list?.items ?? [];
  const chosen = items.filter((c) => picked.includes(c.path) && !c.refused);
  const ok = chosen.length > 0 && chosen.length <= 8 && reason.trim().length > 0 && understood;
  const confirm = () => {
    const seen = new Set<string>();
    const programs = chosen
      .filter((c) => !seen.has(c.file.toLowerCase()) && !!seen.add(c.file.toLowerCase()))
      .map(({ file, publisher, product }) => ({ file, publisher, product }));
    onDone({
      type: ELEVATION,
      id: `elevate-${app.id}`,
      platforms: ["windows"],
      value: { mdm: { app_id: app.id }, programs, reason: reason.trim() },
    } as Setting);
  };
  return (
    <Dialog title={t("Start {name} as administrator without asking", { name: app.name })} onClose={onClose}>
      <Note tone="bad">
        {t("People who can use the app's Save or Open windows can replace system files and become administrator of the PC. Switch it on only for people you would trust with that. Windows' prompt stays for everything else.")}
      </Note>
      {err && <Note tone="bad">{err}</Note>}
      {list && items.length === 0 && <Note>{t("No device has reported signed programs of this app installed by MyDM yet. Install it on one device first.")}</Note>}
      {items.length > 0 && (
        <fieldset className="field">
          <legend>{t("Programs")}</legend>
          {items.map((c) => (
            <label key={c.path} className="check" title={c.path}>
              <input
                type="checkbox"
                disabled={!!c.refused}
                checked={picked.includes(c.path)}
                onChange={(e) => setPicked(e.target.checked ? [...picked, c.path] : picked.filter((p) => p !== c.path))}
              />{" "}
              <strong>{c.file}</strong> · {c.publisher} · {c.product}
              <span className="muted small-text"> {tn(c.devices, "on {n} device", "on {n} devices")}</span>
              {c.refused && <div className="small-text bad-text">{c.refused}</div>}
            </label>
          ))}
        </fieldset>
      )}
      <label className="field">
        <span className="label">{t("Reason")}</span>
        <textarea value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} placeholder={t("Why this app starts as administrator, e.g. sensor readings for the hardware team")} />
      </label>
      <label className="check">
        <input type="checkbox" checked={understood} onChange={(e) => setUnderstood(e.target.checked)} /> {t("I understand the risk of the app's file windows")}
      </label>
      <div className="row">
        <button className="primary" disabled={!ok} onClick={confirm}>
          {t("Start without asking")}
        </button>
        <button onClick={onClose}>{t("Cancel")}</button>
      </div>
    </Dialog>
  );
}

/** For the tests: the programs a setting names. */
export const programsOf = (s: Setting): Program[] => ((s.value ?? {}) as Value).programs ?? [];
