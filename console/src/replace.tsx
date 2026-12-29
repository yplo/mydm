// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** Replace device (docs/contracts/v1.md §43): preview, ask for or give a second admin's
 * approval, start (token, QR or serial), cancel. */
import { oneLinerRows, type OneLinerCommands, type WindowsAgent } from "./oneLiners";
import { UnsignedAgentNote } from "./unsignedAgent";
import { useEffect, useState } from "react";
import { ArrowLeftRight, Copy, Eye, EyeOff } from "lucide-react";
import { api } from "./api";
import { EraseConfirm, eraseProblem, eraseWords } from "./erase";
import { nice, Note, QrCode, Section } from "./ui";
import { t } from "./i18n";

export type RetireOld = "wipe_now" | "wipe_on_contact" | "retire" | "overlap";

export interface ReplaceForm {
  method: "token" | "serial";
  serial: string;
  retireOld: RetireOld;
  overlapDays: number;
  hours: number;
  /** A Linux computer that is erased: the boot profile it is reinstalled with. */
  profileId?: string;
}

export interface OpenReplacement {
  id: string;
  status: string;
  method: string;
  retire_old?: RetireOld;
  requested_by?: string;
  decided_by?: string | null;
}

export interface Preview {
  carries: { device_group_id?: string | null; primary_user_name?: string | null; management_mode?: string | null };
  retire_old: RetireOld[];
  needs_boot_profile?: boolean;
  open_replacement?: OpenReplacement | null;
  warnings: { code: string; message: string }[];
}

interface Started {
  replacement_id: string;
  replacement?: OpenReplacement;
  token?: string;
  qr_svg?: string;
  commands?: OneLinerCommands;
  windows_agent?: WindowsAgent;
}

/** The request body: only what the form changed from the server's defaults. */
export function replaceBody(f: ReplaceForm): Record<string, unknown> {
  const b: Record<string, unknown> = { method: f.method, retire_old: f.retireOld };
  if (f.method === "serial") b.serial = f.serial.trim();
  if (f.retireOld === "overlap") b.overlap_days = f.overlapDays;
  if (f.retireOld !== "retire" && f.profileId) b.boot_profile_id = f.profileId;
  if (f.hours !== 72) b.expires_in_hours = f.hours;
  return b;
}

/** What can be done with a replacement under way: the server's rules for each status. */
export function openActions(status: string): ("approve" | "deny" | "start" | "cancel")[] {
  switch (status) {
    case "waiting_approval":
      return ["approve", "deny", "cancel"];
    case "approved":
      return ["start", "cancel"];
    case "pending":
      return ["cancel"];
    default:
      return [];
  }
}

/** Why the form can't be sent yet, or null. */
export function replaceProblem(f: ReplaceForm): string | null {
  if (f.method === "serial" && f.serial.trim().length < 4) return t("Enter the new hardware's serial number.");
  if (f.retireOld === "overlap" && !(f.overlapDays >= 1 && f.overlapDays <= 90)) return t("Overlap must be 1 to 90 days.");
  if (!(f.hours >= 1 && f.hours <= 720)) return t("The replacement can wait 1 to 720 hours.");
  return null;
}

const RETIRE_LABELS: Record<RetireOld, string> = {
  wipe_on_contact: t("Wipe the old device once the new one has enrolled"),
  wipe_now: t("Wipe the old device now"),
  overlap: t("Keep both for a few days, then wipe the old one"),
  retire: t("Retire the old record without a wipe"),
};

/** The commands for the new computer: the old one's system only, since a replacement keeps it. */
export function commandRows(commands: OneLinerCommands | undefined, platform: string) {
  return commands ? oneLinerRows(commands, platform === "windows").filter((r) => r.platform === platform) : [];
}

/** Replace this device with new hardware: the new one gets this one's group, user and mode. */
export function ReplacePanel({ deviceId, name, platform, onDone, onCancel }: { deviceId: string; name: string; platform: string; onDone: (msg: string) => void; onCancel: () => void }) {
  const [preview, setPreview] = useState<Preview | null>(null);
  const [form, setForm] = useState<ReplaceForm>({ method: "token", serial: "", retireOld: "wipe_on_contact", overlapDays: 7, hours: 72 });
  const [started, setStarted] = useState<Started | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [show, setShow] = useState(false);
  const [typed, setTyped] = useState("");

  useEffect(() => {
    api
      .get<Preview>(`/devices/${deviceId}/replace/preview`)
      .then((p) => {
        setPreview(p);
        // A computer is erased only when the admin picks it.
        if (platform !== "android" || !p.retire_old.includes("wipe_on_contact")) setForm((f) => ({ ...f, retireOld: "retire" }));
      })
      .catch((e) => setErr(e instanceof Error ? e.message : String(e)));
  }, [deviceId, platform]);

  // Erasing a computer is confirmed by typing its name (docs/design/erase-windows-and-linux-devices.md).
  const erasesComputer = platform !== "android" && form.retireOld !== "retire";
  const needsProfile = !!preview?.needs_boot_profile;
  const problem = replaceProblem(form) ?? (erasesComputer ? eraseProblem(name, typed, needsProfile, form.profileId ?? "") : null);
  const go = async () => {
    if (form.retireOld !== "retire" && !erasesComputer && !confirm(t("The old device will be erased. Go ahead?"))) return;
    setBusy(true);
    setErr(null);
    try {
      const r = await api.post<Started>(`/devices/${deviceId}/replace`, replaceBody(form));
      if (r.replacement?.status === "waiting_approval") onDone(t("Asked for approval. Once another admin has approved it, start the replacement here."));
      else if (form.method === "serial") onDone(t("Waiting for the new hardware to enroll with any valid token."));
      else setStarted(r);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const cancelOpen = async (id: string) => {
    try {
      await api.del(`/replacements/${id}`);
      onDone(t("Replacement cancelled; its token no longer works."));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };
  const decide = async (o: OpenReplacement, approve: boolean) => {
    if (approve && o.retire_old !== "retire" && !confirm(t("The old device will be erased. Go ahead?"))) return;
    try {
      await api.post(`/replacements/${o.id}/${approve ? "approve" : "deny"}`, {});
      onDone(approve ? t("Replacement approved. It can be started here now.") : t("Replacement denied."));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };
  const startOpen = async (o: OpenReplacement) => {
    setErr(null);
    setBusy(true);
    try {
      const r = await api.post<Started>(`/replacements/${o.id}/start`, {});
      if (o.method === "serial") onDone(t("Waiting for the new hardware to enroll with any valid token."));
      else setStarted(r);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const open = started ? null : (preview?.open_replacement ?? null);
  const actions = open ? openActions(open.status) : [];
  const mask = (s: string) => (show || !started?.token ? s : s.split(started.token).join("••••••••"));

  return (
    <Section title={t("Replace this device")} icon={ArrowLeftRight}>
      <p>{t("The new hardware enrolls as a new record with this device's group, user and management mode. Certificates, the offline unlock secret and vault entries are never copied.")}</p>
      {preview?.warnings.map((w) => (
        <Note key={w.code} tone={w.code === "retired" ? "bad" : "info"}>
          {w.message}
        </Note>
      ))}
      {open?.status === "waiting_approval" && (
        <Note tone="info">
          {t("{who} asked to replace this device. A different admin has to approve it.", { who: open.requested_by ?? "?" })}
          {open.retire_old && ` ${RETIRE_LABELS[open.retire_old] ?? nice(open.retire_old)}.`}
        </Note>
      )}
      {open?.status === "approved" && <Note tone="ok">{t("Approved by {who}. Start it when the new hardware is at hand.", { who: open.decided_by ?? "?" })}</Note>}
      {open && actions.length > 0 && (
        <div className="buttons">
          {actions.includes("approve") && (
            <button className="primary" onClick={() => decide(open, true)}>
              {t("Approve")}
            </button>
          )}
          {actions.includes("deny") && <button onClick={() => decide(open, false)}>{t("Deny")}</button>}
          {actions.includes("start") && (
            <button className="primary" disabled={busy} onClick={() => startOpen(open)}>
              {t("Start replacement")}
            </button>
          )}
          <button className="danger" onClick={() => cancelOpen(open.id)}>
            {t("Cancel the waiting replacement")}
          </button>
        </div>
      )}
      {preview && !started && !preview.open_replacement && (
        <>
        <fieldset className="choices">
          <legend>{t("How the new hardware is recognized")}</legend>
          <label>
            <input type="radio" name="replace-method" checked={form.method === "token"} onChange={() => setForm({ ...form, method: "token" })} />{" "}
            {platform === "android" ? t("A QR code for the new phone (one use)") : t("A one-time enrollment command")}
          </label>
          <label>
            <input type="radio" name="replace-method" checked={form.method === "serial"} onChange={() => setForm({ ...form, method: "serial" })} />{" "}
            {t("Its serial number, when it enrolls with any token")}
          </label>
          {form.method === "serial" && (
            <label>
              {t("Serial number")} <input value={form.serial} onChange={(e) => setForm({ ...form, serial: e.target.value })} />
            </label>
          )}
        </fieldset>
        <fieldset className="choices">
          <legend>{t("The old device")}</legend>
          {preview.retire_old.map((r) => (
            <label key={r}>
              <input type="radio" name="replace-retire" checked={form.retireOld === r} onChange={() => setForm({ ...form, retireOld: r })} /> {RETIRE_LABELS[r] ?? nice(r)}
            </label>
          ))}
          {form.retireOld === "overlap" && (
            <label>
              {t("Days")} <input type="number" min={1} max={90} value={form.overlapDays} onChange={(e) => setForm({ ...form, overlapDays: Number(e.target.value) })} />
            </label>
          )}
          {erasesComputer && (
            <>
              <p className="muted">{eraseWords(needsProfile ? "linux_reinstall" : "windows_reset")}</p>
              <EraseConfirm name={name} typed={typed} onTyped={setTyped} needsProfile={needsProfile} profileId={form.profileId ?? ""} onProfile={(profileId) => setForm({ ...form, profileId })} />
            </>
          )}
        </fieldset>
          <label>
            {t("Wait for the new hardware (hours)")} <input type="number" min={1} max={720} value={form.hours} onChange={(e) => setForm({ ...form, hours: Number(e.target.value) })} />
          </label>
          {problem && <p className="muted">{problem}</p>}
        </>
      )}
      {started && (
        <>
          {started.qr_svg && <QrCode svg={started.qr_svg} caption={t("Scan on the new phone's welcome screen (tap six times). One use.")} />}
          {started.token && (
            <div className="buttons">
              <button onClick={() => setShow(!show)}>
                {show ? <EyeOff aria-hidden="true" /> : <Eye aria-hidden="true" />}
                {show ? t("Hide token") : t("Show token")}
              </button>
            </div>
          )}
          {started.token && !started.qr_svg && !started.commands && <pre className="secret">{mask(started.token)}</pre>}
          {started.commands && platform === "windows" && <UnsignedAgentNote agent={started.windows_agent} />}
          {commandRows(started.commands, platform).map((r) => (
            <div key={r.key} className="oneliner">
              <div className="oneliner-head">
                <h3>{r.title}</h3>
                <button onClick={() => navigator.clipboard.writeText(r.command)}>
                  <Copy aria-hidden="true" />
                  {t("Copy")}
                </button>
              </div>
              <pre className="secret">{mask(r.command)}</pre>
            </div>
          ))}
        </>
      )}
      {err && <Note tone="bad">{err}</Note>}
      <div className="buttons">
        {preview && !started && !preview.open_replacement && (
          <button className="primary" disabled={busy || !!problem} onClick={go}>
            <ArrowLeftRight aria-hidden="true" />
            {t("Start replacement")}
          </button>
        )}
        <button onClick={started ? () => onDone(t("Replacement started; it waits for the new hardware.")) : onCancel}>{started ? t("Done") : t("Cancel")}</button>
      </div>
    </Section>
  );
}
