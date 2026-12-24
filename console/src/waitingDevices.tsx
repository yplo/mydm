// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Waiting devices (#/waiting-devices): devices prepared before they exist, each with a one-time
// pairing code (docs/design/waiting-devices-and-pairing-codes.md). The code is in the answer that
// makes it and nowhere else, so it is shown until the person leaves the page or chooses Done.
import { useState } from "react";
import { Copy, Hourglass, KeyRound, Plus, Trash2 } from "lucide-react";
import { api, type EndUser, type Group } from "./api";
import { useLoad } from "./pages";
import { UserPicker, userLabel } from "./endUsers";
import { commandRows } from "./replace";
import { unsignedState, type OneLinerCommands, type WindowsAgent } from "./oneLiners";
import { UnsignedAgentNote } from "./unsignedAgent";
import { Empty, nice, Note, ObjLink, PlatformIcon, platformLabel, QrCode, Section, Status } from "./ui";
import { fmtDateTime, t } from "./i18n";

export interface WaitingDevice {
  id: string;
  name: string;
  platform: string;
  management_mode?: string | null;
  device_group_id?: string | null;
  group_deleted: boolean;
  primary_user_id?: string | null;
  primary_user_name?: string | null;
  /** `no_code`, `waiting`, `expired` or `paired`. */
  status: string;
  code_expires_at?: string | null;
}

interface WithCode {
  waiting_device: WaitingDevice;
  code: string;
  qr_svg?: string;
  commands?: OneLinerCommands;
  windows_agent?: WindowsAgent;
}

const PLATFORMS = ["windows", "linux", "android", "freebsd"];

export function statusLabel(status: string): string {
  switch (status) {
    case "no_code":
      return t("No code yet");
    case "waiting":
      return t("Waiting for its device");
    case "expired":
      return t("Code expired");
    default:
      return nice(status);
  }
}

/** The body of a new waiting device: only what was chosen. */
export function newBody(f: { name: string; platform: string; mode: string; group: string; user: string | null }): Record<string, unknown> {
  return {
    name: f.name.trim(),
    platform: f.platform,
    ...(f.platform === "android" ? { management_mode: f.mode } : {}),
    ...(f.group ? { device_group_id: f.group } : {}),
    ...(f.user ? { primary_user_id: f.user } : {}),
  };
}

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function WaitingDevicesPage({ canAdd, canAssign }: { canAdd: boolean; canAssign: boolean }) {
  const [list, err, reload] = useLoad<{ items: WaitingDevice[] }>("/waiting-devices");
  const [groups] = useLoad<Group[]>("/device-groups");
  const [adding, setAdding] = useState(false);
  const [made, setMade] = useState<WithCode | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const newCode = async (w: WaitingDevice) => {
    if (w.status === "waiting" && !window.confirm(t("Make a new code for {name}? The code it has now stops working.", { name: w.name }))) return;
    setMsg(null);
    try {
      setMade(await api.post<WithCode>(`/waiting-devices/${w.id}/code`, {}));
      setAdding(false);
    } catch (e) {
      setMsg(message(e));
    }
    reload();
  };
  const remove = async (w: WaitingDevice) => {
    if (!window.confirm(t("Delete {name}? Its code stops working.", { name: w.name }))) return;
    setMsg(null);
    try {
      await api.del(`/waiting-devices/${w.id}`);
      if (made?.waiting_device.id === w.id) setMade(null);
    } catch (e) {
      setMsg(message(e));
    }
    reload();
  };

  return (
    <>
      {made && <Code made={made} onDone={() => setMade(null)} />}
      {adding && (
        <Add
          groups={groups ?? []}
          canAssign={canAssign}
          onCancel={() => setAdding(false)}
          onAdded={(m) => {
            setMade(m);
            setAdding(false);
            reload();
          }}
          onFailed={reload}
        />
      )}
      <Section
        title={t("Waiting devices")}
        icon={Hourglass}
        actions={
          canAdd &&
          !adding && (
            <button className="primary" onClick={() => setAdding(true)}>
              <Plus aria-hidden="true" />
              {t("Add waiting device")}
            </button>
          )
        }
      >
        <p className="hint">{t("Prepare a device before it is handed out: its name, group and user. The device that enrolls with the pairing code takes them over. Waiting devices don't count in the device list, compliance or updates.")}</p>
        {(err || msg) && <Note tone="bad">{err ?? msg}</Note>}
        {list?.items.length === 0 && <Empty icon={Hourglass}>{t("No devices are waiting.")}</Empty>}
        {!!list?.items.length && (
          <table>
            <thead>
              <tr>
                <th>{t("Device")}</th>
                <th>{t("Group")}</th>
                <th>{t("User")}</th>
                <th>{t("Status")}</th>
                {canAdd && <th />}
              </tr>
            </thead>
            <tbody>
              {list.items.map((w) => (
                <tr key={w.id}>
                  <td>
                    <div className="device-cell">
                      <PlatformIcon platform={w.platform} size={18} />
                      <div>
                        <strong>{w.name}</strong>
                        <div className="muted small-text">{[platformLabel(w.platform), w.management_mode && nice(w.management_mode)].filter(Boolean).join(" · ")}</div>
                      </div>
                    </div>
                  </td>
                  <td>
                    <ObjLink kind="group" id={w.group_deleted ? null : w.device_group_id}>
                      {w.group_deleted ? t("(deleted group)") : (groups?.find((g) => g.id === w.device_group_id)?.name ?? "—")}
                    </ObjLink>
                  </td>
                  <td>
                    <ObjLink kind="end-user" id={w.primary_user_id}>
                      {w.primary_user_name ?? "—"}
                    </ObjLink>
                  </td>
                  <td>
                    <Status value={w.status === "waiting" ? "pending" : w.status} label={statusLabel(w.status)} />
                    {w.status === "waiting" && w.code_expires_at && <div className="muted small-text">{t("until {when}", { when: fmtDateTime(w.code_expires_at) })}</div>}
                  </td>
                  {canAdd && (
                    <td>
                      <div className="buttons">
                        {!w.group_deleted && (
                          <button onClick={() => newCode(w)}>
                            <KeyRound aria-hidden="true" />
                            {t("New code")}
                          </button>
                        )}
                        <button className="danger" onClick={() => remove(w)} aria-label={t("Delete {name}", { name: w.name })}>
                          <Trash2 aria-hidden="true" />
                          {t("Delete")}
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
    </>
  );
}

function Add({ groups, canAssign, onCancel, onAdded, onFailed }: { groups: Group[]; canAssign: boolean; onCancel: () => void; onAdded: (m: WithCode) => void; onFailed: () => void }) {
  const [name, setName] = useState("");
  const [platform, setPlatform] = useState("windows");
  const [mode, setMode] = useState("fully_managed");
  const [group, setGroup] = useState("");
  const [user, setUser] = useState<EndUser | null>(null);
  const [picking, setPicking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const add = async () => {
    setBusy(true);
    setErr(null);
    try {
      onAdded(await api.post<WithCode>("/waiting-devices", newBody({ name, platform, mode, group, user: user?.id ?? null })));
    } catch (e) {
      setErr(message(e));
      onFailed();
    } finally {
      setBusy(false);
    }
  };
  return (
    <Section title={t("Add waiting device")} icon={Plus}>
      <label className="field">
        <span className="label">
          {t("Name")}
          <small className="hint">{t("Becomes the device's asset tag. Its hostname stays what the device reports.")}</small>
        </span>
        <input autoFocus maxLength={64} value={name} onChange={(e) => setName(e.target.value)} />
      </label>
      <label className="field">
        <span className="label">{t("Platform")}</span>
        <select value={platform} onChange={(e) => setPlatform(e.target.value)}>
          {PLATFORMS.map((p) => (
            <option key={p} value={p}>
              {platformLabel(p)}
            </option>
          ))}
        </select>
      </label>
      {platform === "android" && (
        <label className="field">
          <span className="label">{t("Mode")}</span>
          <select value={mode} onChange={(e) => setMode(e.target.value)}>
            <option value="fully_managed">{nice("fully_managed")}</option>
            <option value="cope_work_profile">{nice("cope_work_profile")}</option>
          </select>
        </label>
      )}
      <label className="field">
        <span className="label">{t("Device group")}</span>
        <select value={group} onChange={(e) => setGroup(e.target.value)}>
          <option value="">{t("(none)")}</option>
          {groups.map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
      </label>
      {canAssign && (
        <div className="field">
          <span className="label">{t("User")}</span>
          {picking ? (
            <UserPicker
              onPick={(u) => {
                setUser(u);
                setPicking(false);
              }}
              onCancel={() => setPicking(false)}
            />
          ) : (
            <span>
              {user ? userLabel(user) : <span className="muted">{t("(none)")}</span>}{" "}
              <button className="link" onClick={() => setPicking(true)}>
                {user ? t("Change") : t("Choose a user")}
              </button>
              {user && (
                <>
                  {" "}
                  <button className="link" onClick={() => setUser(null)}>
                    {t("Remove")}
                  </button>
                </>
              )}
            </span>
          )}
        </div>
      )}
      {err && <Note tone="bad">{err}</Note>}
      <div className="buttons">
        <button className="primary" disabled={busy || !name.trim()} onClick={add}>
          <KeyRound aria-hidden="true" />
          {t("Add and show the code")}
        </button>
        <button onClick={onCancel}>{t("Cancel")}</button>
      </div>
    </Section>
  );
}

function Code({ made, onDone }: { made: WithCode; onDone: () => void }) {
  const w = made.waiting_device;
  // A Windows command that install.ps1 would end at the signature check isn't offered.
  const stops = w.platform === "windows" && unsignedState(made.windows_agent) === "refused";
  return (
    <Section title={t("Pairing code for {name}", { name: w.name })} icon={KeyRound}>
      <p className="pairing-code">{made.code}</p>
      <Note>
        {t("Shown only now, for one device, until {when}. Type it wherever the MyDM agent asks for an enrollment token, or enroll as below: the code is already in it.", {
          when: w.code_expires_at ? fmtDateTime(w.code_expires_at) : "—",
        })}
      </Note>
      {made.qr_svg && <QrCode svg={made.qr_svg} caption={t("Scan on the new phone's welcome screen (tap six times). One use.")} />}
      {w.platform === "windows" && <UnsignedAgentNote agent={made.windows_agent} />}
      {!stops &&
        commandRows(made.commands, w.platform).map((r) => (
          <div key={r.key} className="oneliner">
            <div className="oneliner-head">
              <h3>{r.title}</h3>
              <button onClick={() => navigator.clipboard.writeText(r.command)}>
                <Copy aria-hidden="true" />
                {t("Copy")}
              </button>
            </div>
            <pre className="secret">{r.command}</pre>
          </div>
        ))}
      <div className="buttons">
        <button onClick={onDone}>{t("Done")}</button>
      </div>
    </Section>
  );
}
