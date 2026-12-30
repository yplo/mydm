// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Firmware of Linux devices (docs/design/linux-firmware-updates-fwupd.md; mdm-api/src/firmware.rs),
// on the Driver updates page: releases of the Linux Vendor Firmware Service for parts the devices
// report, approving or offering them per group, going back to an older version, and adding a
// signed cabinet by hand.

import { useEffect, useMemo, useState } from "react";
import { Check, CircuitBoard, Plus, RotateCcw, ShieldAlert, Store, Undo2 } from "lucide-react";
import { api } from "./api";
import { formatBytes, usePaged } from "./readable";
import { Empty, Note, Section, Stat, Status } from "./ui";
import { useLoad } from "./pages";
import { can, type Me } from "./access";
import { fmtDate, fmtDateTime, t, tn } from "./i18n";
import { useKeptFlag, useKeptText } from "./place";

export interface FirmwareApproval {
  id: string;
  group_id?: string | null;
  action: string;
}
export interface FirmwareRelease {
  release_id: string;
  component_id: string;
  name: string;
  vendor?: string | null;
  version: string;
  urgency?: string | null;
  released_at?: string | null;
  notes?: string | null;
  issues: string[];
  size: number;
  source: string;
  listed: boolean;
  file_sha256?: string | null;
  fetch_error?: string | null;
}
export interface FirmwareRow {
  release: FirmwareRelease;
  devices_needing: number;
  devices_with_part: number;
  approvals: FirmwareApproval[];
}
interface List {
  firmware: FirmwareRow[];
  devices: { linux: number; reporting: number };
  catalog: { checked_at?: string | null; ok_at?: string | null; error?: string | null };
  discovery: boolean;
}
interface Group {
  id: string;
  name: string;
}

/** What MyDM does with the release now. */
export function firmwareState(r: FirmwareRow): { value: string; label: string } {
  if (r.approvals.length === 0) return { value: "pending", label: t("Not approved") };
  if (r.release.file_sha256) {
    return { value: "approved", label: r.approvals.every((a) => a.action === "optional") ? t("Offered in the App store") : t("Approved, kept for devices") };
  }
  if (r.release.fetch_error) return { value: "failed", label: t("Download failed") };
  return { value: "pending", label: t("Approved, downloading") };
}

/** Newer releases of the same part: the versions "go back" offers to replace. */
export function newerVersions(rows: FirmwareRow[], r: FirmwareRow): string[] {
  const at = (x: FirmwareRow) => x.release.released_at ?? "";
  return rows.filter((x) => x.release.component_id === r.release.component_id && x.release.version !== r.release.version && at(x) > at(r)).map((x) => x.release.version);
}

function urgency(u?: string | null): string | null {
  switch (u) {
    case "critical":
      return t("Critical");
    case "high":
      return t("High");
    case "medium":
      return t("Medium");
    case "low":
      return t("Low");
    default:
      return null;
  }
}

export function FirmwareUpdates() {
  const [data, setData] = useState<List | null>(null);
  const [groups, setGroups] = useState<Group[]>([]);
  const [needed, setNeeded] = useKeptFlag("firmware.needed", true);
  const [target, setTarget] = useState("");
  const [q, setQ] = useKeptText("firmware");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [back, setBack] = useState<{ row: FirmwareRow; from: string } | null>(null);
  const [me] = useLoad<Me>("/me");
  const editable = can(me, "app.update.approve");
  const load = () =>
    api
      .get<List>("/firmware")
      .then(setData)
      .catch((x) => setMsg({ ok: false, text: (x as Error).message }));
  useEffect(() => {
    void load();
    api
      .get<Group[]>("/device-groups")
      .then(setGroups)
      .catch(() => undefined);
  }, []);
  const groupName = (id?: string | null) => (id ? groups.find((g) => g.id === id)?.name ?? id : t("All groups"));
  const where = target ? groupName(target) : t("All groups");
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    return (data?.firmware ?? []).filter(
      (r) => (!needed || r.devices_needing > 0 || r.approvals.length > 0) && (!s || [r.release.name, r.release.vendor, r.release.version].some((x) => (x ?? "").toLowerCase().includes(s))),
    );
  }, [data, q, needed]);
  const { page, pager } = usePaged(rows, "firmware");
  const run = async (f: () => Promise<unknown>, done: string) => {
    setBusy(true);
    setMsg(null);
    try {
      await f();
      setMsg({ ok: true, text: done });
      setBack(null);
      await load();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  const decide = (r: FirmwareRow, action: "install" | "optional") => {
    const v = { firmware: `${r.release.name} ${r.release.version}`, where };
    const ask =
      action === "install"
        ? t("Approve {firmware} for {where}? Devices with this part write it when they have enough power, and many need a restart to finish. A drive that the TPM unlocks may ask for its passphrase at the next start.", v)
        : t("Offer {firmware} to users in {where}? It shows in the App store of devices with this part and installs when a user picks it.", v);
    if (!window.confirm(ask)) return;
    void run(() => api.post("/firmware/approve", { release_id: r.release.release_id, group_id: target || null, action }), action === "install" ? t("Approved.") : t("Offered."));
  };
  const goBack = () => {
    if (!back) return;
    const from = back.from.split(/[\s,;]+/).filter(Boolean);
    void run(() => api.post("/firmware/approve", { release_id: back.row.release.release_id, group_id: target || null, action: "downgrade", from_versions: from }), t("Going back approved."));
  };
  const revoke = (a: FirmwareApproval) => {
    if (!window.confirm(t("Take this approval back for {where}? Firmware already written stays on the devices.", { where: groupName(a.group_id) }))) return;
    void run(() => api.del(`/update-approvals/${a.id}`), t("Approval taken back."));
  };
  const add = (file: File) =>
    void run(async () => {
      const b = await api.upload<{ sha256: string }>("/content", file);
      const r = await api.post<FirmwareRelease>("/firmware/files", { sha256: b.sha256 });
      setNeeded(false);
      setQ(r.name);
    }, t("Firmware added. Approve or offer it in the list below."));
  if (!data) return msg ? <Note tone="bad">{msg.text}</Note> : null;
  const silent = data.devices.linux - data.devices.reporting;
  return (
    <Section
      title={t("Firmware")}
      icon={CircuitBoard}
      actions={
        <>
          <input type="search" placeholder={t("Search")} aria-label={t("Search firmware")} value={q} onChange={(e) => setQ(e.target.value)} />
          <label className="check">
            <input type="checkbox" checked={needed} onChange={(e) => setNeeded(e.target.checked)} />
            {t("Only firmware some device needs")}
          </label>
          <select value={target} onChange={(e) => setTarget(e.target.value)} aria-label={t("Approve firmware for")}>
            <option value="">{t("All groups")}</option>
            {groups.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name}
              </option>
            ))}
          </select>
          {editable && (
            <label className="button">
              <Plus size={16} aria-hidden="true" /> {t("Add a .cab file")}
              <input
                type="file"
                accept=".cab"
                hidden
                disabled={busy}
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  e.target.value = "";
                  if (f) add(f);
                }}
              />
            </label>
          )}
        </>
      }
    >
      <div className="stats">
        <Stat icon={CircuitBoard} label={t("Linux devices reporting firmware")} value={`${data.devices.reporting} / ${data.devices.linux}`} />
      </div>
      <p className="hint">
        {t("Firmware comes from the Linux Vendor Firmware Service, where makers publish it, and only signed firmware is accepted. MyDM reads the whole list once a day, so nobody outside learns which hardware you have.")}{" "}
        {data.catalog.ok_at && t("Last read: {time}.", { time: fmtDateTime(data.catalog.ok_at) })}
      </p>
      {data.catalog.error && (
        <Note tone="bad">
          {t("The firmware list couldn't be read. Firmware already kept still reaches devices, and you can add a .cab file by hand.")}
          <div className="hint">{data.catalog.error}</div>
        </Note>
      )}
      {!data.discovery && <Note>{t("Firmware lookups are off (Settings, Driver updates). Approved firmware that is already kept is still delivered.")}</Note>}
      {silent > 0 && <Note>{tn(silent, "{n} Linux device doesn't report firmware (no fwupd, a virtual machine or an older agent): it isn't counted.", "{n} Linux devices don't report firmware (no fwupd, virtual machines or older agents): they aren't counted.")}</Note>}
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
      {back && (
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            goBack();
          }}
        >
          <label>
            {t("Go back to {firmware} for {where}, from these versions", { firmware: `${back.row.release.name} ${back.row.release.version}`, where })}
            <input required value={back.from} onChange={(e) => setBack({ ...back, from: e.target.value })} />
          </label>
          <button type="submit" disabled={busy}>
            <RotateCcw size={16} aria-hidden="true" /> {t("Go back")}
          </button>
          <button type="button" onClick={() => setBack(null)}>
            {t("Cancel")}
          </button>
        </form>
      )}
      {rows.length === 0 ? (
        <Empty icon={CircuitBoard}>{q.trim() ? t("No firmware matches the search.") : t("No firmware update fits the parts your devices report.")}</Empty>
      ) : (
        <>
          <table>
            <thead>
              <tr>
                <th>{t("Firmware")}</th>
                <th>{t("Version")}</th>
                <th>{t("Devices")}</th>
                <th>{t("Size")}</th>
                <th>{t("State")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {page.map((r) => {
                const s = firmwareState(r);
                const x = r.release;
                const u = urgency(x.urgency);
                return (
                  <tr key={x.release_id}>
                    <td>
                      <strong>{x.name}</strong>
                      <div className="hint">{[x.vendor, x.source === "upload" ? t("Added by hand") : null, x.listed ? null : t("No longer published")].filter(Boolean).join(" · ")}</div>
                      {x.notes && (
                        <details>
                          <summary>{t("What it changes")}</summary>
                          <div className="hint" style={{ whiteSpace: "pre-line" }}>
                            {x.notes}
                          </div>
                        </details>
                      )}
                      {x.issues.length > 0 && (
                        <div className="hint">
                          <ShieldAlert size={14} aria-hidden="true" /> {x.issues.slice(0, 5).join(", ")}
                          {x.issues.length > 5 && ` +${x.issues.length - 5}`}
                        </div>
                      )}
                    </td>
                    <td>
                      {x.version}
                      {x.released_at && <div className="hint">{fmtDate(x.released_at)}</div>}
                      {u && <div className="hint">{t("Urgency: {urgency}", { urgency: u })}</div>}
                    </td>
                    <td>
                      {r.devices_needing}
                      <div className="hint">{tn(r.devices_with_part, "{n} with the part", "{n} with the part")}</div>
                    </td>
                    <td>{formatBytes(x.size)}</td>
                    <td>
                      <Status value={s.value} label={s.label} />
                      {r.approvals.map((a) => (
                        <div key={a.id} className="hint">
                          {a.action === "install"
                            ? t("Install: {group}", { group: groupName(a.group_id) })
                            : a.action === "optional"
                              ? t("Offer: {group}", { group: groupName(a.group_id) })
                              : t("Go back: {group}", { group: groupName(a.group_id) })}{" "}
                          {editable && (
                            <button className="link" disabled={busy} onClick={() => revoke(a)} aria-label={t("Take the approval back for {group}", { group: groupName(a.group_id) })}>
                              <Undo2 size={14} aria-hidden="true" />
                            </button>
                          )}
                        </div>
                      ))}
                      {x.fetch_error && <div className="hint">{x.fetch_error}</div>}
                    </td>
                    <td className="actions">
                      {editable && (
                        <>
                          <button disabled={busy} onClick={() => decide(r, "install")}>
                            <Check size={16} aria-hidden="true" /> {t("Approve")}
                          </button>
                          <button disabled={busy} onClick={() => decide(r, "optional")} title={t("Users choose it in the App store")}>
                            <Store size={16} aria-hidden="true" /> {t("Offer")}
                          </button>
                          <button disabled={busy} onClick={() => setBack({ row: r, from: newerVersions(data.firmware, r).join(", ") })} title={t("Put devices with a newer version back on this one")}>
                            <RotateCcw size={16} aria-hidden="true" /> {t("Go back")}
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {pager}
        </>
      )}
    </Section>
  );
}
