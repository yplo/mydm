// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Driver updates (PLAN.md, "Driver updates from Windows Update"; mdm-api/src/drivers.rs): drivers
// staging found in the Microsoft Update Catalog for the hardware Windows devices report, how many
// devices each is an update for, and approving or rolling them back per group. Devices get
// approved drivers only from the MDM's copy (a managed "Drivers: <group>" policy), never from
// Microsoft.

import { Fragment, useEffect, useMemo, useState } from "react";
import { Ban, Check, ChevronDown, ChevronRight, Cpu, HardDrive, Plus, RotateCcw, Search, Store, Trash2 } from "lucide-react";
import { api } from "./api";
import { AddDriver } from "./driverAdd";
import { BlockForm, BlockList, type Block, type BlockedDriver } from "./driverBlocks";
import { formatBytes, usePaged } from "./readable";
import { Empty, InnerLink, Note, ObjLink, Section, Stat, Status } from "./ui";
import { useLoad } from "./pages";
import { can, type Me } from "./access";
import { t, tn } from "./i18n";
import { useKeptFlag, useKeptText } from "./place";

interface Driver {
  update_id: string;
  title: string;
  driver_class?: string | null;
  provider?: string | null;
  company?: string | null;
  version?: string | null;
  version_date?: string | null;
  products: string[];
  architectures: string[];
  size?: number | null;
  file_sha256?: string | null;
  file_size?: number | null;
  fetch_error?: string | null;
  signer?: string | null;
  signed_at?: string | null;
  signature_error?: string | null;
  /** The hardware ID that found it, or "manual" when an admin added it. */
  found_for?: string;
}
interface Approval {
  id: string;
  group_id?: string | null;
  action: string;
  approved_by: string;
  approved_at: string;
}
interface Row {
  driver: Driver;
  devices_needing: number;
  devices_blocked: number;
  /** Left out: the driver in use didn't come from Windows. Absent from older servers. */
  devices_own_driver?: number;
  /** Blocked for every group. */
  blocked: boolean;
  approvals: Approval[];
}
interface List {
  drivers: Row[];
  blocks: Block[];
  devices: { windows: number; reporting: number };
  cache: { bytes: number; max_bytes: number; max_file_bytes: number };
  /** PCs use the organization's own WSUS server: no lookups or approvals here. */
  own_wsus?: boolean;
  lookups: { hardware_ids: number; checked: number; errors: number; last_checked?: string | null; discovery: boolean };
  catalog?: { changed: boolean; ok_at?: string | null; changed_at?: string | null; error?: string | null };
}
interface Group {
  id: string;
  name: string;
}

/** A device the driver is an update for (`GET /drivers/{update_id}`). */
interface NeedingDevice {
  device_id: string;
  hostname?: string | null;
  device_group_id?: string | null;
  hardware?: { name?: string | null; instance_id: string; driver?: { version?: string | null } | null } | null;
}

/** The devices behind a row's number, loaded when it is opened. */
function NeedingDevices({ id, groupName }: { id: string; groupName: (id: string) => string }) {
  const [devices, setDevices] = useState<NeedingDevice[] | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let current = true;
    api
      .get<{ devices: NeedingDevice[] }>(`/drivers/${id}`)
      .then((x) => current && setDevices(x.devices))
      .catch((x) => current && setError((x as Error).message));
    return () => {
      current = false;
    };
  }, [id]);
  const { page, pager } = usePaged(devices ?? [], "driverDevices");
  if (error) return <Note tone="bad">{error}</Note>;
  if (!devices) return <p className="hint">{t("Loading…")}</p>;
  if (devices.length === 0) return <p className="hint">{t("No device needs this driver any more.")}</p>;
  return (
    <>
      <table>
        <thead>
          <tr>
            <th>{t("Device")}</th>
            <th>{t("Group")}</th>
            <th>{t("Hardware")}</th>
            <th>{t("Version in use")}</th>
          </tr>
        </thead>
        <tbody>
          {page.map((d) => (
            <tr key={d.device_id}>
              <td>
                <InnerLink href={`#/device/${d.device_id}`}>{d.hostname || d.device_id.slice(0, 8)}</InnerLink>
              </td>
              <td>{d.device_group_id ? <ObjLink kind="group" id={d.device_group_id}>{groupName(d.device_group_id)}</ObjLink> : "—"}</td>
              <td>{d.hardware?.name ?? d.hardware?.instance_id ?? "—"}</td>
              <td>{d.hardware?.driver?.version ?? "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {pager}
    </>
  );
}

/** What the MDM does with the driver now. */
function state(r: Row): { value: string; label: string } {
  if (r.driver.signature_error) return { value: "failed", label: t("Signature check failed") };
  if (r.blocked) return { value: "disabled", label: t("Blocked") };
  const installs = r.approvals.filter((a) => a.action === "install" || a.action === "optional");
  if (r.approvals.some((a) => a.action === "uninstall") && installs.length === 0) return { value: "needs_review", label: t("Rolled back") };
  if (installs.length === 0) return { value: "pending", label: t("Not approved") };
  const onlyOffered = installs.every((a) => a.action === "optional");
  if (r.driver.file_sha256) return { value: "approved", label: onlyOffered ? t("Offered in the App store") : t("Approved, kept for devices") };
  if (r.driver.fetch_error) return { value: "failed", label: t("Download failed") };
  return { value: "pending", label: t("Approved, downloading") };
}

export function DriverUpdates() {
  const [data, setData] = useState<List | null>(null);
  const [groups, setGroups] = useState<Group[]>([]);
  const [needed, setNeeded] = useKeptFlag("drivers.needed", true);
  const [q, setQ] = useKeptText("drivers");
  const [target, setTarget] = useState("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [adding, setAdding] = useState(false);
  /** The Block form: open for a driver's row, or empty; undefined = closed. */
  const [blocking, setBlocking] = useState<BlockedDriver | null | undefined>(undefined);
  /** The driver whose devices are shown below its row. */
  const [open, setOpen] = useState("");
  const [me] = useLoad<Me>("/me");
  const load = () =>
    api
      .get<List>(`/drivers${needed ? "?needed=true" : ""}`)
      .then(setData)
      .catch((x) => setMsg({ ok: false, text: (x as Error).message }));
  useEffect(() => {
    load();
  }, [needed]);
  useEffect(() => {
    api
      .get<Group[]>("/device-groups")
      .then(setGroups)
      .catch(() => undefined);
  }, []);
  const groupName = (id?: string | null) => (id ? groups.find((g) => g.id === id)?.name ?? id : t("All groups"));
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    return (data?.drivers ?? []).filter(
      (r) => !s || [r.driver.title, r.driver.provider, r.driver.driver_class, r.driver.company].some((x) => (x ?? "").toLowerCase().includes(s)),
    );
  }, [data, q]);
  const { page, pager } = usePaged(rows, "drivers");
  const decide = async (r: Row, action: "install" | "optional" | "uninstall") => {
    const where = target ? groupName(target) : t("All groups");
    const ask =
      action === "install"
        ? t("Approve {driver} for {where}? The MDM downloads it once and devices with fitting hardware install it.", { driver: r.driver.title, where })
        : action === "optional"
          ? t("Offer {driver} to users in {where}? It shows in the App store of PCs with fitting hardware and installs when a user picks it.", { driver: r.driver.title, where })
          : t("Roll back {driver} for {where}? Devices that installed it go back to their previous driver.", { driver: r.driver.title, where });
    if (!window.confirm(ask)) return;
    setBusy(true);
    setMsg(null);
    try {
      await api.post(`/drivers/${r.driver.update_id}/approve`, { group_id: target || null, action });
      setMsg({ ok: true, text: action === "install" ? t("Approved.") : action === "optional" ? t("Offered.") : t("Rollback approved.") });
      load();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  const enable = async () => {
    setBusy(true);
    setMsg(null);
    try {
      await api.patch("/settings", { values: { "drivers.discovery": true } });
      setMsg({ ok: true, text: t("Driver lookups are on. Staging searches for your PCs' hardware in its next round.") });
      load();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  const remove = async (r: Row) => {
    if (!window.confirm(t("Remove {driver}? It was added by hand; to get it back, add its file again.", { driver: r.driver.title }))) return;
    setBusy(true);
    setMsg(null);
    try {
      await api.del(`/drivers/${r.driver.update_id}`);
      setMsg({ ok: true, text: t("Driver removed.") });
      setQ("");
      load();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  const lift = async (b: Block, label: string) => {
    if (!window.confirm(t("Lift the block of {drivers} for {where}? Approved drivers are then installed again.", { drivers: label, where: groupName(b.device_group_id) }))) return;
    setBusy(true);
    setMsg(null);
    try {
      await api.del(`/drivers/blocks/${b.id}`);
      setMsg({ ok: true, text: t("Block lifted.") });
      load();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  const openBlock = (d: BlockedDriver | null) => {
    setMsg(null);
    setBlocking(d);
  };
  /** Show the new driver, also when no device needs it. */
  const added = (title: string) => {
    setAdding(false);
    setQ(title);
    setMsg({ ok: true, text: t("{driver} added. Approve or offer it in the list below.", { driver: title }) });
    if (needed) setNeeded(false);
    else load();
  };
  if (!data) return msg ? <Note tone="bad">{msg.text}</Note> : <p className="hint">{t("Loading…")}</p>;
  const used = data.cache.max_bytes > 0 ? Math.round((100 * data.cache.bytes) / data.cache.max_bytes) : 0;
  return (
    <>
      <div className="stats">
        <Stat icon={Cpu} label={t("Windows devices reporting hardware")} value={`${data.devices.reporting} / ${data.devices.windows}`} />
        <Stat icon={Search} label={t("Hardware IDs looked up")} value={`${data.lookups.checked} / ${data.lookups.hardware_ids}`} tone={data.lookups.errors > 0 ? "warn" : undefined} />
        <Stat icon={HardDrive} label={t("Space for driver files")} value={data.cache.max_bytes > 0 ? `${formatBytes(data.cache.bytes)} / ${formatBytes(data.cache.max_bytes)} (${used}%)` : t("Off")} />
      </div>
      {data.catalog?.changed && (
        <Note tone="bad">
          {t("The Microsoft Update Catalog's pages changed and MyDM can't read them any more, so driver lookups have stopped until MyDM is updated. Drivers already kept still reach devices, and you can add drivers by hand below.")}
          {data.catalog.error && <div className="hint">{data.catalog.error}</div>}
        </Note>
      )}
      {data.own_wsus && <Note>{t("PCs get drivers from your own WSUS server, so you approve drivers there, not in MyDM.")}</Note>}
      {!data.lookups.discovery && !data.own_wsus && (
        <Note>
          {t("Driver lookups are off (Settings, Driver updates). Drivers already approved are still delivered.")}{" "}
          {can(me, "setting.edit") && (
            <button disabled={busy} onClick={() => void enable()}>
              {t("Turn on driver lookups")}
            </button>
          )}
        </Note>
      )}
      {data.devices.reporting < data.devices.windows && (
        <Note>{tn(data.devices.windows - data.devices.reporting, "{n} Windows device doesn't report its hardware yet (older agent): it isn't counted.", "{n} Windows devices don't report their hardware yet (older agents): they aren't counted.")}</Note>
      )}
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
      {adding && <AddDriver maxFile={data.cache.max_file_bytes} onAdded={added} onClose={() => setAdding(false)} />}
      {blocking !== undefined && (
        <BlockForm
          key={blocking?.update_id ?? ""}
          driver={blocking}
          drivers={data.drivers.map((r) => r.driver)}
          groups={groups}
          group={target}
          onAdded={() => {
            setBlocking(undefined);
            setMsg({ ok: true, text: t("Blocked.") });
            load();
          }}
          onClose={() => setBlocking(undefined)}
        />
      )}
      <Section
        title={t("Drivers")}
        icon={Cpu}
        actions={
          <>
            <input type="search" placeholder={t("Search")} value={q} onChange={(e) => setQ(e.target.value)} />
            <label className="check">
              <input type="checkbox" checked={needed} onChange={(e) => setNeeded(e.target.checked)} />
              {t("Only drivers some device needs")}
            </label>
            <select value={target} onChange={(e) => setTarget(e.target.value)} aria-label={t("Approve for")}>
              <option value="">{t("All groups")}</option>
              {groups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
            {!adding && (
              <button
                disabled={data.own_wsus}
                onClick={() => {
                  setMsg(null);
                  setAdding(true);
                }}
              >
                <Plus size={16} aria-hidden="true" /> {t("Add by hand")}
              </button>
            )}
          </>
        }
      >
        {rows.length === 0 ? (
          <Empty icon={Cpu}>{q.trim() ? t("No driver matches the search.") : t("No drivers yet. Staging looks up the hardware Windows devices report; new results show here after its next round.")}</Empty>
        ) : (
          <>
            <table>
              <thead>
                <tr>
                  <th>{t("Driver")}</th>
                  <th>{t("Version")}</th>
                  <th>{t("Devices")}</th>
                  <th>{t("Size")}</th>
                  <th>{t("State")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {page.map((r) => {
                  const s = state(r);
                  const d = r.driver;
                  const shown = open === d.update_id && r.devices_needing > 0;
                  return (
                    <Fragment key={d.update_id}>
                      <tr>
                        <td>
                          <strong>{d.title}</strong>
                          <div className="hint">
                            {[d.driver_class, d.provider, d.company && d.company !== d.provider ? t("submitted by {company}", { company: d.company }) : null].filter(Boolean).join(" · ")}
                          </div>
                          {d.found_for === "manual" && <div className="hint">{t("Added by hand")}</div>}
                          {d.products.length > 0 && <div className="hint">{d.products.join(", ")}</div>}
                        </td>
                        <td>
                          {d.version ?? "—"}
                          {d.version_date && <div className="hint">{d.version_date}</div>}
                        </td>
                        <td>
                          {r.devices_needing > 0 ? (
                            <button type="button" className="small" aria-expanded={shown} title={t("Show these devices")} onClick={() => setOpen(shown ? "" : d.update_id)}>
                              {shown ? <ChevronDown aria-hidden="true" /> : <ChevronRight aria-hidden="true" />}
                              {r.devices_needing}
                            </button>
                          ) : (
                            r.devices_needing
                          )}
                          {r.devices_blocked > 0 && <div className="hint">{tn(r.devices_blocked, "{n} more with it blocked", "{n} more with it blocked")}</div>}
                          {(r.devices_own_driver ?? 0) > 0 && <div className="hint">{tn(r.devices_own_driver ?? 0, "{n} more keeps a driver that isn't from Windows", "{n} more keep a driver that isn't from Windows")}</div>}
                        </td>
                        <td>{formatBytes(d.file_size ?? d.size ?? 0)}</td>
                        <td>
                          <Status value={s.value} label={s.label} />
                          {r.approvals.map((a) => (
                            <div key={a.id} className="hint">
                              {a.action === "install"
                                ? t("Install: {group}", { group: groupName(a.group_id) })
                                : a.action === "optional"
                                  ? t("Offer: {group}", { group: groupName(a.group_id) })
                                  : t("Roll back: {group}", { group: groupName(a.group_id) })}
                            </div>
                          ))}
                          {d.fetch_error && <div className="hint">{d.fetch_error}</div>}
                          {d.signature_error && <div className="hint">{d.signature_error}</div>}
                          {d.signer && !d.signature_error && <div className="hint">{t("Signed by {signer}", { signer: d.signer })}</div>}
                        </td>
                        <td className="actions">
                          <button disabled={busy || data.own_wsus || r.blocked} onClick={() => decide(r, "install")}>
                            <Check size={16} aria-hidden="true" /> {t("Approve")}
                          </button>
                          <button disabled={busy || data.own_wsus || r.blocked} onClick={() => decide(r, "optional")} title={t("Users choose it in the App store")}>
                            <Store size={16} aria-hidden="true" /> {t("Offer")}
                          </button>
                          {r.approvals.some((a) => a.action === "install" || a.action === "optional") && (
                            <button disabled={busy} onClick={() => decide(r, "uninstall")}>
                              <RotateCcw size={16} aria-hidden="true" /> {t("Roll back")}
                            </button>
                          )}
                          {!r.blocked && can(me, "app.update.approve") && (
                            <button disabled={busy} onClick={() => openBlock(d)}>
                              <Ban size={16} aria-hidden="true" /> {t("Block")}
                            </button>
                          )}
                          {d.found_for === "manual" && r.approvals.length === 0 && (
                            <button className="danger" disabled={busy} onClick={() => remove(r)}>
                              <Trash2 size={16} aria-hidden="true" /> {t("Remove")}
                            </button>
                          )}
                        </td>
                      </tr>
                      {shown && (
                        <tr>
                          <td colSpan={6}>
                            <NeedingDevices id={d.update_id} groupName={groupName} />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
            {pager}
          </>
        )}
      </Section>
      <BlockList
        blocks={data.blocks ?? []}
        groupName={groupName}
        busy={busy}
        editable={can(me, "app.update.approve")}
        onNew={blocking === undefined ? () => openBlock(null) : undefined}
        onLift={(b, label) => void lift(b, label)}
      />
    </>
  );
}
