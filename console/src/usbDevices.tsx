// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** USB device control on Windows and Linux (docs/contracts/v1.md §59, docs/USB-CONTROL.md): the
 * USB devices page under Security (users' requests, events, models seen) and the USB block on a
 * device's page (its events, allow a device, suspend blocking). */
import { useState } from "react";
import { Inbox, Pause, Usb } from "lucide-react";
import { api } from "./api";
import { durationLabel } from "./appControl";
import { fmtDateTime, t } from "./i18n";
import { Pager } from "./pager";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Empty, InnerLink, Note, Section, Status } from "./ui";
import { useKept, useKeptNumber, useKeptOffset, useLastPage } from "./place";

export interface UsbDevice {
  vendor_id: string;
  product_id: string;
  manufacturer?: string | null;
  product?: string | null;
  serial?: string | null;
}

interface EventRow {
  id: string;
  device_id: string;
  hostname?: string | null;
  at: string;
  kind: string;
  usb_id: string;
  serial?: string | null;
  usb_device: UsbDevice;
  user_name?: string | null;
  rule?: string | null;
  mechanism?: string | null;
  count: number;
}

interface RequestRow {
  id: string;
  device_id: string;
  hostname?: string | null;
  usb_id: string;
  serial?: string | null;
  usb_device: UsbDevice;
  reason?: string | null;
  minutes: number;
  user_name?: string | null;
  status: string;
  until?: string | null;
}

interface ModelRow {
  usb_id: string;
  name?: string | null;
  devices: number;
  blocked: number;
  would_block: number;
  last_seen: string;
}

const PAGE = 50;

/** A name for people: the device's own product and maker, else its IDs. */
export function usbName(d: UsbDevice): string {
  const m = d.manufacturer?.trim();
  const p = d.product?.trim();
  if (p && m && !p.startsWith(m)) return `${m} ${p}`;
  return p || (m ? `${m} ${d.vendor_id}:${d.product_id}` : `USB ${d.vendor_id}:${d.product_id}`); // i18n-ignore
}

/** What happened, in words; a kind this console doesn't know is shown as sent. */
export function usbKindText(kind: string): string {
  const m: Record<string, string> = {
    connected: t("Plugged in"),
    disconnected: t("Unplugged"),
    blocked: t("Blocked"),
    would_block: t("Would be blocked"),
    allowed_by_exception: t("Allowed by an exception"),
  };
  return m[kind] ?? kind.replace(/_/g, " ");
}

function kindTone(kind: string): string {
  return kind === "blocked" ? "failed" : kind === "would_block" ? "warning" : "done";
}

function DeviceLink({ id, name }: { id: string; name?: string | null }) {
  return <InnerLink href={`#/device/${id}/usb`}>{name ?? id.slice(0, 8)}</InnerLink>;
}

function Events({ deviceId }: { deviceId?: string }) {
  const [kind, setKind] = useKept("usbEvents.kind", "");
  const [offset, setOffset] = useKeptOffset("usbEvents", PAGE);
  const q = new URLSearchParams({ limit: String(PAGE), offset: String(offset) });
  if (kind) q.set("kind", kind);
  if (deviceId) q.set("device_id", deviceId);
  const [page, err] = useLoad<{ items: EventRow[]; total: number }>(`/usb/events?${q}`, [kind, offset, deviceId]);
  useLastPage(page?.total, offset, PAGE, setOffset);
  return (
    <>
      <div className="buttons">
        <select
          aria-label={t("Which events")}
          value={kind}
          onChange={(e) => {
            setKind(e.target.value);
            setOffset(0);
          }}
        >
          <option value="">{t("All")}</option>
          {["blocked", "would_block", "connected", "allowed_by_exception"].map((k) => (
            <option key={k} value={k}>
              {usbKindText(k)}
            </option>
          ))}
        </select>
      </div>
      {err && <Note tone="bad">{err}</Note>}
      {page && page.items.length === 0 && <Empty icon={Usb}>{t("No USB events yet.")}</Empty>}
      {page && page.items.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("When")}</th>
              {!deviceId && <th>{t("Device")}</th>}
              <th>{t("USB device")}</th>
              <th>{t("What happened")}</th>
              <th>{t("Account")}</th>
            </tr>
          </thead>
          <tbody>
            {page.items.map((e) => (
              <tr key={e.id}>
                <td className="small-text">{fmtDateTime(e.at)}</td>
                {!deviceId && (
                  <td>
                    <DeviceLink id={e.device_id} name={e.hostname} />
                  </td>
                )}
                <td>
                  <strong>{usbName(e.usb_device)}</strong>
                  <div className="muted small-text mono">
                    {e.usb_id}
                    {e.serial && ` · ${e.serial}`}
                  </div>
                </td>
                <td>
                  <Status value={kindTone(e.kind)} label={usbKindText(e.kind)} />
                  {e.count > 1 && <span className="muted small-text"> ×{e.count}</span>}
                  {e.rule && <div className="muted small-text">{t("rule {id}", { id: e.rule })}</div>}
                </td>
                <td>{e.user_name ?? <span className="muted">—</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {page && <Pager offset={offset} limit={PAGE} total={page.total} onOffset={setOffset} />}
    </>
  );
}

function Requests({ canManage }: { canManage: boolean }) {
  const [open, setOpen] = useState(true);
  const [rows, err, reload] = useLoad<RequestRow[]>(`/usb/requests?open=${open}&limit=200`, [open]);
  const [msg, setMsg] = useState<Flash>(null);
  const act = async (r: RequestRow, what: "approve" | "deny", body: object) => {
    try {
      await api.post(`/usb/requests/${r.id}/${what}`, body);
      setMsg(what === "approve" ? t("Approved {name}.", { name: usbName(r.usb_device) }) : t("Declined {name}.", { name: usbName(r.usb_device) }));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section
      title={t("Users' requests")}
      icon={Inbox}
      actions={
        <label className="inline">
          <input type="checkbox" checked={!open} onChange={(e) => setOpen(!e.target.checked)} /> {t("Show finished requests")}
        </label>
      }
    >
      <p className="hint">{t("People ask from the notification or the tray's Blocked apps list. Approving allows that one stick on that PC for a while; allow a model everywhere with a rule in the policy.")}</p>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {rows && rows.length === 0 && <Empty icon={Inbox}>{t("No requests waiting.")}</Empty>}
      {rows && rows.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Device")}</th>
              <th>{t("USB device")}</th>
              <th>{t("Reason")}</th>
              <th>{t("State")}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td>
                  <DeviceLink id={r.device_id} name={r.hostname} />
                  {r.user_name && <div className="muted small-text">{r.user_name}</div>}
                </td>
                <td>
                  <strong>{usbName(r.usb_device)}</strong>
                  <div className="muted small-text mono">
                    {r.usb_id}
                    {r.serial && ` · ${r.serial}`}
                  </div>
                </td>
                <td>
                  {r.reason ?? <span className="muted">—</span>}
                  <div className="muted small-text">{t("asked for {duration}", { duration: durationLabel(r.minutes) })}</div>
                </td>
                <td>
                  <Status value={r.status === "approved" ? "done" : r.status === "denied" ? "failed" : r.status} label={r.status} />
                  {r.until && <div className="muted small-text">{t("until {when}", { when: fmtDateTime(r.until) })}</div>}
                </td>
                <td>{canManage && r.status === "pending" && <Decide r={r} act={act} />}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}

function Decide({ r, act }: { r: RequestRow; act: (r: RequestRow, what: "approve" | "deny", body: object) => void }) {
  const [minutes, setMinutes] = useState(r.minutes);
  const [anySerial, setAnySerial] = useState(false);
  const [note, setNote] = useState("");
  const choices = Array.from(new Set([60, 480, 1440, 7 * 1440, 30 * 1440, r.minutes])).sort((a, b) => a - b);
  return (
    <div className="row">
      <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} aria-label={t("How long")}>
        {choices.map((m) => (
          <option key={m} value={m}>
            {durationLabel(m)}
          </option>
        ))}
      </select>
      {r.serial && (
        <label className="inline">
          <input type="checkbox" checked={anySerial} onChange={(e) => setAnySerial(e.target.checked)} /> {t("Any device of this model")}
        </label>
      )}
      <input placeholder={t("Note to the user (optional)")} value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
      <button onClick={() => act(r, "approve", { minutes, any_serial: anySerial, note: note || undefined })}>{t("Approve")}</button>
      <button onClick={() => act(r, "deny", { note: note || undefined })}>{t("Deny")}</button>
    </div>
  );
}

function Models() {
  const [days, setDays] = useKeptNumber("usbModels.days", 30, [7, 30, 90, 365]);
  const [rows, err] = useLoad<{ items: ModelRow[] }>(`/usb/models?days=${days}&limit=500`, [days]);
  return (
    <>
      <div className="buttons">
        <select aria-label={t("Period")} value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {[7, 30, 90, 365].map((d) => (
            <option key={d} value={d}>
              {t("Last {n} days", { n: String(d) })}
            </option>
          ))}
        </select>
      </div>
      {err && <Note tone="bad">{err}</Note>}
      {rows && rows.items.length === 0 && <Empty icon={Usb}>{t("No USB devices seen in this period.")}</Empty>}
      {rows && rows.items.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("USB device")}</th>
              <th>{t("PCs")}</th>
              <th>{t("Blocked")}</th>
              <th>{t("Would be blocked")}</th>
              <th>{t("Last seen")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.items.map((m) => (
              <tr key={m.usb_id}>
                <td>
                  <strong>{m.name ?? `USB ${m.usb_id}`}</strong> {/* i18n-ignore */}
                  <div className="muted small-text mono">{m.usb_id}</div>
                </td>
                <td>{m.devices}</td>
                <td>{m.blocked}</td>
                <td>{m.would_block}</td>
                <td className="small-text">{fmtDateTime(m.last_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

/** Security → USB devices. */
export function UsbPage({ canManage }: { canManage: boolean }) {
  return (
    <>
      <Requests canManage={canManage} />
      <Section title={t("Events")} icon={Usb}>
        <p className="hint">{t("USB devices plugged into Windows and Linux PCs, as the setting USB device control records them.")}</p>
        <Events />
      </Section>
      <Section title={t("Models seen")} icon={Usb}>
        <Models />
      </Section>
    </>
  );
}

/** The USB block on a device's page. */
export function DeviceUsb({ deviceId, canManage }: { deviceId: string; canManage: boolean }) {
  const [usbId, setUsbId] = useState("");
  const [serial, setSerial] = useState("");
  const [minutes, setMinutes] = useState(1440);
  const [msg, setMsg] = useState<Flash>(null);
  const run = async (path: string, body: object, ok: string) => {
    try {
      await api.post(`/devices/${deviceId}/usb/${path}`, body);
      setMsg(ok);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const [vendor, product] = usbId.trim().toLowerCase().split(":");
  const valid = /^[0-9a-f]{4}$/.test(vendor ?? "") && /^[0-9a-f]{4}$/.test(product ?? "");
  return (
    <>
      <Section title={t("USB devices")} icon={Usb}>
        <Events deviceId={deviceId} />
      </Section>
      {canManage && (
        <Section title={t("Allow or stop blocking")} icon={Pause}>
          <Msg msg={msg} />
          <div className="row">
            <input aria-label={t("Vendor and product ID")} placeholder="0781:5581" value={usbId} onChange={(e) => setUsbId(e.target.value)} />
            <input aria-label={t("Serial number (optional)")} placeholder={t("Serial number (optional)")} value={serial} maxLength={126} onChange={(e) => setSerial(e.target.value)} />
            <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} aria-label={t("How long")}>
              {[60, 480, 1440, 7 * 1440, 30 * 1440].map((m) => (
                <option key={m} value={m}>
                  {durationLabel(m)}
                </option>
              ))}
            </select>
            <button
              disabled={!valid}
              onClick={() =>
                run(
                  "allow",
                  { match: { vendor_id: vendor, product_id: product, serial: serial.trim() || undefined }, minutes },
                  t("The device allows it at its next sync."),
                )
              }
            >
              {t("Allow on this PC")}
            </button>
          </div>
          <div className="buttons">
            <button onClick={() => confirm(t("Stop blocking USB devices on this PC for an hour? Blocks are only recorded meanwhile.")) && run("suspend", { minutes: 60 }, t("The device stops blocking at its next sync."))}>
              {t("Stop blocking for an hour")}
            </button>
            <button onClick={() => run("suspend", { minutes: 0 }, t("The device blocks again at its next sync."))}>{t("Block again now")}</button>
          </div>
        </Section>
      )}
    </>
  );
}
