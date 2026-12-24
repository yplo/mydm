// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** Location and lost mode (docs/contracts/v1.md §42): the device page's Location section and the
 * Locations page (latest per device, location sites). Coordinates, site names and a
 * map drawn without tiles (locationMap.tsx). Every read is audited on the server. */
import { useEffect, useMemo, useState } from "react";
import { Crosshair, MapPinned, Siren, Trash2 } from "lucide-react";
import { api } from "./api";
import { InnerLink, Empty, Note, Section } from "./ui";
import { t } from "./i18n";
import type { Spot } from "./geo";
import { LocationMap } from "./locationMap";

export interface LocationRow {
  device_id: string;
  at: string;
  trigger: string;
  lat?: number | null;
  lon?: number | null;
  accuracy_m?: number | null;
  source?: string | null;
  ssid?: string | null;
  site_name?: string | null;
  battery_percent?: number | null;
  hostname?: string | null;
}

export interface Site {
  id: string;
  name: string;
  building?: string | null;
  floor?: string | null;
  lat?: number | null;
  lon?: number | null;
  bssids: string[];
  ssids: string[];
  subnets: string[];
}

/** Where a report puts the device, in words: site, then coordinates, then nothing known. */
export function placeText(r: Pick<LocationRow, "site_name" | "lat" | "lon" | "accuracy_m">): string {
  const coords = r.lat != null && r.lon != null ? `${r.lat.toFixed(5)}, ${r.lon.toFixed(5)}` : null;
  const acc = r.accuracy_m != null ? ` (±${Math.round(r.accuracy_m)} m)` : "";
  if (r.site_name && coords) return `${r.site_name} · ${coords}`;
  if (r.site_name) return r.site_name;
  if (coords) return coords + acc;
  return t("No position in this report");
}

export function triggerText(trigger: string): string {
  const m: Record<string, string> = {
    scheduled: t("Scheduled"),
    movement: t("Moved"),
    network_change: t("Network changed"),
    shutdown: t("Shutting down"),
    last_gasp: t("Battery nearly empty"),
    lost_mode: t("Lost mode"),
    command: t("Asked for"),
    boot: t("Started"),
  };
  return m[trigger] ?? trigger;
}

/** The reports that carry a position, as points of the map. */
export function mapSpots(rows: LocationRow[]): Spot[] {
  return rows.flatMap((r) =>
    r.lat == null || r.lon == null
      ? []
      : [
          {
            key: `${r.device_id}|${r.at}|${r.trigger}`,
            lat: r.lat,
            lon: r.lon,
            accuracyM: r.accuracy_m,
            label: [r.hostname, r.site_name, new Date(r.at).toLocaleString(), triggerText(r.trigger)].filter(Boolean).join(" · "),
          },
        ],
  );
}

/** The sites that have a position. */
export function mapSites(sites: Site[]): Spot[] {
  return sites.flatMap((s) => (s.lat == null || s.lon == null ? [] : [{ key: s.id, lat: s.lat, lon: s.lon, label: s.name }]));
}

/** Split a text area into a clean list (one per line or comma). */
export function listOf(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** The lost-mode request body; the agent shows `message` and `phone`. */
export function lostModeBody(message: string, phone: string, sound: boolean): Record<string, unknown> {
  const b: Record<string, unknown> = { message: message.trim(), play_sound: sound };
  if (phone.trim()) b.phone = phone.trim();
  return b;
}

const err = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** The device page's Location section: last place and history, Locate, lost mode. */
export function DeviceLocation({ deviceId, personal, canLostMode }: { deviceId: string; personal: boolean; canLostMode: boolean }) {
  const [data, setData] = useState<{ reported: boolean; lost_mode: boolean; reporting_allowed: boolean; items: LocationRow[] } | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [sites, setSites] = useState<Site[]>([]);
  const spots = useMemo(() => mapSpots(data?.items ?? []), [data]);
  const places = useMemo(() => mapSites(sites), [sites]);
  const [lost, setLost] = useState({ open: false, message: "", phone: "", sound: false });
  const load = () =>
    api
      .get<{ reported: boolean; lost_mode: boolean; reporting_allowed: boolean; items: LocationRow[] }>(`/devices/${deviceId}/locations?limit=50`)
      .then(setData)
      .catch((e) => setMsg(err(e)));
  useEffect(() => {
    load();
    // The map does without the sites when they can't be read.
    if (!personal) api.get<{ items: Site[] }>("/location-sites").then((v) => setSites(v.items)).catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deviceId]);

  if (personal) return <p className="muted">{t("Personal phones never report their location.")}</p>;
  const act = async (f: () => Promise<unknown>, done: string) => {
    try {
      await f();
      setMsg(done);
      load();
    } catch (e) {
      setMsg(err(e));
    }
  };
  const last = data?.items[0];
  return (
    <>
      {data?.lost_mode && <Note tone="bad">{t("This device is in lost mode.")}</Note>}
      {data && !data.reported && <p className="muted">{t("Not reported. The device reports once a policy turns on location reporting, or in lost mode.")}</p>}
      {last && (
        <p>
          <strong>{placeText(last)}</strong> · {new Date(last.at).toLocaleString()} · {triggerText(last.trigger)}
        </p>
      )}
      <div className="buttons">
        <button onClick={() => act(() => api.post(`/devices/${deviceId}/locate`, {}), t("Location asked for; the device answers at its next sync."))}>
          <Crosshair aria-hidden="true" />
          {t("Locate now")}
        </button>
        {canLostMode &&
          (data?.lost_mode ? (
            <button onClick={() => act(() => api.del(`/devices/${deviceId}/lost-mode`), t("Leaving lost mode at the next sync."))}>
              <Siren aria-hidden="true" />
              {t("End lost mode")}
            </button>
          ) : (
            <button className="danger" onClick={() => setLost({ ...lost, open: !lost.open })}>
              <Siren aria-hidden="true" />
              {t("Lost mode")}
            </button>
          ))}
      </div>
      {lost.open && !data?.lost_mode && (
        <fieldset>
          <legend>{t("The phone shows only this message and a call button, and reports its location every 2 minutes.")}</legend>
          <label>
            {t("Message")} <input maxLength={200} value={lost.message} onChange={(e) => setLost({ ...lost, message: e.target.value })} />
          </label>
          <label>
            {t("Phone number to call")} <input maxLength={32} value={lost.phone} onChange={(e) => setLost({ ...lost, phone: e.target.value })} />
          </label>
          <label>
            <input type="checkbox" checked={lost.sound} onChange={(e) => setLost({ ...lost, sound: e.target.checked })} /> {t("Ring for 2 minutes")}
          </label>
          <div className="buttons">
            <button
              className="danger"
              disabled={!lost.message.trim()}
              onClick={() => {
                setLost({ ...lost, open: false });
                act(() => api.post(`/devices/${deviceId}/lost-mode`, lostModeBody(lost.message, lost.phone, lost.sound)), t("Lost mode starts at the next sync."));
              }}
            >
              {t("Start lost mode")}
            </button>
          </div>
        </fieldset>
      )}
      {msg && <Note>{msg}</Note>}
      {spots.length > 0 && <LocationMap key={deviceId} spots={spots} sites={places} path label={t("Map of this device's reported positions")} />}
      {data && data.items.length > 1 && (
        <table>
          <thead>
            <tr>
              <th>{t("When")}</th>
              <th>{t("Where")}</th>
              <th>{t("Why")}</th>
              <th>{t("Battery")}</th>
            </tr>
          </thead>
          <tbody>
            {data.items.map((r) => (
              <tr key={r.at + r.trigger}>
                <td>{new Date(r.at).toLocaleString()}</td>
                <td>{placeText(r)}</td>
                <td>{triggerText(r.trigger)}</td>
                <td>{r.battery_percent != null ? `${r.battery_percent}%` : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

/** The Locations page: the newest report of each device, and the location sites. */
export function Locations({ canManage }: { canManage: boolean }) {
  const [rows, setRows] = useState<LocationRow[] | null>(null);
  const [sites, setSites] = useState<Site[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const spots = useMemo(() => mapSpots(rows ?? []), [rows]);
  const places = useMemo(() => mapSites(sites), [sites]);
  const [form, setForm] = useState({ name: "", building: "", lat: "", lon: "", bssids: "", ssids: "", subnets: "" });
  const load = () => {
    api.get<{ items: LocationRow[] }>("/locations/latest").then((v) => setRows(v.items)).catch((e) => setMsg(err(e)));
    api.get<{ items: Site[] }>("/location-sites").then((v) => setSites(v.items)).catch((e) => setMsg(err(e)));
  };
  useEffect(load, []);
  const add = async () => {
    try {
      await api.post("/location-sites", {
        name: form.name,
        building: form.building || null,
        lat: form.lat ? Number(form.lat) : null,
        lon: form.lon ? Number(form.lon) : null,
        bssids: listOf(form.bssids),
        ssids: listOf(form.ssids),
        subnets: listOf(form.subnets),
      });
      setForm({ name: "", building: "", lat: "", lon: "", bssids: "", ssids: "", subnets: "" });
      load();
    } catch (e) {
      setMsg(err(e));
    }
  };
  const remove = async (s: Site) => {
    if (!confirm(t("Delete the site {name}?", { name: s.name }))) return;
    try {
      await api.del(`/location-sites/${s.id}`);
      load();
    } catch (e) {
      setMsg(err(e));
    }
  };
  return (
    <>
      {msg && <Note tone="bad">{msg}</Note>}
      <Section title={t("Last known locations")} icon={MapPinned}>
        {rows && rows.length === 0 ? (
          <Empty icon={MapPinned}>{t("No device has reported a location yet.")}</Empty>
        ) : (
          <>
          <LocationMap spots={spots} sites={places} label={t("Map of the devices' last known positions")} />
          <table>
            <thead>
              <tr>
                <th>{t("Device")}</th>
                <th>{t("Where")}</th>
                <th>{t("When")}</th>
                <th>{t("Why")}</th>
              </tr>
            </thead>
            <tbody>
              {rows?.map((r) => (
                <tr key={r.device_id}>
                  <td>
                    <InnerLink href={`#/device/${r.device_id}`}>{r.hostname ?? r.device_id.slice(0, 8)}</InnerLink>
                  </td>
                  <td>{placeText(r)}</td>
                  <td>{new Date(r.at).toLocaleString()}</td>
                  <td>{triggerText(r.trigger)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          </>
        )}
      </Section>
      <Section title={t("Location sites")} icon={MapPinned}>
        <p className="hint">{t("Reports are matched to a site by the Wi-Fi access point (BSSID), then the network name (SSID), then the device's subnet. The site's position stands in when the report has none.")}</p>
        <table>
          <thead>
            <tr>
              <th>{t("Name")}</th>
              <th>{t("Position")}</th>
              <th>{t("Matched by")}</th>
              {canManage && <th />}
            </tr>
          </thead>
          <tbody>
            {sites.map((s) => (
              <tr key={s.id}>
                <td>{[s.name, s.building, s.floor].filter(Boolean).join(" · ")}</td>
                <td>{s.lat != null && s.lon != null ? `${s.lat}, ${s.lon}` : "—"}</td>
                <td>{[...s.bssids, ...s.ssids, ...s.subnets].join(", ") || "—"}</td>
                {canManage && (
                  <td>
                    <button aria-label={t("Delete")} onClick={() => remove(s)}>
                      <Trash2 aria-hidden="true" />
                    </button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
        {canManage && (
          <fieldset>
            <legend>{t("Add a site")}</legend>
            <label>
              {t("Name")} <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </label>
            <label>
              {t("Building")} <input value={form.building} onChange={(e) => setForm({ ...form, building: e.target.value })} />
            </label>
            <label>
              {t("Latitude")} <input value={form.lat} onChange={(e) => setForm({ ...form, lat: e.target.value })} />
            </label>
            <label>
              {t("Longitude")} <input value={form.lon} onChange={(e) => setForm({ ...form, lon: e.target.value })} />
            </label>
            <label>
              {t("Access points (BSSIDs)")} <textarea value={form.bssids} onChange={(e) => setForm({ ...form, bssids: e.target.value })} />
            </label>
            <label>
              {t("Network names (SSIDs)")} <textarea value={form.ssids} onChange={(e) => setForm({ ...form, ssids: e.target.value })} />
            </label>
            <label>
              {t("Subnets")} <textarea placeholder="10.1.0.0/16" value={form.subnets} onChange={(e) => setForm({ ...form, subnets: e.target.value })} />
            </label>
            <div className="buttons">
              <button className="primary" disabled={!form.name.trim()} onClick={add}>
                {t("Add site")}
              </button>
            </div>
          </fieldset>
        )}
      </Section>
    </>
  );
}
