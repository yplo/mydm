// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Driver updates (PLAN.md, "Driver updates from Windows Update"; mdm-api/src/drivers.rs): drivers
// staging found in the Microsoft Update Catalog for the hardware Windows devices report, how many
// devices each is an update for, and approving or rolling them back per group. Devices get
// approved drivers only from the MDM's copy (a managed "Drivers: <group>" policy), never from
// Microsoft.

import { useEffect, useMemo, useState } from "react";
import { Check, Cpu, HardDrive, Plus, RotateCcw, Search, Store } from "lucide-react";
import { api } from "./api";
import { formatBytes, usePaged } from "./readable";
import { Empty, Note, Section, Stat, Status } from "./ui";
import { t, tn } from "./i18n";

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
  approvals: Approval[];
}
interface List {
  drivers: Row[];
  devices: { windows: number; reporting: number };
  cache: { bytes: number; max_bytes: number; max_file_bytes: number };
  lookups: { hardware_ids: number; checked: number; errors: number; last_checked?: string | null; discovery: boolean };
  catalog?: { changed: boolean; ok_at?: string | null; changed_at?: string | null; error?: string | null };
}
interface Group {
  id: string;
  name: string;
}

/** What the MDM does with the driver now. */
function state(r: Row): { value: string; label: string } {
  if (r.driver.signature_error) return { value: "failed", label: t("Signature check failed") };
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
  const [needed, setNeeded] = useState(true);
  const [q, setQ] = useState("");
  const [target, setTarget] = useState("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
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
      {!data.lookups.discovery && <Note>{t("Driver lookups are off (Settings, Driver updates). Drivers already approved are still delivered.")}</Note>}
      {data.devices.reporting < data.devices.windows && (
        <Note>{tn(data.devices.windows - data.devices.reporting, "{n} Windows device doesn't report its hardware yet (older agent): it isn't counted.", "{n} Windows devices don't report their hardware yet (older agents): they aren't counted.")}</Note>
      )}
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
      <Section
        title={t("Drivers from the Microsoft Update Catalog")}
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
          </>
        }
      >
        {rows.length === 0 ? (
          <Empty icon={Cpu}>{t("No drivers yet. Staging looks up the hardware Windows devices report; new results show here after its next round.")}</Empty>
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
                  return (
                    <tr key={d.update_id}>
                      <td>
                        <strong>{d.title}</strong>
                        <div className="hint">
                          {[d.driver_class, d.provider, d.company && d.company !== d.provider ? t("submitted by {company}", { company: d.company }) : null].filter(Boolean).join(" · ")}
                        </div>
                        {d.products.length > 0 && <div className="hint">{d.products.join(", ")}</div>}
                      </td>
                      <td>
                        {d.version ?? "—"}
                        {d.version_date && <div className="hint">{d.version_date}</div>}
                      </td>
                      <td>{r.devices_needing}</td>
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
                        <button disabled={busy} onClick={() => decide(r, "install")}>
                          <Check size={16} aria-hidden="true" /> {t("Approve")}
                        </button>
                        <button disabled={busy} onClick={() => decide(r, "optional")} title={t("Users choose it in the App store")}>
                          <Store size={16} aria-hidden="true" /> {t("Offer")}
                        </button>
                        {r.approvals.some((a) => a.action === "install" || a.action === "optional") && (
                          <button disabled={busy} onClick={() => decide(r, "uninstall")}>
                            <RotateCcw size={16} aria-hidden="true" /> {t("Roll back")}
                          </button>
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
      <AddByHand onAdded={load} />
    </>
  );
}

/** Add a driver from a .cab the admin downloaded (air-gapped sites, or while lookups can't run). */
function AddByHand({ onAdded }: { onAdded: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [version, setVersion] = useState("");
  const [ids, setIds] = useState("");
  const [provider, setProvider] = useState("");
  const [cls, setCls] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const add = async () => {
    if (!file) return;
    setBusy(true);
    setMsg(null);
    try {
      const b = await api.upload<{ sha256: string }>("/content", file);
      await api.post("/drivers/manual", {
        sha256: b.sha256,
        title: title.trim(),
        version: version.trim(),
        hardware_ids: ids.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean),
        provider: provider.trim() || null,
        driver_class: cls.trim() || null,
      });
      setMsg({ ok: true, text: t("Driver added. Approve it for a group above.") });
      setFile(null);
      setTitle("");
      setVersion("");
      setIds("");
      onAdded();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  return (
    <Section title={t("Add a driver by hand")} icon={Plus}>
      <p className="hint">{t("For a driver package (.cab) downloaded from the Microsoft Update Catalog or the hardware maker. Devices install it only where its hardware IDs fit, after checking it is signed by Microsoft.")}</p>
      <div className="form">
        <label>
          {t("Driver package (.cab)")}
          <input type="file" accept=".cab" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        </label>
        <label>
          {t("Name")}
          <input value={title} onChange={(e) => setTitle(e.target.value)} />
        </label>
        <label>
          {t("Version")}
          <input value={version} placeholder="12.19.2.68" onChange={(e) => setVersion(e.target.value)} />
        </label>
        <label>
          {t("Hardware IDs, one per line")}
          <textarea rows={3} value={ids} placeholder={"PCI\\VEN_8086&DEV_15BB"} onChange={(e) => setIds(e.target.value)} /> {/* i18n-ignore */}
        </label>
        <label>
          {t("Provider")}
          <input value={provider} onChange={(e) => setProvider(e.target.value)} />
        </label>
        <label>
          {t("Driver class")}
          <input value={cls} onChange={(e) => setCls(e.target.value)} />
        </label>
        <button disabled={busy || !file || !title.trim() || !version.trim() || !ids.trim()} onClick={add}>
          <Plus size={16} aria-hidden="true" /> {t("Add driver")}
        </button>
      </div>
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
    </Section>
  );
}
