// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** "Unneeded drivers" on a Windows device's page (docs/DRIVER-UPDATES.md "Removing drivers a PC no
 * longer needs"): what could go, why and how much space it takes, removing it, what stays and why,
 * and what MyDM has removed. */
import { useState } from "react";
import { HardDrive, Trash2 } from "lucide-react";
import { api } from "./api";
import { AT_ONCE, deviceNames, driverStoreOf, request, split, whyText, type StorePackage } from "./driverStore";
import { fmtDateTime, t, tn } from "./i18n";
import { usePaged } from "./readable";
import { fail, Msg, type Flash } from "./pages";
import { formatBytes } from "./readable";
import { Empty, Note, Section } from "./ui";

function Name({ p }: { p: { original_name: string; provider?: string; inf: string } }) {
  return (
    <>
      <strong>{p.provider ?? p.original_name}</strong>
      <div className="muted small-text mono">
        {p.original_name} · {p.inf}
      </div>
    </>
  );
}

function Kept({ kept }: { kept: StorePackage[] }) {
  const { page, pager } = usePaged(kept, "driverStoreKept");
  return (
    <Section title={t("Drivers that stay")} icon={HardDrive}>
      <table>
        <thead>
          <tr>
            <th>{t("Driver")}</th>
            <th>{t("Version")}</th>
            <th>{t("Why it stays")}</th>
          </tr>
        </thead>
        <tbody>
          {page.map((p) => (
            <tr key={p.inf}>
              <td>
                <Name p={p} />
              </td>
              <td>{p.version ?? "—"}</td>
              <td>{whyText(p)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {pager}
    </Section>
  );
}

/** In the policy editor, beside the setting's form: schema texts are English only. */
export function DriverCleanupInfo() {
  return <Note>{t("\"Also remove Windows' record of that hardware\" is off unless you turn it on. With it on, a device plugged in again is set up as new and may lose its own settings, such as a name, volume or COM port.")}</Note>;
}

export function DeviceDriverStore({ deviceId, section, canRemove, onSent }: { deviceId: string; section: unknown; canRemove: boolean; onSent: () => void }) {
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState(false);
  const store = driverStoreOf(section);
  if (!store) return <Empty icon={HardDrive}>{t("This device doesn't report its driver packages: its agent is older, or it runs Windows 8.1 or earlier.")}</Empty>;
  const { removable, kept, bytes } = split(store);
  const picked = removable.filter((p) => chosen.has(p.inf));
  const days = store.setting.absent_days ?? 90;

  const remove = async () => {
    const packages = request(removable, chosen);
    const names = deviceNames(picked);
    const ask = [tn(packages.length, "Remove this driver package from the PC? It doesn't come back by itself.", "Remove these {n} driver packages from the PC? They don't come back by themselves.")];
    if (names) ask.push(t("This also removes Windows' record of devices unplugged long ago: {names}. Plugged in again, such a device is set up as new and may lose its own settings.", { names }));
    if (!confirm(ask.join("\n\n"))) return;
    setBusy(true);
    try {
      await api.post(`/devices/${deviceId}/driver-cleanup`, { packages });
      setChosen(new Set());
      setMsg(t("Sent. The PC checks each package again and removes it at its next sync; this list then updates."));
      onSent();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const toggle = (inf: string) => {
    const next = new Set(chosen);
    if (!next.delete(inf)) next.add(inf);
    setChosen(next);
  };

  return (
    <>
      <Section
        title={t("Unneeded drivers")}
        icon={Trash2}
        actions={
          canRemove &&
          removable.length > 0 && (
            <button className="danger" disabled={busy || picked.length === 0 || picked.length > AT_ONCE} onClick={remove}>
              <Trash2 aria-hidden="true" />
              {t("Remove chosen")}
            </button>
          )
        }
      >
        <p className="hint">{t("Driver packages from other makers that Windows keeps although this PC no longer needs them. The PC decides; Windows' own drivers are never listed.")}</p>
        {store.from_policy ? (
          <Note>{store.setting.mode === "remove" ? t("A policy removes these once a day.") : t("A policy only reports these. Set Driver cleanup to remove them automatically.")}</Note>
        ) : (
          <Note>{t("No policy cleans up drivers here. Hardware counts as gone after {days} days, and the previous version of each driver stays.", { days })}</Note>
        )}
        <Msg msg={msg} />
        {picked.length > AT_ONCE && <Note tone="bad">{t("At most {n} at a time.", { n: AT_ONCE })}</Note>}
        {removable.length === 0 ? (
          <Empty icon={HardDrive}>{t("Nothing to remove: the PC needs all its driver packages, or can't tell.")}</Empty>
        ) : (
          <>
            {deviceNames(removable) && <Note>{t("This also removes Windows' record of devices unplugged long ago: {names}. Plugged in again, such a device is set up as new and may lose its own settings.", { names: deviceNames(removable) })}</Note>}
            <p>{tn(removable.length, "{n} package, {size}", "{n} packages, {size}", { size: formatBytes(bytes) })}</p>
            <table>
              <thead>
                <tr>
                  {canRemove && (
                    <th>
                      <input
                        type="checkbox"
                        aria-label={t("Select all")}
                        checked={picked.length > 0 && picked.length === Math.min(removable.length, AT_ONCE)}
                        onChange={(e) => setChosen(new Set(e.target.checked ? removable.slice(0, AT_ONCE).map((p) => p.inf) : []))}
                      />
                    </th>
                  )}
                  <th>{t("Driver")}</th>
                  <th>{t("Version")}</th>
                  <th>{t("Why it can go")}</th>
                  <th>{t("Size")}</th>
                </tr>
              </thead>
              <tbody>
                {removable.map((p) => (
                  <tr key={p.inf}>
                    {canRemove && (
                      <td>
                        <input type="checkbox" aria-label={t("Select {name} {version}", { name: p.original_name, version: p.version ?? "" })} checked={chosen.has(p.inf)} onChange={() => toggle(p.inf)} />
                      </td>
                    )}
                    <td>
                      <Name p={p} />
                    </td>
                    <td>
                      {p.version ?? "—"}
                      {p.date && <div className="muted small-text">{p.date}</div>}
                    </td>
                    <td>
                      {whyText(p)}
                      {deviceNames([p]) && <div className="muted small-text">{t("Also removes Windows' record of: {names}", { names: deviceNames([p]) })}</div>}
                    </td>
                    <td>{p.size === undefined ? "—" : formatBytes(p.size)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </Section>
      {store.removed.length > 0 && (
        <Section title={t("Removed by MyDM")} icon={Trash2}>
          <table>
            <thead>
              <tr>
                <th>{t("When")}</th>
                <th>{t("Driver")}</th>
                <th>{t("Version")}</th>
                <th>{t("Size")}</th>
              </tr>
            </thead>
            <tbody>
              {store.removed.slice(0, 20).map((p) => (
                <tr key={`${p.at} ${p.inf}`}>
                  <td className="small-text">{fmtDateTime(p.at)}</td>
                  <td>
                    <Name p={p} />
                  </td>
                  <td>{p.version ?? "—"}</td>
                  <td>{p.size === undefined ? "—" : formatBytes(p.size)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}
      {kept.length > 0 && <Kept kept={kept} />}
    </>
  );
}
