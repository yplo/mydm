// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** "On devices" on an app's page: each installed version with the devices that have it, every
 * device opening its page. */
import { t, tn } from "./i18n";
import { ObjLinks } from "./ui";

export interface InstalledVersion {
  version: string;
  devices: number;
  /** The devices by name, at most 200; missing for callers who may not see devices. */
  on?: { device_id: string; hostname?: string | null }[];
}

/** Names shown before the rest folds away. */
const SHOWN = 5;

const items = (on: NonNullable<InstalledVersion["on"]>) => on.map((d) => ({ id: d.device_id, name: d.hostname || d.device_id.slice(0, 8) }));

export function OnDevices({ installed }: { installed: InstalledVersion[] }) {
  return (
    <table>
      <thead>
        <tr>
          <th>{t("Version")}</th>
          <th>{t("Devices")}</th>
        </tr>
      </thead>
      <tbody>
        {installed.map((i) => {
          const on = i.on ?? [];
          const rest = i.devices - SHOWN;
          return (
            <tr key={i.version}>
              <td>{i.version || t("unknown")}</td>
              <td>
                {!on.length ? (
                  tn(i.devices, "{n} device", "{n} devices")
                ) : (
                  <>
                    <ObjLinks kind="device" items={items(on.slice(0, SHOWN))} />
                    {rest > 0 && (
                      <details>
                        <summary>{t("and {n} more", { n: rest })}</summary>
                        <ObjLinks kind="device" items={items(on.slice(SHOWN))} />
                        {i.devices > on.length && <> {t("and {n} more", { n: i.devices - on.length })}</>}
                      </details>
                    )}
                  </>
                )}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
