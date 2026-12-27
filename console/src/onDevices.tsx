// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** "On devices" on an app's page: each installed version with the devices that have it, every
 * device opening its page, and the version opening the device list. */
import type { ReactNode } from "react";
import { devicesHref, type DeviceFilter } from "./deviceFilters";
import { t, tn } from "./i18n";
import { mayOpen } from "./navTree";
import { InnerLink, ObjLinks, platformLabel } from "./ui";

/** A version, or a number of devices, that opens the device list with exactly those devices. Plain
 * text for someone who may not see devices. */
export function DevicesLink({ filter, tag, title, children }: { filter: DeviceFilter; tag?: boolean; title?: string; children: ReactNode }) {
  const href = devicesHref(filter);
  return (
    <InnerLink className={tag ? "tag" : undefined} href={href} title={mayOpen(href) ? (title ?? t("Show these devices")) : undefined}>
      {children}
    </InnerLink>
  );
}

export interface InstalledVersion {
  version: string;
  devices: number;
  /** The devices by name, at most 200; missing for callers who may not see devices. */
  on?: { device_id: string; hostname?: string | null }[];
}

/** Names shown before the rest folds away. */
const SHOWN = 5;

const items = (on: NonNullable<InstalledVersion["on"]>) => on.map((d) => ({ id: d.device_id, name: d.hostname || d.device_id.slice(0, 8) }));

export function OnDevices({ installed, sourceId }: { installed: InstalledVersion[]; sourceId: string }) {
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
              <td>
                <DevicesLink filter={{ appSource: sourceId, appVersion: i.version }}>{i.version || t("unknown")}</DevicesLink>
              </td>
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

/** How many devices run a version of the MyDM agent. */
export function AgentVersion({ v }: { v: { platform: string; agent_version?: string | null; devices: number } }) {
  const text = `${platformLabel(v.platform)} ${v.agent_version ?? "?"}: ${tn(v.devices, "{n} device", "{n} devices")}`;
  if (!v.agent_version) return <span className="tag">{text}</span>;
  return (
    <DevicesLink tag filter={{ platform: v.platform, agentVersion: v.agent_version }}>
      {text}
    </DevicesLink>
  );
}
