// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A device's way back to the person it is assigned to and the group it is in.
import { Boxes, Contact } from "lucide-react";
import type { Device, Group } from "./api";
import { t } from "./i18n";
import { mayOpen } from "./navTree";
import { ObjLink } from "./ui";

/** Where group names come from, or null for a caller who may not see groups (the group is then left out). */
export const groupsPath = (): string | null => (mayOpen("#/groups") ? "/device-groups" : null);

/** The name of a device's group, opening it. A dash while the groups load or when it isn't among them. */
export function GroupLink({ id, groups }: { id?: string | null; groups: Pick<Group, "id" | "name">[] | null }) {
  if (!id) return <span className="muted">{t("No group")}</span>;
  const g = groups?.find((x) => x.id === id);
  return (
    <ObjLink kind="group" id={g?.id}>
      {g?.name ?? "—"}
    </ObjLink>
  );
}

/** The line under a device's name: its user and its group, on every part of the device's page. */
export function DeviceLinks({ device, groups }: { device: Pick<Device, "primary_user_id" | "primary_user_name" | "device_group_id">; groups: Pick<Group, "id" | "name">[] | null }) {
  return (
    <p className="device-hero-links">
      <span>
        <Contact size={15} aria-hidden="true" />
        <span className="muted">{t("User")}</span>
        {device.primary_user_id ? (
          <ObjLink kind="end-user" id={device.primary_user_id}>
            {device.primary_user_name ?? device.primary_user_id.slice(0, 8)}
          </ObjLink>
        ) : (
          <span className="muted">{t("Not assigned")}</span>
        )}
      </span>
      {groupsPath() && (
        <span>
          <Boxes size={15} aria-hidden="true" />
          <span className="muted">{t("Group")}</span>
          <GroupLink id={device.device_group_id} groups={groups} />
        </span>
      )}
    </p>
  );
}
