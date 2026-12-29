// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What devices are sent without a signature of the active signing keys, on the Signing keys page
// (docs/design/key-inventory-and-rotation.md, "Signing stored envelopes again"). Shown only while
// there is something.

import { t } from "./i18n";
import { InnerLink, Note } from "./ui";

export interface UnsignedItem {
  /** `policy:<id>`, `device_group:<id>`, `server_trust:<version>` or `device:<id>`. */
  target: string;
  payload_type: string;
  item: string;
  kid: string;
  /** Why the server refuses to sign it again; absent while it only hasn't yet. */
  reason?: string;
}

/** What it is, and the page where an admin deals with it. */
export function unsignedPlace(i: UnsignedItem): { label: string; href?: string } {
  const id = i.target.slice(i.target.indexOf(":") + 1);
  switch (i.payload_type) {
    case "policy_version":
      return { label: t("Policy version {version}", { version: i.item }), href: `#/policy/${id}` };
    case "group_manifest":
      return { label: t("Policies assigned to a device group"), href: `#/groups/${id}` };
    case "command":
      return { label: t("Open command of a device"), href: `#/device/${id}` };
    case "server_trust":
      return { label: t("List of trusted root CAs") };
    default:
      return { label: i.target };
  }
}

export function UnsignedItems({ items }: { items: UnsignedItem[] }) {
  if (items.length === 0) return null;
  return (
    <>
      <Note tone={items.some((i) => i.reason) ? "bad" : "info"}>
        {t("The active keys haven't signed everything devices are sent. Devices refuse these once the key that signed them is retired or revoked. MyDM signs only what its audit log shows it signed before: publish a refused policy again, assign the group's policies again or send the command again, and find out who changed the database.")}
      </Note>
      <table>
        <thead>
          <tr>
            <th>{t("Item")}</th>
            <th>{t("Signed by")}</th>
            <th>{t("Reason")}</th>
          </tr>
        </thead>
        <tbody>
          {items.map((i) => {
            const { label, href } = unsignedPlace(i);
            return (
              <tr key={`${i.target} ${i.item}`}>
                <td>{href ? <InnerLink href={href}>{label}</InnerLink> : label}</td>
                <td className="mono">{i.kid}</td>
                <td>{i.reason ?? t("Not yet: MyDM signs it within the hour")}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </>
  );
}
