// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// CSV import of hardware registered in advance for network installs (docs/NETBOOT.md). The console
// reads the file and sends the rows to POST /api/v1/boot/hosts/import, first with dry_run; the
// server checks every row again.

import { parseCsv } from "./endUsersCsv";

export interface Machine {
  serial?: string;
  smbios_uuid?: string;
  macs: string[];
  /** Absent when the file names no boot profile, or one that doesn't exist. */
  profile_id?: string;
  hostname?: string;
}

/** A row of the file: the machine, and the profile name the file gave when no profile has it. */
export interface MachineRow {
  machine: Machine;
  unknownProfile?: string;
}

// Header names accepted for each field (lower case, everything but letters and digits as underscores).
const HEADERS = {
  serial: ["serial", "serial_number", "serialnumber", "service_tag", "s_n", "sn"],
  smbios_uuid: ["smbios_uuid", "uuid", "system_uuid"],
  macs: ["mac", "macs", "mac_address", "mac_addresses"],
  profile: ["profile", "boot_profile", "install_profile"],
  hostname: ["hostname", "host_name", "computer_name", "name"],
} as const;

/** A MAC address as the server takes it, from any usual notation; other text stays as it is. */
export function macAddress(s: string): string {
  const hex = s.trim().replace(/[:.\-]/g, "");
  return /^[0-9a-f]{12}$/i.test(hex) ? hex.toLowerCase().match(/../g)!.join(":") : s.trim();
}

/**
 * Map CSV records to machines by their header row. Several MAC addresses are split on `;`, `|` or
 * spaces. A row without a boot profile gets `fallback`; one naming a profile that isn't there
 * gets none, never the fallback, since that would install something else than the file says.
 * Throws when no column says what a machine is known by.
 */
export function machinesFromCsv(text: string, profiles: { id: string; name: string }[], fallback: string): MachineRow[] {
  const [head, ...body] = parseCsv(text);
  if (!head) return [];
  const norm = head.map((h) =>
    h
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "_")
      .replace(/^_|_$/g, ""),
  );
  const col = (k: keyof typeof HEADERS) => norm.findIndex((h) => (HEADERS[k] as readonly string[]).includes(h));
  const [serial, uuid, mac, profile, hostname] = [col("serial"), col("smbios_uuid"), col("macs"), col("profile"), col("hostname")];
  if (serial < 0 && uuid < 0 && mac < 0) throw new Error("no serial, uuid or mac column");
  return body.map((row) => {
    const cell = (i: number) => (i < 0 ? "" : (row[i] ?? "").trim());
    const named = cell(profile);
    const found = profiles.filter((p) => p.id === named || p.name.toLowerCase() === named.toLowerCase());
    const machine: Machine = {
      macs: cell(mac)
        .split(/[;|\s]+/)
        .filter(Boolean)
        .map(macAddress),
    };
    if (cell(serial)) machine.serial = cell(serial);
    if (cell(uuid)) machine.smbios_uuid = cell(uuid);
    if (cell(hostname)) machine.hostname = cell(hostname);
    const id = named ? (found.length === 1 ? found[0].id : "") : fallback;
    if (id) machine.profile_id = id;
    return named && !id ? { machine, unknownProfile: named } : { machine };
  });
}
