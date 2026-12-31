// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Names for Windows security identifiers (SIDs). What is stored and sent stays the SID; only the
// console shows the name. The accounts here have the same SID on every Windows PC, so the table needs
// no server. The names are Windows' own in English, like the user rights' (a German PC says
// "Administratoren" for the same SID).
import type { Choice } from "./picker";

/** Accounts and groups with the same SID on every PC, the ones user rights name most first. */
export const WELL_KNOWN: readonly (readonly [sid: string, name: string])[] = [
  ["S-1-5-32-544", "Administrators"], // i18n-ignore
  ["S-1-5-32-545", "Users"], // i18n-ignore
  ["S-1-5-32-546", "Guests"], // i18n-ignore
  ["S-1-5-32-555", "Remote Desktop Users"], // i18n-ignore
  ["S-1-1-0", "Everyone"], // i18n-ignore
  ["S-1-5-11", "Authenticated Users"], // i18n-ignore
  ["S-1-5-113", "Local account"], // i18n-ignore
  ["S-1-5-114", "Local account and member of Administrators group"], // i18n-ignore
  ["S-1-5-18", "SYSTEM"],
  ["S-1-5-19", "LOCAL SERVICE"], // i18n-ignore
  ["S-1-5-20", "NETWORK SERVICE"], // i18n-ignore
  ["S-1-5-6", "SERVICE"],
  ["S-1-5-80-0", "NT SERVICE\\ALL SERVICES"], // i18n-ignore
  ["S-1-5-32-547", "Power Users"], // i18n-ignore
  ["S-1-5-32-548", "Account Operators"], // i18n-ignore
  ["S-1-5-32-549", "Server Operators"], // i18n-ignore
  ["S-1-5-32-550", "Print Operators"], // i18n-ignore
  ["S-1-5-32-551", "Backup Operators"], // i18n-ignore
  ["S-1-5-32-552", "Replicator"], // i18n-ignore
  ["S-1-5-32-554", "Pre-Windows 2000 Compatible Access"], // i18n-ignore
  ["S-1-5-32-556", "Network Configuration Operators"], // i18n-ignore
  ["S-1-5-32-558", "Performance Monitor Users"], // i18n-ignore
  ["S-1-5-32-559", "Performance Log Users"], // i18n-ignore
  ["S-1-5-32-562", "Distributed COM Users"], // i18n-ignore
  ["S-1-5-32-568", "IIS_IUSRS"],
  ["S-1-5-32-569", "Cryptographic Operators"], // i18n-ignore
  ["S-1-5-32-573", "Event Log Readers"], // i18n-ignore
  ["S-1-5-32-578", "Hyper-V Administrators"], // i18n-ignore
  ["S-1-5-32-579", "Access Control Assistance Operators"], // i18n-ignore
  ["S-1-5-32-580", "Remote Management Users"], // i18n-ignore
  ["S-1-5-32-581", "System Managed Accounts Group"], // i18n-ignore
  ["S-1-5-32-583", "Device Owners"], // i18n-ignore
  ["S-1-5-32-585", "OpenSSH Users"], // i18n-ignore
  ["S-1-5-1", "DIALUP"],
  ["S-1-5-2", "NETWORK"],
  ["S-1-5-3", "BATCH"],
  ["S-1-5-4", "INTERACTIVE"],
  ["S-1-5-7", "ANONYMOUS LOGON"], // i18n-ignore
  ["S-1-5-9", "ENTERPRISE DOMAIN CONTROLLERS"], // i18n-ignore
  ["S-1-5-13", "TERMINAL SERVER USER"], // i18n-ignore
  ["S-1-5-14", "REMOTE INTERACTIVE LOGON"], // i18n-ignore
  ["S-1-5-15", "This Organization"], // i18n-ignore
  ["S-1-5-17", "IUSR"],
  ["S-1-2-0", "LOCAL"],
  ["S-1-2-1", "CONSOLE LOGON"], // i18n-ignore
  ["S-1-5-83-0", "NT VIRTUAL MACHINE\\Virtual Machines"], // i18n-ignore
  ["S-1-5-90-0", "Window Manager\\Window Manager Group"], // i18n-ignore
  ["S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420", "NT SERVICE\\WdiServiceHost"], // i18n-ignore
  ["S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", "NT SERVICE\\TrustedInstaller"], // i18n-ignore
  ["S-1-5-80-3169285310-278349998-1452333686-3865143136-4212226833", "NT SERVICE\\autotimesvc"], // i18n-ignore
  ["S-1-5-99-216390572-1995538116-3857911515-2404958512-2623887229", "RESTRICTED SERVICES\\PrintSpoolerService"], // i18n-ignore
];

const NAMES = new Map(WELL_KNOWN);

/** The last number of an account's SID, where it means the same on every PC or in every domain. */
const RELATIVE: Record<string, string> = {
  "500": "Administrator", // i18n-ignore
  "501": "Guest", // i18n-ignore
  "512": "Domain Admins", // i18n-ignore
  "513": "Domain Users", // i18n-ignore
  "514": "Domain Guests", // i18n-ignore
  "515": "Domain Computers", // i18n-ignore
  "516": "Domain Controllers", // i18n-ignore
  "518": "Schema Admins", // i18n-ignore
  "519": "Enterprise Admins", // i18n-ignore
};

/** A SID as user rights take it, with or without secedit's star (the schema's own pattern). */
export const isSid = (v: string): boolean => /^\*?S-1-\d+(-\d+)+$/.test(v);

const bare = (v: string) => v.trim().replace(/^\*/, "").toUpperCase();

/** What a SID is called, or undefined for an account only its own PC or domain can name. The
 * built-in Administrator and the like keep their SID behind the name: each PC and domain has its own. */
export function sidName(v: string): string | undefined {
  const sid = bare(v);
  const known = NAMES.get(sid);
  if (known) return known;
  const rid = /^S-1-5-21-\d+-\d+-\d+-(\d+)$/.exec(sid)?.[1];
  return rid && RELATIVE[rid] ? `${RELATIVE[rid]} (${sid})` : undefined;
}

/** Text with every SID that has a name replaced by it; other SIDs stay. */
export const withSidNames = (text: string): string => text.replace(/\*?\bS-1-\d+(?:-\d+)+/gi, (sid) => sidName(sid) ?? sid);

/** The accounts to pick from. The star is how secedit writes a SID; a value saved without it means the same. */
export const sidChoices = (): Choice[] => WELL_KNOWN.map(([sid, name]) => ({ value: `*${sid}`, label: name, detail: sid, same: [sid] }));
