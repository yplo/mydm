// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The Linux, Windows and FreeBSD enrollment one-liners of the Enrollment page, in a fixed order.

/** The answer of `POST /enrollment/one-liners` (mdm_core::install::InstallCommands). */
export type OneLinerCommands = {
  linux_bash: string;
  windows_powershell: string;
  freebsd_sh?: string;
  linux_script_sha256: string;
  windows_script_sha256: string;
};

/** `windows_agent` of the same answer (absent on older servers): whether the Windows MSIs the
 * server holds are signed, and whether install.ps1 would refuse them. */
export type WindowsAgent = { unsigned: string[]; unsigned_allowed: boolean; refused: boolean };

/** What to show with the Windows command: `refused` (an error instead of the command, which would
 * stop), `partly` (some architectures would stop), `allowed` (installs with a warning) or null. */
export function unsignedState(w?: WindowsAgent): "refused" | "partly" | "allowed" | null {
  if (!w?.unsigned.length) return null;
  return w.refused ? "refused" : w.unsigned_allowed ? "allowed" : "partly";
}

/** One block per operating system, each command with the hash of the script it runs: this
 * computer's system first, then the other, then FreeBSD (it runs the Linux script). The hashes
 * are shown under their command, never as commands of their own. */
export function oneLinerRows(c: OneLinerCommands, isWindows: boolean) {
  const windows = { key: "windows", platform: "windows", title: "Windows (PowerShell)", // i18n-ignore: product names
    command: c.windows_powershell, sha256: c.windows_script_sha256 };
  const linux = { key: "linux", platform: "linux", title: "Linux (sh)", // i18n-ignore
    command: c.linux_bash, sha256: c.linux_script_sha256 };
  const freebsd = { key: "freebsd", platform: "freebsd", title: "FreeBSD (sh)", // i18n-ignore
    command: c.freebsd_sh ?? "", sha256: c.linux_script_sha256 };
  return (isWindows ? [windows, linux, freebsd] : [linux, windows, freebsd]).filter((r) => r.command);
}
