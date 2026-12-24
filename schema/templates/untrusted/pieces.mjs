// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The pieces of the untrusted device template (docs/design/untrusted-device-template.md, "Pieces"):
// which area each value belongs to, so an admin can relax one area without copying the rest.
//
// A piece id is a setting id. Never rename one: exceptions name it, and a renamed piece would come
// back fully hardened on every device that had it relaxed.

/** Every piece except services (one per service or unit, named after it), with what it covers. */
export const PIECES = {
  "untrusted-account": "Password and lockout rules (Windows account policy)",
  "untrusted-user-rights": "Who may sign in locally, over the network and through Remote Desktop, and other user rights",
  "untrusted-audit": "Advanced audit policy",
  "untrusted-security-options": "Security options (anonymous access, UAC, LAN Manager, SMB signing, NTLM)",
  "untrusted-remote-desktop": "Remote Desktop and remote assistance",
  "untrusted-winrm": "Windows Remote Management (WinRM) and Remote Shell",
  "untrusted-firewall": "Windows Defender Firewall on every profile",
  "untrusted-defender": "Microsoft Defender Antivirus and attack surface reduction",
  "untrusted-printing": "Printing and Point and Print",
  "untrusted-network": "Network protocols, SMB, name resolution, Wi-Fi and network connections",
  "untrusted-camera": "The camera",
  "untrusted-location": "Location",
  "untrusted-privacy": "Telemetry, advertising, Spotlight, search, consumer features and other privacy settings",
  "untrusted-apps": "Installers, the Store, App Installer, the sandbox, Explorer and \"run as another user\"",
  "untrusted-signin": "Sign-in, credentials, Windows Hello, Microsoft accounts, UAC prompts and sleep",
  "untrusted-logging": "Event log sizes and PowerShell logging",
  "untrusted-system": "Credential Guard, memory integrity, DMA protection, boot drivers, RPC and other system settings",
  "untrusted-user-settings": "Per-user settings: screen saver, attachments, Spotlight, notifications",
  "untrusted-remove-apps": "Apps removed from Windows (Copilot)",
  "untrusted-kernel-network": "Linux kernel and network parameters (sysctl)",
  "untrusted-password": "Linux password, history and lockout rules",
  "untrusted-screen-lock": "Screen lock",
  "untrusted-passcode": "Android passcode",
  "untrusted-restrictions": "Android restrictions (USB, external storage, screenshots, debugging, extra users)",
  "untrusted-updates": "Android system updates",
  "untrusted-encryption": "Android storage encryption",
  "untrusted-network-recovery": "Network troubleshooter (every step on)",
  "untrusted-checks-windows": "Windows compliance checks",
  "untrusted-checks-linux": "Linux compliance checks",
  "untrusted-checks-android": "Android compliance checks",
  "untrusted-freebsd-kernel": "FreeBSD kernel and network parameters (sysctl)",
  "untrusted-freebsd-services": "FreeBSD services and rc.conf variables",
  "untrusted-freebsd-firewall": "FreeBSD pf firewall (inbound SSH only)",
  "untrusted-freebsd-updates": "FreeBSD automatic updates",
  "untrusted-freebsd-password": "FreeBSD password rules",
  "untrusted-checks-freebsd": "FreeBSD compliance checks",
};

/** Group policy and security option keys by area: the first pattern that matches a key wins. */
const AREAS = [
  [/\\Terminal Services|\\RasMan\\/i, "untrusted-remote-desktop"],
  [/\\WinRM/i, "untrusted-winrm"],
  [/\\WindowsFirewall\\/i, "untrusted-firewall"],
  [/\\Windows Defender/i, "untrusted-defender"],
  [/\\Printers|\\Control\\Print/i, "untrusted-printing"],
  [/\\Camera$/i, "untrusted-camera"],
  [/\\LocationAndSensors/i, "untrusted-location"],
  [/\\(Tcpip6?|NetBT|LanmanServer|mrxsmb10)\\?|\\DNSClient|\\LanmanWorkstation|\\NetworkProvider|\\Network Connections|\\WcmSvc|\\wifinetworkmanager|\\Peernet|\\Windows\\Connect$/i, "untrusted-network"],
  [/\\(DataCollection|AdvertisingInfo|CloudContent|AppPrivacy|Windows Search|GameDVR|Messaging|PreviewBuilds|DeliveryOptimization|Personalization|Device Metadata)$|\\InputPersonalization|\\Biometrics|\\Dsh$|\\WindowsInkWorkspace|\\Internet Explorer\\/i, "untrusted-privacy"],
  [/\\(Installer|AppInstaller|Appx|Sandbox|Explorer|AppCompat)$|\\WindowsStore|\\Classes\\/i, "untrusted-apps"],
  [/\\EventLog|\\PowerShell/i, "untrusted-logging"],
  [/\\Winlogon|\\CredUI|\\CredentialsDelegation|\\MicrosoftAccount|\\PassportForWork|\\Policies\\System$|\\WDigest|\\Cryptography|\\Power\\|\\Windows\\System$|\\Lsa|\\SAM$/i, "untrusted-signin"],
];

/** The area of a registry key; anything not listed is a system setting. */
const area = (key) => AREAS.find(([re]) => re.test(key))?.[1] ?? "untrusted-system";

/** Splits a list of registry values by area: `[{piece, value}]`, `wrap` builds each piece's value. */
function byArea(values, wrap) {
  const out = new Map();
  for (const v of values) {
    const p = area(v.key);
    out.set(p, [...(out.get(p) ?? []), v]);
  }
  return [...out].map(([piece, vs]) => ({ piece, value: wrap(vs) }));
}

const SECURITY = { account: "untrusted-account", user_rights: "untrusted-user-rights", audit: "untrusted-audit", security_options: "untrusted-security-options" };
const SINGLE = {
  "windows.remove_apps@1": "untrusted-remove-apps",
  "linux.sysctl@1": "untrusted-kernel-network",
  "desktop.password@1": "untrusted-password",
  "desktop.screen_lock@1": "untrusted-screen-lock",
};

/** The pieces one control's fix goes into: `[{piece, value}]` (a fix can span several areas). */
export function pieceOf(platform, fix) {
  const { type, value, setting } = fix;
  // A service setting's id is fixed by its type: the Windows service name in lower case, the
  // systemd unit's own name (mdm_core::services, mdm_core::systemd_units).
  if (type === "windows.service@1") return [{ piece: value.name.toLowerCase(), value, service: true }];
  if (type === "linux.systemd_unit@1") return [{ piece: value.name ?? value.unit, value, service: true }];
  if (type === "windows.group_policy@1") {
    if (value.scope === "users") return [{ piece: "untrusted-user-settings", value }];
    return byArea(value.values, (values) => ({ ...value, values }));
  }
  if (type === "windows.security_policy@1") {
    return Object.entries(value).map(([section, v]) => {
      if (!SECURITY[section]) throw new Error(`windows.security_policy@1: no piece for section ${section}`);
      return { piece: SECURITY[section], value: { [section]: v } };
    });
  }
  if (SINGLE[type]) return [{ piece: SINGLE[type], value }];
  throw new Error(`${platform}: no piece for ${type}; add one to pieces.mjs`);
}
