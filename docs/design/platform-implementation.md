# Platform implementation

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The agent applies each setting type with the platform's native mechanism, listed below.

| Setting | Windows (agent as SYSTEM) | Android (fully managed; work-profile limits in Android management modes) | Linux (agent as root) |
| --- | --- | --- | --- |
| Password rules | Local security policy via secedit; MDM DeviceLock CSP later | setRequiredPasswordComplexity | PAM pwquality, login.defs |
| Screen lock timeout | Registry policy (InactivityTimeoutSecs) | setMaximumTimeToLock | GNOME dconf lock settings; TMOUT for shells |
| Hardening and group policy | Agent writes local Registry.pol files natively; registry, auditpol, Defender settings | User restrictions (no USB debugging, no unknown sources) | sysctl, sshd\_config, auditd, CIS checks; config-file rules stand in for group policy |
| Firewall | netsh advfirewall / PowerShell NetSecurity | n/a without VPN app | nftables or firewalld |
| Wi-Fi | netsh wlan add profile (XML), including 802.1X EAP | addNetwork via device-owner Wi-Fi config, WifiEnterpriseConfig for EAP | nmcli connection add, with 802-1x settings for EAP |
| CA certificates | Machine stores (system scope) or the user's policy store (user scope) | installCaCert | update-ca-certificates / update-ca-trust |
| Apps | msiexec / Add-AppxPackage / silent EXE | PackageInstaller session, silent | apt / dnf from local mirror |
| OS updates | wusa.exe with cached .msu, maintenance window | setSystemUpdatePolicy (window or postpone) | apt upgrade / dnf upgrade from mirror |
| Lock / wipe | Lock workstation; wipe via reset (BitLocker key escrowed) | lockNow, wipeData | Lock session; wipe = LUKS key destroy (optional) |
| Inventory | WMI / CIM | Build, device and app lists from Android APIs | /etc/os-release, dpkg/rpm, lshw |

The Windows column uses a plain agent first, because native Windows MDM enrollment is the hardest piece. Native enrollment can be added after v1 for organizations that need it.
