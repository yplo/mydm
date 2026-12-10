// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// CIS controls for Windows 11 (CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0) and Windows
// Server (CIS Microsoft Windows Server 2022 Benchmark v3.0.0, Member Server profile).
//
// Targets: `w` = Windows 11, `s` = Windows Server member server. `[number, level]` per target.
// Enforcement goes through windows.security_policy@1 (account policy, user rights, audit policy,
// security options), windows.group_policy@1 (Administrative Template values, written to
// Registry.pol like the Group Policy editor does) and windows.service@1 (one setting per service).

import { assemble, control, ref } from "./lib.mjs";

const SP = "windows.security_policy@1";
const GP = "windows.group_policy@1";

// Well-known SIDs (the same in every language).
const ADMINS = "*S-1-5-32-544";
const USERS = "*S-1-5-32-545";
const GUESTS = "*S-1-5-32-546";
const RDP_USERS = "*S-1-5-32-555";
const LOCAL_SERVICE = "*S-1-5-19";
const NETWORK_SERVICE = "*S-1-5-20";
const SERVICE = "*S-1-5-6";
const LOCAL_ACCOUNT = "*S-1-5-113";
const LOCAL_ADMIN = "*S-1-5-114";
const AUTH_USERS = "*S-1-5-11";
const WINDOW_MANAGER = "*S-1-5-90-0";
const WDI_SERVICE = "*S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420";

const eq = (value) => ({ op: "equals", value });
const between = (min, max) => ({ op: "between", min, max });
const atLeast = (value) => ({ op: "at_least", value });
const atMost = (value) => ({ op: "at_most", value });

// --- control builders -------------------------------------------------------------------------

/** Account policy (secedit [System Access]). */
const account = (id, refs, title, key, expect, value, severity) =>
  control(id, refs, title, { type: "security_policy", section: "System Access", key, expect }, { type: SP, value: { account: { [key]: value } } }, severity);

/** User right assignment: exactly these SIDs (empty = No One). */
const right = (id, refs, title, right, sids, severity = "high") =>
  control(
    id,
    refs,
    title,
    { type: "security_policy", section: "Privilege Rights", key: right, expect: { op: "set_equals", values: sids } },
    { type: SP, value: { user_rights: [{ right, principals: sids }] } },
    severity,
  );

/** Advanced audit policy subcategory. */
const audit = (id, refs, title, guid, success, failure) =>
  control(
    id,
    refs,
    title,
    { type: "audit_policy", subcategory: `{${guid.toUpperCase()}}`, expect: { success: success || null, failure: failure || null } },
    { type: SP, value: { audit: [{ subcategory: guid.toLowerCase(), audit: success && failure ? "success_and_failure" : success ? "success" : "failure" }] } },
  );

/** Security option kept in the registry (sceregvl.inf), set through secedit. `key` below HKLM. */
const secopt = (id, refs, title, key, name, type, data, expect, severity) =>
  control(
    id,
    refs,
    title,
    { type: "registry", hive: "HKLM", key, value_name: name, expect: expect ?? (type === "multi_string" ? { op: "set_equals", values: data } : eq(data)) },
    { type: SP, value: { security_options: [{ key, name, type, data }] } },
    severity,
  );

/** Administrative Template (machine) value, written to the machine Registry.pol. `key` below HKLM. */
const gp = (id, refs, title, key, name, type, data, expect, severity) =>
  control(
    id,
    refs,
    title,
    { type: "registry", hive: "HKLM", key, value_name: name, expect: expect ?? eq(data) },
    { type: GP, value: { values: [{ key, name, type, data }] } },
    severity,
  );

/** Report-only registry check. */
const regCheck = (id, refs, title, key, name, expect, severity) =>
  control(id, refs, title, { type: "registry", hive: "HKLM", key, value_name: name, expect }, null, severity);

/** Administrative Template (user) value: enforced for every user, no per-user check. */
const userGp = (id, refs, title, key, name, type, data) =>
  control(id, refs, title, null, { type: GP, setting: "cis-user", value: { scope: "users", values: [{ key, name, type, data }] } });

/**
 * A service that should be disabled or not installed: one windows.service@1 setting per service
 * (id = the name in lower case, so a group can override one service). A service that isn't
 * installed is compliant (`absent: ok`), so no stray service key is ever created. The fix lives in
 * its own setting, so the rule has no remediation (remediations are keyed by setting type); the
 * template's settings enforce it.
 */
const SVC = "windows.service@1";
const service = (id, refs, title, name) =>
  control(
    id,
    refs,
    title,
    { type: "service", name, expect: { start: "disabled", absent_ok: true } },
    { type: SVC, setting: name.toLowerCase(), value: { name, startup: "disabled", state: "stopped", absent: "ok" } },
  );

const LSA = "System\\CurrentControlSet\\Control\\Lsa";
const POL_SYSTEM = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
const WINLOGON = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
const NETLOGON = "System\\CurrentControlSet\\Services\\Netlogon\\Parameters";
const WKS = "System\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters";
const SRV = "System\\CurrentControlSet\\Services\\LanManServer\\Parameters";
const MSV = "System\\CurrentControlSet\\Control\\Lsa\\MSV1_0";

const both = (w, s, lvl = 1) => ({ w: ref(w, lvl), s: ref(s, lvl) });
const win = (w, lvl = 1) => ({ w: ref(w, lvl) });
const srv = (s, lvl = 1) => ({ s: ref(s, lvl) });

// --- 1 Account policies -----------------------------------------------------------------------

const accountPolicies = [
  account("password-history", both("1.1.1", "1.1.1"), "Remember the last 24 passwords", "PasswordHistorySize", atLeast(24), 24, "high"),
  account("password-max-age", both("1.1.2", "1.1.2"), "Passwords expire after at most 365 days", "MaximumPasswordAge", between(1, 365), 365),
  account("password-min-age", both("1.1.3", "1.1.3"), "Passwords can be changed again after at least a day", "MinimumPasswordAge", atLeast(1), 1),
  account("password-length", both("1.1.4", "1.1.4"), "Passwords are at least 14 characters", "MinimumPasswordLength", atLeast(14), 14, "high"),
  account("password-complexity", both("1.1.5", "1.1.5"), "Passwords must meet complexity requirements", "PasswordComplexity", eq(1), true, "high"),
  secopt("password-relax-limits", both("1.1.6", "1.1.6"), "Allow minimum password lengths above 14", "System\\CurrentControlSet\\Control\\SAM", "RelaxMinimumPasswordLengthLimits", "dword", 1),
  account("password-no-reversible", both("1.1.7", "1.1.7"), "Passwords are never stored with reversible encryption", "ClearTextPassword", eq(0), false, "high"),
  account("lockout-duration", both("1.2.1", "1.2.1"), "Locked accounts stay locked for at least 15 minutes", "LockoutDuration", atLeast(15), 15),
  account("lockout-threshold", both("1.2.2", "1.2.2"), "Accounts lock after 1 to 5 failed sign-ins", "LockoutBadCount", between(1, 5), 5, "high"),
  account("lockout-admin", both("1.2.3", "1.2.3"), "The built-in Administrator can be locked out too", "AllowAdministratorLockout", eq(1), true),
  account("lockout-reset", both("1.2.4", "1.2.4"), "The failed sign-in count resets after at least 15 minutes", "ResetLockoutCount", atLeast(15), 15),
];

// --- 2.2 User rights --------------------------------------------------------------------------

const userRights = [
  right("ur-credman", both("2.2.1", "2.2.1"), "Nobody may use Credential Manager as a trusted caller", "SeTrustedCredManAccessPrivilege", []),
  right("ur-network-logon", win("2.2.2"), "Only Administrators and Remote Desktop Users may connect over the network", "SeNetworkLogonRight", [ADMINS, RDP_USERS]),
  right("ur-network-logon", srv("2.2.3"), "Only Administrators and Authenticated Users may connect over the network", "SeNetworkLogonRight", [ADMINS, AUTH_USERS]),
  right("ur-tcb", both("2.2.3", "2.2.4"), "Nobody may act as part of the operating system", "SeTcbPrivilege", []),
  right("ur-quota", both("2.2.4", "2.2.6"), "Only Administrators and service accounts may adjust memory quotas", "SeIncreaseQuotaPrivilege", [ADMINS, LOCAL_SERVICE, NETWORK_SERVICE], "medium"),
  right("ur-local-logon", win("2.2.5"), "Only Administrators and Users may sign in locally", "SeInteractiveLogonRight", [ADMINS, USERS]),
  right("ur-local-logon", srv("2.2.8"), "Only Administrators may sign in locally", "SeInteractiveLogonRight", [ADMINS]),
  right("ur-rdp-logon", both("2.2.6", "2.2.10"), "Only Administrators and Remote Desktop Users may sign in through Remote Desktop", "SeRemoteInteractiveLogonRight", [ADMINS, RDP_USERS]),
  right("ur-backup", both("2.2.7", "2.2.11"), "Only Administrators may back up files", "SeBackupPrivilege", [ADMINS]),
  right("ur-systemtime", both("2.2.8", "2.2.12"), "Only Administrators and LOCAL SERVICE may change the system time", "SeSystemtimePrivilege", [ADMINS, LOCAL_SERVICE], "medium"),
  right("ur-timezone", win("2.2.9"), "Only Administrators, LOCAL SERVICE and Users may change the time zone", "SeTimeZonePrivilege", [ADMINS, LOCAL_SERVICE, USERS], "low"),
  right("ur-timezone", srv("2.2.13"), "Only Administrators and LOCAL SERVICE may change the time zone", "SeTimeZonePrivilege", [ADMINS, LOCAL_SERVICE], "low"),
  right("ur-pagefile", both("2.2.10", "2.2.14"), "Only Administrators may create a page file", "SeCreatePagefilePrivilege", [ADMINS], "medium"),
  right("ur-token", both("2.2.11", "2.2.15"), "Nobody may create a token object", "SeCreateTokenPrivilege", []),
  right("ur-global-objects", both("2.2.12", "2.2.16"), "Only Administrators and service accounts may create global objects", "SeCreateGlobalPrivilege", [ADMINS, LOCAL_SERVICE, NETWORK_SERVICE, SERVICE], "medium"),
  right("ur-permanent-objects", both("2.2.13", "2.2.17"), "Nobody may create permanent shared objects", "SeCreatePermanentPrivilege", [], "medium"),
  right("ur-symlinks", both("2.2.14", "2.2.19"), "Only Administrators may create symbolic links (add Virtual Machines on Hyper-V hosts by tailoring)", "SeCreateSymbolicLinkPrivilege", [ADMINS], "medium"),
  right("ur-debug", both("2.2.15", "2.2.20"), "Only Administrators may debug programs", "SeDebugPrivilege", [ADMINS]),
  right("ur-deny-network", win("2.2.16"), "Guests and local accounts can't connect over the network", "SeDenyNetworkLogonRight", [GUESTS, LOCAL_ACCOUNT]),
  right("ur-deny-network", srv("2.2.22"), "Guests and local administrator accounts can't connect over the network", "SeDenyNetworkLogonRight", [GUESTS, LOCAL_ADMIN]),
  right("ur-deny-batch", both("2.2.17", "2.2.23"), "Guests can't sign in as a batch job", "SeDenyBatchLogonRight", [GUESTS], "medium"),
  right("ur-deny-service", both("2.2.18", "2.2.24"), "Guests can't sign in as a service", "SeDenyServiceLogonRight", [GUESTS], "medium"),
  right("ur-deny-local", both("2.2.19", "2.2.25"), "Guests can't sign in locally", "SeDenyInteractiveLogonRight", [GUESTS], "medium"),
  right("ur-deny-rdp", both("2.2.20", "2.2.27"), "Guests and local accounts can't sign in through Remote Desktop", "SeDenyRemoteInteractiveLogonRight", [GUESTS, LOCAL_ACCOUNT]),
  right("ur-delegation", both("2.2.21", "2.2.29"), "Nobody may mark accounts as trusted for delegation", "SeEnableDelegationPrivilege", []),
  right("ur-remote-shutdown", both("2.2.22", "2.2.30"), "Only Administrators may shut down the PC from another computer", "SeRemoteShutdownPrivilege", [ADMINS], "medium"),
  right("ur-audit", both("2.2.23", "2.2.31"), "Only LOCAL SERVICE and NETWORK SERVICE may generate security audits", "SeAuditPrivilege", [LOCAL_SERVICE, NETWORK_SERVICE], "medium"),
  right("ur-impersonate", both("2.2.24", "2.2.33"), "Only Administrators and service accounts may impersonate a client", "SeImpersonatePrivilege", [ADMINS, LOCAL_SERVICE, NETWORK_SERVICE, SERVICE]),
  right("ur-priority", both("2.2.25", "2.2.34"), "Only Administrators and Window Manager may raise scheduling priority", "SeIncreaseBasePriorityPrivilege", [ADMINS, WINDOW_MANAGER], "medium"),
  right("ur-drivers", both("2.2.26", "2.2.35"), "Only Administrators may load device drivers", "SeLoadDriverPrivilege", [ADMINS]),
  right("ur-lock-memory", both("2.2.27", "2.2.36"), "Nobody may lock pages in memory", "SeLockMemoryPrivilege", [], "medium"),
  right("ur-batch", { w: ref("2.2.28", 2) }, "Only Administrators may sign in as a batch job", "SeBatchLogonRight", [ADMINS], "medium"),
  right("ur-security-log", both("2.2.30", "2.2.39"), "Only Administrators may manage the security log", "SeSecurityPrivilege", [ADMINS]),
  right("ur-object-label", both("2.2.31", "2.2.40"), "Nobody may modify an object label", "SeRelabelPrivilege", [], "medium"),
  right("ur-firmware", both("2.2.32", "2.2.41"), "Only Administrators may modify firmware environment values", "SeSystemEnvironmentPrivilege", [ADMINS]),
  right("ur-volume", both("2.2.33", "2.2.42"), "Only Administrators may perform volume maintenance tasks", "SeManageVolumePrivilege", [ADMINS], "medium"),
  right("ur-profile-process", both("2.2.34", "2.2.43"), "Only Administrators may profile a single process", "SeProfileSingleProcessPrivilege", [ADMINS], "medium"),
  right("ur-profile-system", both("2.2.35", "2.2.44"), "Only Administrators and the diagnostics host may profile system performance", "SeSystemProfilePrivilege", [ADMINS, WDI_SERVICE], "medium"),
  right("ur-replace-token", both("2.2.36", "2.2.45"), "Only LOCAL SERVICE and NETWORK SERVICE may replace a process token", "SeAssignPrimaryTokenPrivilege", [LOCAL_SERVICE, NETWORK_SERVICE]),
  right("ur-restore", both("2.2.37", "2.2.46"), "Only Administrators may restore files", "SeRestorePrivilege", [ADMINS]),
  right("ur-shutdown", win("2.2.38"), "Only Administrators and Users may shut down the PC", "SeShutdownPrivilege", [ADMINS, USERS], "low"),
  right("ur-shutdown", srv("2.2.47"), "Only Administrators may shut down the server", "SeShutdownPrivilege", [ADMINS], "low"),
  right("ur-take-ownership", both("2.2.39", "2.2.49"), "Only Administrators may take ownership of files and objects", "SeTakeOwnershipPrivilege", [ADMINS]),
];

// --- 2.3 Security options ---------------------------------------------------------------------

const securityOptions = [
  secopt("so-block-msa", win("2.3.1.1"), "Users can't add or sign in with Microsoft accounts", POL_SYSTEM, "NoConnectedUser", "dword", 3),
  account("so-guest-off", both("2.3.1.2", "2.3.1.1"), "The Guest account is disabled", "EnableGuestAccount", eq(0), false),
  secopt("so-blank-passwords", both("2.3.1.3", "2.3.1.2"), "Accounts with a blank password can only sign in at the console", LSA, "LimitBlankPasswordUse", "dword", 1, undefined, "high"),
  control("so-rename-admin", both("2.3.1.4", "2.3.1.3"), "The built-in Administrator account has been renamed", { type: "security_policy", section: "System Access", key: "NewAdministratorName", expect: { op: "not_equals", value: '"Administrator"' } }, null, "low"),
  control("so-rename-guest", both("2.3.1.5", "2.3.1.4"), "The built-in Guest account has been renamed", { type: "security_policy", section: "System Access", key: "NewGuestName", expect: { op: "not_equals", value: '"Guest"' } }, null, "low"),
  secopt("so-audit-subcategories", both("2.3.2.1", "2.3.2.1"), "Audit subcategory settings override the legacy audit categories", LSA, "SCENoApplyLegacyAuditPolicy", "dword", 1),
  secopt("so-crash-on-audit-fail", both("2.3.2.2", "2.3.2.2"), "The PC doesn't shut down when it can't write security audits", LSA, "CrashOnAuditFail", "dword", 0),
  secopt("so-printer-drivers", both("2.3.4.1", "2.3.4.1"), "Only administrators may install printer drivers", "System\\CurrentControlSet\\Control\\Print\\Providers\\LanMan Print Services\\Servers", "AddPrinterDrivers", "dword", 1),
  secopt("so-secure-channel-always", both("2.3.6.1", "2.3.6.1"), "Domain secure channel traffic is always signed or encrypted", NETLOGON, "RequireSignOrSeal", "dword", 1),
  secopt("so-secure-channel-seal", both("2.3.6.2", "2.3.6.2"), "Domain secure channel traffic is encrypted when possible", NETLOGON, "SealSecureChannel", "dword", 1),
  secopt("so-secure-channel-sign", both("2.3.6.3", "2.3.6.3"), "Domain secure channel traffic is signed when possible", NETLOGON, "SignSecureChannel", "dword", 1),
  secopt("so-machine-password-change", both("2.3.6.4", "2.3.6.4"), "The computer account password is changed regularly", NETLOGON, "DisablePasswordChange", "dword", 0),
  secopt("so-machine-password-age", both("2.3.6.5", "2.3.6.5"), "The computer account password is at most 30 days old", NETLOGON, "MaximumPasswordAge", "dword", 30, between(1, 30)),
  secopt("so-strong-session-key", both("2.3.6.6", "2.3.6.6"), "The domain secure channel needs a strong session key", NETLOGON, "RequireStrongKey", "dword", 1),
  secopt("so-ctrl-alt-del", both("2.3.7.1", "2.3.7.1"), "Signing in needs Ctrl+Alt+Del", POL_SYSTEM, "DisableCAD", "dword", 0),
  secopt("so-hide-last-user", both("2.3.7.2", "2.3.7.2"), "The sign-in screen doesn't show the last user", POL_SYSTEM, "DontDisplayLastUserName", "dword", 1),
  secopt("so-machine-lockout", win("2.3.7.3"), "BitLocker locks the PC after at most 10 failed sign-ins", POL_SYSTEM, "MaxDevicePasswordFailedAttempts", "dword", 10, between(1, 10)),
  secopt("so-inactivity-lock", both("2.3.7.4", "2.3.7.3"), "The PC locks after at most 15 minutes without input", POL_SYSTEM, "InactivityTimeoutSecs", "dword", 900, between(1, 900), "high"),
  regCheck("so-logon-text", both("2.3.7.5", "2.3.7.4"), "A sign-in message text is set (write your own text with a registry or security option setting)", POL_SYSTEM, "LegalNoticeText", { op: "matches", pattern: "\\S" }, "low"),
  regCheck("so-logon-title", both("2.3.7.6", "2.3.7.5"), "A sign-in message title is set", POL_SYSTEM, "LegalNoticeCaption", { op: "matches", pattern: "\\S" }, "low"),
  secopt("so-cached-logons", { w: ref("2.3.7.7", 2), s: ref("2.3.7.6", 2) }, "At most 4 sign-ins are cached for when no domain controller is reachable", WINLOGON, "CachedLogonsCount", "string", "4", atMost(4)),
  secopt("so-password-expiry-warning", both("2.3.7.8", "2.3.7.7"), "Users are warned 5 to 14 days before their password expires", WINLOGON, "PasswordExpiryWarning", "dword", 14, between(5, 14), "low"),
  secopt("so-unlock-dc-auth", srv("2.3.7.8"), "Unlocking the server needs a domain controller to check the password", WINLOGON, "ForceUnlockLogon", "dword", 1),
  secopt("so-smartcard-removal", both("2.3.7.9", "2.3.7.9"), "Removing the smart card locks the PC", WINLOGON, "ScRemoveOption", "string", "1", { op: "one_of", values: ["1", "2", "3"] }),
  secopt("so-smb-client-sign-always", both("2.3.8.1", "2.3.8.1"), "The SMB client always signs its traffic", WKS, "RequireSecuritySignature", "dword", 1, undefined, "high"),
  secopt("so-smb-client-sign", both("2.3.8.2", "2.3.8.2"), "The SMB client signs when the server agrees", WKS, "EnableSecuritySignature", "dword", 1),
  secopt("so-smb-client-plaintext", both("2.3.8.3", "2.3.8.3"), "The SMB client never sends unencrypted passwords", WKS, "EnablePlainTextPassword", "dword", 0, undefined, "high"),
  secopt("so-smb-server-idle", both("2.3.9.1", "2.3.9.1"), "Idle SMB sessions are dropped after at most 15 minutes", SRV, "AutoDisconnect", "dword", 15, between(0, 15), "low"),
  secopt("so-smb-server-sign-always", both("2.3.9.2", "2.3.9.2"), "The SMB server always signs its traffic", SRV, "RequireSecuritySignature", "dword", 1, undefined, "high"),
  secopt("so-smb-server-sign", both("2.3.9.3", "2.3.9.3"), "The SMB server signs when the client agrees", SRV, "EnableSecuritySignature", "dword", 1),
  secopt("so-smb-server-logoff", both("2.3.9.4", "2.3.9.4"), "SMB clients are disconnected when their sign-in hours end", SRV, "enableforcedlogoff", "dword", 1, undefined, "low"),
  secopt("so-smb-spn-validation", both("2.3.9.5", "2.3.9.5"), "The SMB server checks the client's target name", SRV, "SmbServerNameHardeningLevel", "dword", 1, atLeast(1)),
  account("so-anonymous-sid", both("2.3.10.1", "2.3.10.1"), "Anonymous users can't translate SIDs and names", "LSAAnonymousNameLookup", eq(0), false),
  secopt("so-anonymous-sam", both("2.3.10.2", "2.3.10.2"), "Anonymous users can't list local accounts", LSA, "RestrictAnonymousSAM", "dword", 1, undefined, "high"),
  secopt("so-anonymous-shares", both("2.3.10.3", "2.3.10.3"), "Anonymous users can't list local accounts and shares", LSA, "RestrictAnonymous", "dword", 1, undefined, "high"),
  secopt("so-no-stored-credentials", both("2.3.10.4", "2.3.10.4", 2), "Windows doesn't store network passwords", LSA, "DisableDomainCreds", "dword", 1),
  secopt("so-everyone-anonymous", both("2.3.10.5", "2.3.10.5"), "Permissions for Everyone don't apply to anonymous users", LSA, "EveryoneIncludesAnonymous", "dword", 0),
  secopt("so-null-pipes", both("2.3.10.6", "2.3.10.7"), "No named pipes are open to anonymous users", SRV, "NullSessionPipes", "multi_string", []),
  secopt(
    "so-remote-registry-exact",
    both("2.3.10.7", "2.3.10.8"),
    "Only the standard registry paths are reachable remotely",
    "System\\CurrentControlSet\\Control\\SecurePipeServers\\Winreg\\AllowedExactPaths",
    "Machine",
    "multi_string",
    ["System\\CurrentControlSet\\Control\\ProductOptions", "System\\CurrentControlSet\\Control\\Server Applications", "Software\\Microsoft\\Windows NT\\CurrentVersion"],
  ),
  secopt(
    "so-remote-registry-paths",
    both("2.3.10.8", "2.3.10.9"),
    "Only the standard registry paths and subpaths are reachable remotely",
    "System\\CurrentControlSet\\Control\\SecurePipeServers\\Winreg\\AllowedPaths",
    "Machine",
    "multi_string",
    [
      "System\\CurrentControlSet\\Control\\Print\\Printers",
      "System\\CurrentControlSet\\Services\\Eventlog",
      "Software\\Microsoft\\OLAP Server",
      "Software\\Microsoft\\Windows NT\\CurrentVersion\\Print",
      "Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
      "System\\CurrentControlSet\\Control\\ContentIndex",
      "System\\CurrentControlSet\\Control\\Terminal Server",
      "System\\CurrentControlSet\\Control\\Terminal Server\\UserConfig",
      "System\\CurrentControlSet\\Control\\Terminal Server\\DefaultUserConfiguration",
      "Software\\Microsoft\\Windows NT\\CurrentVersion\\Perflib",
      "System\\CurrentControlSet\\Services\\SysmonLog",
    ],
  ),
  secopt("so-null-session-access", both("2.3.10.9", "2.3.10.10"), "Anonymous access to named pipes and shares is restricted", SRV, "RestrictNullSessAccess", "dword", 1, undefined, "high"),
  secopt("so-remote-sam", both("2.3.10.10", "2.3.10.11"), "Only Administrators may query local accounts remotely", LSA, "RestrictRemoteSAM", "string", "O:BAG:BAD:(A;;RC;;;BA)"),
  secopt("so-null-shares", both("2.3.10.11", "2.3.10.12"), "No shares are open to anonymous users", SRV, "NullSessionShares", "multi_string", []),
  secopt("so-classic-sharing", both("2.3.10.12", "2.3.10.13"), "Local accounts sign in over the network as themselves (classic model)", LSA, "ForceGuest", "dword", 0),
  secopt("so-machine-id-ntlm", both("2.3.11.1", "2.3.11.1"), "Local System uses the computer identity for NTLM", LSA, "UseMachineId", "dword", 1),
  secopt("so-null-fallback", both("2.3.11.2", "2.3.11.2"), "Local System never falls back to a NULL session", MSV, "allownullsessionfallback", "dword", 0),
  secopt("so-pku2u", both("2.3.11.3", "2.3.11.3"), "PKU2U sign-in with online identities is off", `${LSA}\\pku2u`, "AllowOnlineID", "dword", 0),
  secopt("so-kerberos-types", both("2.3.11.4", "2.3.11.4"), "Kerberos uses only AES encryption types", `${POL_SYSTEM}\\Kerberos\\Parameters`, "SupportedEncryptionTypes", "dword", 2147483640, undefined, "high"),
  secopt("so-no-lm-hash", both("2.3.11.5", "2.3.11.5"), "LAN Manager password hashes are never stored", LSA, "NoLMHash", "dword", 1, undefined, "high"),
  account("so-logoff-hours", both("2.3.11.6", "2.3.11.6"), "Sessions end when sign-in hours expire", "ForceLogoffWhenHourExpire", eq(1), true, "low"),
  secopt("so-ntlmv2-only", both("2.3.11.7", "2.3.11.7"), "Only NTLMv2 is sent; LM and NTLM are refused", LSA, "LmCompatibilityLevel", "dword", 5, undefined, "high"),
  secopt("so-ldap-signing", both("2.3.11.8", "2.3.11.8"), "The LDAP client negotiates signing", "System\\CurrentControlSet\\Services\\LDAP", "LDAPClientIntegrity", "dword", 1, atLeast(1)),
  secopt("so-ntlm-client-sec", both("2.3.11.9", "2.3.11.9"), "NTLM clients require NTLMv2 session security and 128-bit encryption", MSV, "NTLMMinClientSec", "dword", 537395200, undefined, "high"),
  secopt("so-ntlm-server-sec", both("2.3.11.10", "2.3.11.10"), "NTLM servers require NTLMv2 session security and 128-bit encryption", MSV, "NTLMMinServerSec", "dword", 537395200, undefined, "high"),
  secopt("so-strong-key-protection", both("2.3.14.1", "2.3.14.1", 2), "Users are asked before a stored private key is used", "Software\\Policies\\Microsoft\\Cryptography", "ForceKeyProtection", "dword", 1, atLeast(1)),
  secopt("so-case-insensitive", both("2.3.15.1", "2.3.15.1"), "Non-Windows subsystems are case insensitive", "System\\CurrentControlSet\\Control\\Session Manager\\Kernel", "ObCaseInsensitive", "dword", 1),
  secopt("so-strong-object-permissions", both("2.3.15.2", "2.3.15.2"), "Internal system objects get the stronger default permissions", "System\\CurrentControlSet\\Control\\Session Manager", "ProtectionMode", "dword", 1),
  secopt("so-uac-builtin-admin", both("2.3.17.1", "2.3.17.1"), "The built-in Administrator runs in Admin Approval Mode", POL_SYSTEM, "FilterAdministratorToken", "dword", 1, undefined, "high"),
  secopt("so-uac-admin-prompt", both("2.3.17.2", "2.3.17.2"), "Administrators are asked for consent on the secure desktop", POL_SYSTEM, "ConsentPromptBehaviorAdmin", "dword", 2, { op: "one_of", values: [1, 2] }, "high"),
  secopt("so-uac-user-prompt", both("2.3.17.3", "2.3.17.3"), "Elevation requests from standard users are refused", POL_SYSTEM, "ConsentPromptBehaviorUser", "dword", 0),
  secopt("so-uac-installer-detection", both("2.3.17.4", "2.3.17.4"), "Installers ask for elevation", POL_SYSTEM, "EnableInstallerDetection", "dword", 1),
  secopt("so-uac-secure-uia", both("2.3.17.5", "2.3.17.5"), "UIAccess apps elevate only from secure locations", POL_SYSTEM, "EnableSecureUIAPaths", "dword", 1),
  secopt("so-uac-on", both("2.3.17.6", "2.3.17.6"), "User Account Control is on", POL_SYSTEM, "EnableLUA", "dword", 1, undefined, "high"),
  secopt("so-uac-secure-desktop", both("2.3.17.7", "2.3.17.7"), "Elevation prompts use the secure desktop", POL_SYSTEM, "PromptOnSecureDesktop", "dword", 1),
  secopt("so-uac-virtualize", both("2.3.17.8", "2.3.17.8"), "Failed file and registry writes are virtualized per user", POL_SYSTEM, "EnableVirtualization", "dword", 1, undefined, "low"),
];

// --- 5 System services (Windows 11) -------------------------------------------------------------

const services = [
  service("svc-bt-audio-gateway", win("5.1", 2), "Bluetooth Audio Gateway is disabled", "BTAGService"),
  service("svc-bluetooth", win("5.2", 2), "Bluetooth Support is disabled", "bthserv"),
  service("svc-computer-browser", win("5.3"), "Computer Browser is disabled or not installed", "Browser"),
  service("svc-maps", win("5.4", 2), "Downloaded Maps Manager is disabled", "MapsBroker"),
  service("svc-geolocation", win("5.5", 2), "Geolocation is disabled", "lfsvc"),
  service("svc-iis-admin", win("5.6"), "IIS Admin is disabled or not installed", "IISADMIN"),
  service("svc-infrared", win("5.7"), "Infrared monitor is disabled or not installed", "irmon"),
  service("svc-lltd", win("5.8", 2), "Link-Layer Topology Discovery Mapper is disabled", "lltdsvc"),
  service("svc-lxss", win("5.9"), "LxssManager (WSL 1) is disabled or not installed", "LxssManager"),
  service("svc-ftp", win("5.10"), "Microsoft FTP Service is disabled or not installed", "FTPSVC"),
  service("svc-iscsi", win("5.11", 2), "Microsoft iSCSI Initiator is disabled", "MSiSCSI"),
  service("svc-sshd", win("5.12"), "OpenSSH SSH Server is disabled or not installed", "sshd"),
  service("svc-pnrp", win("5.13", 2), "Peer Name Resolution Protocol is disabled or not installed", "PNRPsvc"),
  service("svc-p2p-grouping", win("5.14", 2), "Peer Networking Grouping is disabled or not installed", "p2psvc"),
  service("svc-p2p-identity", win("5.15", 2), "Peer Networking Identity Manager is disabled or not installed", "p2pimsvc"),
  service("svc-pnrp-publication", win("5.16", 2), "PNRP Machine Name Publication is disabled or not installed", "PNRPAutoReg"),
  service("svc-spooler", win("5.17", 2), "Print Spooler is disabled", "Spooler"),
  service("svc-problem-reports", win("5.18", 2), "Problem Reports control panel support is disabled", "wercplsupport"),
  service("svc-ras-auto", win("5.19", 2), "Remote Access Auto Connection Manager is disabled", "RasAuto"),
  service("svc-rdp-config", win("5.20", 2), "Remote Desktop Configuration is disabled", "SessionEnv"),
  service("svc-rdp", win("5.21", 2), "Remote Desktop Services is disabled", "TermService"),
  service("svc-rdp-redirector", win("5.22", 2), "Remote Desktop port redirector is disabled", "UmRdpService"),
  service("svc-rpc-locator", win("5.23"), "RPC Locator is disabled", "RpcLocator"),
  service("svc-remote-registry", win("5.24", 2), "Remote Registry is disabled", "RemoteRegistry"),
  service("svc-routing", win("5.25"), "Routing and Remote Access is disabled", "RemoteAccess"),
  service("svc-server", win("5.26", 2), "Server (file and printer sharing) is disabled", "LanmanServer"),
  service("svc-simple-tcp", win("5.27"), "Simple TCP/IP Services is disabled or not installed", "simptcp"),
  service("svc-snmp", win("5.28", 2), "SNMP Service is disabled or not installed", "SNMP"),
  service("svc-sac", win("5.29"), "Special Administration Console Helper is disabled or not installed", "sacsvr"),
  service("svc-ssdp", win("5.30"), "SSDP Discovery is disabled", "SSDPSRV"),
  service("svc-upnp", win("5.31"), "UPnP Device Host is disabled", "upnphost"),
  service("svc-web-management", win("5.32"), "Web Management Service is disabled or not installed", "WMSvc"),
  service("svc-error-reporting", win("5.33", 2), "Windows Error Reporting Service is disabled", "WerSvc"),
  service("svc-event-collector", win("5.34", 2), "Windows Event Collector is disabled", "Wecsvc"),
  service("svc-wmp-sharing", win("5.35"), "Windows Media Player Network Sharing is disabled", "WMPNetworkSvc"),
  service("svc-mobile-hotspot", win("5.36"), "Windows Mobile Hotspot Service is disabled", "icssvc"),
  service("svc-push", win("5.37", 2), "Windows Push Notifications System Service is disabled", "WpnService"),
  service("svc-push-to-install", win("5.38", 2), "Windows PushToInstall Service is disabled", "PushToInstall"),
  service("svc-winrm", win("5.39", 2), "Windows Remote Management is disabled", "WinRM"),
  service("svc-www", win("5.40"), "World Wide Web Publishing Service is disabled or not installed", "W3SVC"),
  service("svc-xbox-accessory", win("5.41"), "Xbox Accessory Management is disabled", "XboxGipSvc"),
  service("svc-xbox-auth", win("5.42"), "Xbox Live Auth Manager is disabled", "XblAuthManager"),
  service("svc-xbox-save", win("5.43"), "Xbox Live Game Save is disabled", "XblGameSave"),
  service("svc-xbox-network", win("5.44"), "Xbox Live Networking Service is disabled", "XboxNetApiSvc"),
];

// --- 9 Windows Defender Firewall --------------------------------------------------------------

const FW = "SOFTWARE\\Policies\\Microsoft\\WindowsFirewall";
const firewall = [];
for (const [n, prof, label, log] of [
  [1, "DomainProfile", "domain", "domainfw"],
  [2, "PrivateProfile", "private", "privatefw"],
  [3, "PublicProfile", "public", "publicfw"],
]) {
  const r = (i) => both(`9.${n}.${i}`, `9.${n}.${i}`);
  const k = `${FW}\\${prof}`;
  const L = `${k}\\Logging`;
  const logIdx = n === 3 ? 6 : 4; // the public profile has two merge settings before logging
  const lr = (i) => both(`9.${n}.${logIdx + i}`, `9.${n}.${logIdx + i}`);
  firewall.push(
    gp(`fw-${label}-on`, r(1), `Firewall is on for the ${label} profile`, k, "EnableFirewall", "dword", 1, undefined, "high"),
    gp(`fw-${label}-inbound`, r(2), `Inbound connections are blocked by default (${label} profile)`, k, "DefaultInboundAction", "dword", 1, undefined, "high"),
    gp(`fw-${label}-notifications`, r(3), `No notification when a program is blocked (${label} profile)`, k, "DisableNotifications", "dword", 1, undefined, "low"),
  );
  if (n === 3) {
    firewall.push(
      gp("fw-public-local-rules", r(4), "Local firewall rules are ignored on public networks", k, "AllowLocalPolicyMerge", "dword", 0),
      gp("fw-public-local-ipsec", r(5), "Local connection security rules are ignored on public networks", k, "AllowLocalIPsecPolicyMerge", "dword", 0),
    );
  }
  firewall.push(
    gp(`fw-${label}-log-path`, lr(0), `Firewall log file is set (${label} profile)`, L, "LogFilePath", "string", `%SystemRoot%\\System32\\logfiles\\firewall\\${log}.log`, undefined, "low"),
    gp(`fw-${label}-log-size`, lr(1), `Firewall log is at least 16 MB (${label} profile)`, L, "LogFileSize", "dword", 16384, atLeast(16384), "low"),
    gp(`fw-${label}-log-dropped`, lr(2), `Dropped packets are logged (${label} profile)`, L, "LogDroppedPackets", "dword", 1, undefined, "low"),
    gp(`fw-${label}-log-allowed`, lr(3), `Successful connections are logged (${label} profile)`, L, "LogSuccessfulConnections", "dword", 1, undefined, "low"),
  );
}

// --- 17 Advanced audit policy -----------------------------------------------------------------

const G = (x) => `0cce92${x}-69ae-11d9-bed3-505054503030`;
const auditing = [
  audit("audit-credential-validation", both("17.1.1", "17.1.1"), "Audit credential validation (success and failure)", G("3f"), true, true),
  audit("audit-app-group-mgmt", both("17.2.1", "17.2.1"), "Audit application group management (success and failure)", G("39"), true, true),
  audit("audit-security-group-mgmt", both("17.2.2", "17.2.5"), "Audit security group management (success)", G("37"), true, false),
  audit("audit-user-account-mgmt", both("17.2.3", "17.2.6"), "Audit user account management (success and failure)", G("35"), true, true),
  audit("audit-pnp", both("17.3.1", "17.3.1"), "Audit Plug and Play events (success)", G("48"), true, false),
  audit("audit-process-creation", both("17.3.2", "17.3.2"), "Audit process creation (success)", G("2b"), true, false),
  audit("audit-account-lockout", both("17.5.1", "17.5.1"), "Audit account lockout (failure)", G("17"), false, true),
  audit("audit-group-membership", both("17.5.2", "17.5.2"), "Audit group membership (success)", G("49"), true, false),
  audit("audit-logoff", both("17.5.3", "17.5.3"), "Audit sign-out (success)", G("16"), true, false),
  audit("audit-logon", both("17.5.4", "17.5.4"), "Audit sign-in (success and failure)", G("15"), true, true),
  audit("audit-other-logon", both("17.5.5", "17.5.5"), "Audit other sign-in and sign-out events (success and failure)", G("1c"), true, true),
  audit("audit-special-logon", both("17.5.6", "17.5.6"), "Audit special sign-in (success)", G("1b"), true, false),
  audit("audit-detailed-file-share", both("17.6.1", "17.6.1"), "Audit detailed file share access (failure)", G("44"), false, true),
  audit("audit-file-share", both("17.6.2", "17.6.2"), "Audit file share access (success and failure)", G("24"), true, true),
  audit("audit-other-object", both("17.6.3", "17.6.3"), "Audit other object access events (success and failure)", G("27"), true, true),
  audit("audit-removable-storage", both("17.6.4", "17.6.4"), "Audit removable storage (success and failure)", G("45"), true, true),
  audit("audit-policy-change", both("17.7.1", "17.7.1"), "Audit audit policy changes (success)", G("2f"), true, false),
  audit("audit-authn-policy-change", both("17.7.2", "17.7.2"), "Audit authentication policy changes (success)", G("30"), true, false),
  audit("audit-authz-policy-change", both("17.7.3", "17.7.3"), "Audit authorization policy changes (success)", G("31"), true, false),
  audit("audit-firewall-rule-change", both("17.7.4", "17.7.4"), "Audit firewall rule changes (success and failure)", G("32"), true, true),
  audit("audit-other-policy-change", both("17.7.5", "17.7.5"), "Audit other policy change events (failure)", G("34"), false, true),
  audit("audit-sensitive-privilege", both("17.8.1", "17.8.1"), "Audit sensitive privilege use (success and failure)", G("28"), true, true),
  audit("audit-ipsec-driver", both("17.9.1", "17.9.1"), "Audit the IPsec driver (success and failure)", G("13"), true, true),
  audit("audit-other-system", both("17.9.2", "17.9.2"), "Audit other system events (success and failure)", G("14"), true, true),
  audit("audit-security-state", both("17.9.3", "17.9.3"), "Audit security state changes (success)", G("10"), true, false),
  audit("audit-security-extension", both("17.9.4", "17.9.4"), "Audit security system extensions (success)", G("11"), true, false),
  audit("audit-system-integrity", both("17.9.5", "17.9.5"), "Audit system integrity (success and failure)", G("12"), true, true),
];

// --- 18 Administrative Templates (computer) ---------------------------------------------------

const P = "SOFTWARE\\Policies\\Microsoft";
const PW = `${P}\\Windows`;
const PNT = `${P}\\Windows NT`;
const CV_POL = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies";
const TCPIP = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
const TCPIP6 = "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters";
const NETBT = "SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters";
const TS = `${PNT}\\Terminal Services`;
const DEF = `${P}\\Windows Defender`;
const ASR = `${DEF}\\Windows Defender Exploit Guard\\ASR`;
const WINRM = `${PW}\\WinRM`;

const asrRules = [
  ["26190899-1602-49e8-8b27-eb1d0a1ce869", "Office communication apps can't create child processes"],
  ["3b576869-a4ec-4529-8536-b80a7769e899", "Office apps can't create executable content"],
  ["56a863a9-875e-4185-98a7-b882c64b5ce5", "Vulnerable signed drivers can't be abused"],
  ["5beb7efe-fd9a-4556-801d-275e5ffc04cc", "Obfuscated scripts are blocked"],
  ["75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "Office apps can't inject code into other processes"],
  ["7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", "Adobe Reader can't create child processes"],
  ["92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", "Office macros can't call the Win32 API"],
  ["9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "Credential theft from LSASS is blocked"],
  ["b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "Untrusted, unsigned programs from USB drives are blocked"],
  ["be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "Executable content from email is blocked"],
  ["d3e037e1-3eb8-44c8-a917-57927947596d", "Scripts can't launch downloaded executables"],
  ["d4f940ab-401b-4efc-aadc-ad5f3c50688a", "Office apps can't create child processes"],
  ["e6db77e5-3df2-4cf1-b95a-636979351e5b", "WMI event subscriptions can't be used for persistence"],
];

const adminTemplates = [
  gp("at-lock-camera", win("18.1.1.1"), "The camera can't be turned on from the lock screen", `${PW}\\Personalization`, "NoLockScreenCamera", "dword", 1),
  gp("at-lock-slideshow", win("18.1.1.2"), "No slide show on the lock screen", `${PW}\\Personalization`, "NoLockScreenSlideshow", "dword", 1, undefined, "low"),
  gp("at-online-speech", win("18.1.2.2"), "Online speech recognition is off", `${P}\\InputPersonalization`, "AllowInputPersonalization", "dword", 0, undefined, "low"),
  gp("at-online-tips", win("18.1.3", 2), "Online tips in Settings are off", `${CV_POL}\\Explorer`, "AllowOnlineTips", "dword", 0, undefined, "low"),
  gp("at-uac-remote-local", both("18.4.1", "18.4.1"), "Local accounts get a filtered token over the network", `${CV_POL}\\System`, "LocalAccountTokenFilterPolicy", "dword", 0, undefined, "high"),
  gp("at-rpc-print-privacy", win("18.4.2"), "Print RPC requires packet privacy", "SYSTEM\\CurrentControlSet\\Control\\Print", "RpcAuthnLevelPrivacyEnabled", "dword", 1),
  gp("at-smb1-client", both("18.4.3", "18.4.2"), "The SMBv1 client driver is disabled", "SYSTEM\\CurrentControlSet\\Services\\mrxsmb10", "Start", "dword", 4, undefined, "high"),
  gp("at-smb1-server", both("18.4.4", "18.4.3"), "The SMBv1 server is disabled", "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "SMB1", "dword", 0, undefined, "high"),
  gp("at-cert-padding", both("18.4.5", "18.4.4"), "Authenticode certificate padding is checked", "SOFTWARE\\Microsoft\\Cryptography\\Wintrust\\Config", "EnableCertPaddingCheck", "dword", 1),
  gp("at-sehop", both("18.4.6", "18.4.5"), "Structured exception handling overwrite protection (SEHOP) is on", "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\kernel", "DisableExceptionChainValidation", "dword", 0),
  gp("at-netbt-pnode", both("18.4.7", "18.4.7"), "NetBIOS name resolution uses a WINS server only (P-node)", NETBT, "NodeType", "dword", 2),
  gp("at-wdigest", both("18.4.8", "18.4.8"), "WDigest doesn't keep passwords in memory", "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest", "UseLogonCredential", "dword", 0, undefined, "high"),
  gp("mss-autologon", both("18.5.1", "18.5.1"), "Automatic sign-in is off", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "AutoAdminLogon", "string", "0", undefined, "high"),
  gp("mss-ipv6-source-routing", both("18.5.2", "18.5.2"), "IPv6 source routing is off", TCPIP6, "DisableIPSourceRouting", "dword", 2),
  gp("mss-ipv4-source-routing", both("18.5.3", "18.5.3"), "IPv4 source routing is off", TCPIP, "DisableIPSourceRouting", "dword", 2),
  gp("mss-dialup-password", both("18.5.4", "18.5.4", 2), "Dial-up passwords aren't saved", "SYSTEM\\CurrentControlSet\\Services\\RasMan\\Parameters", "DisableSavePassword", "dword", 1, undefined, "low"),
  gp("mss-icmp-redirect", both("18.5.5", "18.5.5"), "ICMP redirects can't override routes", TCPIP, "EnableICMPRedirect", "dword", 0),
  gp("mss-keepalive", both("18.5.6", "18.5.6", 2), "TCP keep-alives are sent every 5 minutes", TCPIP, "KeepAliveTime", "dword", 300000, atMost(300000), "low"),
  gp("mss-name-release", both("18.5.7", "18.5.7"), "NetBIOS name release requests are ignored except from WINS", NETBT, "NoNameReleaseOnDemand", "dword", 1),
  gp("mss-router-discovery", both("18.5.8", "18.5.8", 2), "IRDP router discovery is off", TCPIP, "PerformRouterDiscovery", "dword", 0, undefined, "low"),
  gp("mss-safe-dll-search", both("18.5.9", "18.5.9"), "Safe DLL search mode is on", "SYSTEM\\CurrentControlSet\\Control\\Session Manager", "SafeDllSearchMode", "dword", 1),
  gp("mss-screensaver-grace", both("18.5.10", "18.5.10"), "The screen saver grace period is at most 5 seconds", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "ScreenSaverGracePeriod", "string", "5", atMost(5), "low"),
  gp("mss-ipv6-retransmissions", both("18.5.11", "18.5.11", 2), "Unacknowledged IPv6 data is retransmitted at most 3 times", TCPIP6, "TcpMaxDataRetransmissions", "dword", 3, atMost(3), "low"),
  gp("mss-ipv4-retransmissions", both("18.5.12", "18.5.12", 2), "Unacknowledged IPv4 data is retransmitted at most 3 times", TCPIP, "TcpMaxDataRetransmissions", "dword", 3, atMost(3), "low"),
  gp("mss-security-log-warning", both("18.5.13", "18.5.13"), "A warning is logged when the security log is 90% full", "SYSTEM\\CurrentControlSet\\Services\\Eventlog\\Security", "WarningLevel", "dword", 90, between(1, 90), "low"),
  gp("at-mdns-llmnr", both("18.6.4.4", "18.6.4.4"), "Multicast name resolution (LLMNR) is off", `${PNT}\\DNSClient`, "EnableMulticast", "dword", 0),
  gp("at-font-providers", both("18.6.5.1", "18.6.5.1", 2), "Fonts aren't downloaded from online providers", `${PW}\\System`, "EnableFontProviders", "dword", 0, undefined, "low"),
  gp("at-insecure-guest", both("18.6.8.1", "18.6.8.1"), "Insecure guest sign-ins to SMB servers are refused", `${PW}\\LanmanWorkstation`, "AllowInsecureGuestAuth", "dword", 0, undefined, "high"),
  gp("at-peer-networking", both("18.6.10.2", "18.6.10.2", 2), "Microsoft Peer-to-Peer Networking is off", `${P}\\Peernet`, "Disabled", "dword", 1, undefined, "low"),
  gp("at-network-bridge", both("18.6.11.2", "18.6.11.2"), "Users can't create a network bridge on the domain network", `${PW}\\Network Connections`, "NC_AllowNetBridge_NLA", "dword", 0),
  gp("at-ics", both("18.6.11.3", "18.6.11.3"), "Users can't share the Internet connection on the domain network", `${PW}\\Network Connections`, "NC_ShowSharedAccessUI", "dword", 0),
  gp("at-network-location", both("18.6.11.4", "18.6.11.4"), "Domain users must elevate to change the network location", `${PW}\\Network Connections`, "NC_StdDomainUserSetLocation", "dword", 1, undefined, "low"),
  gp(
    "at-hardened-netlogon",
    both("18.6.14.1", "18.6.14.1"),
    "NETLOGON shares require mutual authentication and integrity",
    `${PW}\\NetworkProvider\\HardenedPaths`,
    "\\\\*\\NETLOGON",
    "string",
    "RequireMutualAuthentication=1, RequireIntegrity=1",
    { op: "matches", pattern: "(?i)RequireMutualAuthentication=1,\\s*RequireIntegrity=1" },
    "high",
  ),
  gp(
    "at-hardened-sysvol",
    both("18.6.14.1", "18.6.14.1"),
    "SYSVOL shares require mutual authentication and integrity",
    `${PW}\\NetworkProvider\\HardenedPaths`,
    "\\\\*\\SYSVOL",
    "string",
    "RequireMutualAuthentication=1, RequireIntegrity=1",
    { op: "matches", pattern: "(?i)RequireMutualAuthentication=1,\\s*RequireIntegrity=1" },
    "high",
  ),
  gp("at-ipv6-off", both("18.6.19.2.1", "18.6.19.2.1", 2), "IPv6 is turned off (all components)", TCPIP6, "DisabledComponents", "dword", 255),
  gp("at-min-connections", both("18.6.21.1", "18.6.21.1"), "Windows keeps only the needed network connections (prevent Wi-Fi when on Ethernet)", `${PW}\\WcmSvc\\GroupPolicy`, "fMinimizeConnections", "dword", 3, undefined, "low"),
  gp("at-block-nondomain", both("18.6.21.2", "18.6.21.2", 2), "No non-domain networks while connected to the domain", `${PW}\\WcmSvc\\GroupPolicy`, "fBlockNonDomain", "dword", 1, undefined, "low"),
  gp("at-wifi-sense", win("18.6.23.2.1"), "Windows doesn't connect to suggested open hotspots", "SOFTWARE\\Microsoft\\WcmSvc\\wifinetworkmanager\\config", "AutoConnectAllowedOEM", "dword", 0),
  gp("at-spooler-remote", both("18.7.1", "18.7.1"), "The Print Spooler doesn't accept client connections", `${PNT}\\Printers`, "RegisterSpoolerRemoteRpcEndPoint", "dword", 2),
  gp("at-redirection-guard", both("18.7.2", "18.7.2"), "Print Spooler Redirection Guard is on", `${PNT}\\Printers`, "RedirectionguardPolicy", "dword", 1),
  gp("at-print-rpc-protocol", both("18.7.3", "18.7.3"), "Outgoing print RPC uses TCP", `${PNT}\\Printers\\RPC`, "RpcUseNamedPipeProtocol", "dword", 0),
  gp("at-print-rpc-auth", both("18.7.4", "18.7.4"), "Outgoing print RPC uses default authentication", `${PNT}\\Printers\\RPC`, "RpcAuthentication", "dword", 0),
  gp("at-print-rpc-listener", both("18.7.5", "18.7.5"), "Incoming print RPC listens on TCP only", `${PNT}\\Printers\\RPC`, "RpcProtocols", "dword", 5),
  gp("at-print-rpc-kerberos", both("18.7.6", "18.7.6"), "Incoming print RPC accepts Negotiate or stronger", `${PNT}\\Printers\\RPC`, "ForceKerberosForRpc", "dword", 0),
  gp("at-print-rpc-port", both("18.7.7", "18.7.7"), "Print RPC over TCP uses the dynamic port", `${PNT}\\Printers\\RPC`, "RpcTcpPort", "dword", 0, undefined, "low"),
  gp("at-print-driver-admins", both("18.7.8", "18.7.8"), "Only administrators may install print drivers (Point and Print)", `${PNT}\\Printers\\PointAndPrint`, "RestrictDriverInstallationToAdministrators", "dword", 1, undefined, "high"),
  gp("at-print-queue-files", both("18.7.9", "18.7.9"), "Queue-specific print files are limited to color profiles", `${PNT}\\Printers`, "CopyFilesPolicy", "dword", 1),
  gp("at-point-print-install", both("18.7.10", "18.7.10"), "Point and Print shows a warning and elevation prompt on install", `${PNT}\\Printers\\PointAndPrint`, "NoWarningNoElevationOnInstall", "dword", 0, undefined, "high"),
  gp("at-point-print-update", both("18.7.11", "18.7.11"), "Point and Print shows a warning and elevation prompt on update", `${PNT}\\Printers\\PointAndPrint`, "UpdatePromptSettings", "dword", 0, undefined, "high"),
  gp("at-cloud-notifications", both("18.8.1.1", "18.8.1.1", 2), "Notifications don't use the network", `${PW}\\CurrentVersion\\PushNotifications`, "NoCloudApplicationNotification", "dword", 1, undefined, "low"),
  gp("at-process-cmdline", both("18.9.3.1", "18.9.3.1"), "Process creation events include the command line", `${CV_POL}\\System\\Audit`, "ProcessCreationIncludeCmdLine_Enabled", "dword", 1),
  gp("at-credssp-oracle", both("18.9.4.1", "18.9.4.1"), "CredSSP refuses vulnerable clients and servers (Force Updated Clients)", `${CV_POL}\\System\\CredSSP\\Parameters`, "AllowEncryptionOracle", "dword", 0, undefined, "high"),
  gp("at-protected-creds", both("18.9.4.2", "18.9.4.2"), "Remote hosts allow delegation of non-exportable credentials", `${PW}\\CredentialsDelegation`, "AllowProtectedCreds", "dword", 1),
  gp("at-device-metadata", both("18.9.7.2", "18.9.7.2"), "Device metadata isn't fetched from the Internet", `${PW}\\Device Metadata`, "PreventDeviceMetadataFromNetwork", "dword", 1, undefined, "low"),
  gp("at-early-launch", both("18.9.13.1", "18.9.13.1"), "Boot-start drivers: good, unknown and bad but critical are initialized", "SYSTEM\\CurrentControlSet\\Policies\\EarlyLaunch", "DriverLoadPolicy", "dword", 3),
  gp("at-registry-policy-bg", both("18.9.19.2", "18.9.19.2"), "Registry policy is also applied during background refresh", `${PW}\\Group Policy\\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}`, "NoBackgroundPolicy", "dword", 0),
  gp("at-registry-policy-reapply", both("18.9.19.3", "18.9.19.3"), "Registry policy is reapplied even when unchanged", `${PW}\\Group Policy\\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}`, "NoGPOListChanges", "dword", 0),
  gp("at-cdp", both("18.9.19.5", "18.9.19.5"), "Continue experiences on this device is off", `${PW}\\System`, "EnableCdp", "dword", 0, undefined, "low"),
  gp("at-print-driver-http", both("18.9.20.1.1", "18.9.20.1.1"), "Print drivers aren't downloaded over HTTP", `${PNT}\\Printers`, "DisableWebPnPDownload", "dword", 1),
  gp("at-web-wizards", both("18.9.20.1.5", "18.9.20.1.5"), "Web publishing and online ordering wizards don't download from the Internet", `${CV_POL}\\Explorer`, "NoWebServices", "dword", 1, undefined, "low"),
  gp("at-http-printing", both("18.9.20.1.6", "18.9.20.1.6", 2), "Printing over HTTP is off", `${PNT}\\Printers`, "DisableHTTPPrinting", "dword", 1, undefined, "low"),
  gp("at-account-details", win("18.9.27.1"), "Account details aren't shown on the sign-in screen", `${PW}\\System`, "BlockUserFromShowingAccountDetailsOnSignin", "dword", 1, undefined, "low"),
  gp("at-network-ui", both("18.9.27.2", "18.9.27.2"), "The network selection UI isn't shown on the sign-in screen", `${PW}\\System`, "DontDisplayNetworkSelectionUI", "dword", 1, undefined, "low"),
  gp("at-enum-connected", both("18.9.27.3", "18.9.27.3"), "Connected users aren't listed on domain-joined PCs", `${PW}\\System`, "DontEnumerateConnectedUsers", "dword", 1, undefined, "low"),
  gp("at-enum-local", both("18.9.27.4", "18.9.27.4"), "Local users aren't listed on domain-joined PCs", `${PW}\\System`, "EnumerateLocalUsers", "dword", 0, undefined, "low"),
  gp("at-lock-notifications", both("18.9.27.5", "18.9.27.5"), "App notifications aren't shown on the lock screen", `${PW}\\System`, "DisableLockScreenAppNotifications", "dword", 1),
  gp("at-picture-password", both("18.9.27.6", "18.9.27.6"), "Picture password sign-in is off", `${PW}\\System`, "BlockDomainPicturePassword", "dword", 1),
  gp("at-convenience-pin", both("18.9.27.7", "18.9.27.7"), "Convenience PIN sign-in is off", `${PW}\\System`, "AllowDomainPINLogon", "dword", 0),
  gp("at-wake-password-battery", both("18.9.32.6.3", "18.9.32.6.3"), "A password is needed after waking on battery", `${P}\\Power\\PowerSettings\\0e796bdb-100d-47d6-a2d5-f7d2daa51f51`, "DCSettingIndex", "dword", 1),
  gp("at-wake-password-plugged", both("18.9.32.6.4", "18.9.32.6.4"), "A password is needed after waking when plugged in", `${P}\\Power\\PowerSettings\\0e796bdb-100d-47d6-a2d5-f7d2daa51f51`, "ACSettingIndex", "dword", 1),
  gp("at-offer-assistance", both("18.9.34.1", "18.9.34.1"), "Offered (unsolicited) Remote Assistance is off", TS, "fAllowUnsolicited", "dword", 0),
  gp("at-solicited-assistance", both("18.9.34.2", "18.9.34.2"), "Requested Remote Assistance is off", TS, "fAllowToGetHelp", "dword", 0),
  gp("at-rpc-epmap-auth", both("18.9.35.1", "18.9.35.1"), "RPC endpoint mapper clients authenticate", `${PNT}\\Rpc`, "EnableAuthEpResolution", "dword", 1),
  gp("at-rpc-unauth-clients", win("18.9.35.2"), "Unauthenticated RPC clients are restricted", `${PNT}\\Rpc`, "RestrictRemoteClients", "dword", 1),
  gp("at-advertising-id", win("18.9.49.1", 2), "The advertising ID is off", `${PW}\\AdvertisingInfo`, "DisabledByGroupPolicy", "dword", 1, undefined, "low"),
  gp("at-nonadmin-appx", win("18.10.3.2"), "Standard users can't install packaged apps", `${PW}\\Appx`, "BlockNonAdminUserInstall", "dword", 1),
  gp("at-voice-above-lock", win("18.10.4.1"), "Apps can't be activated by voice while the PC is locked", `${PW}\\AppPrivacy`, "LetAppsActivateWithVoiceAboveLock", "dword", 2, undefined, "low"),
  gp("at-msa-optional", both("18.10.5.1", "18.10.5.1"), "Microsoft accounts are optional for apps", `${CV_POL}\\System`, "MSAOptional", "dword", 1, undefined, "low"),
  gp("at-autoplay-nonvolume", both("18.10.7.1", "18.10.7.1"), "AutoPlay is off for devices that aren't volumes", `${PW}\\Explorer`, "NoAutoplayfornonVolume", "dword", 1),
  gp("at-autorun", both("18.10.7.2", "18.10.7.2"), "AutoRun commands are never run", `${CV_POL}\\Explorer`, "NoAutorun", "dword", 1, undefined, "high"),
  gp("at-autoplay-off", both("18.10.7.3", "18.10.7.3"), "AutoPlay is off for all drives", `${CV_POL}\\Explorer`, "NoDriveTypeAutoRun", "dword", 255, undefined, "high"),
  gp("at-face-anti-spoofing", win("18.10.8.1.1"), "Enhanced anti-spoofing for face recognition is on", `${P}\\Biometrics\\FacialFeatures`, "EnhancedAntiSpoofing", "dword", 1),
  gp("at-camera", win("18.10.10.1", 2), "The camera is off", `${P}\\Camera`, "AllowCamera", "dword", 0, undefined, "low"),
  gp("at-cloud-account-content", win("18.10.12.1"), "Cloud consumer account state content is off", `${PW}\\CloudContent`, "DisableConsumerAccountStateContent", "dword", 1, undefined, "low"),
  gp("at-cloud-optimized-content", win("18.10.12.2", 2), "Cloud optimized content is off", `${PW}\\CloudContent`, "DisableCloudOptimizedContent", "dword", 1, undefined, "low"),
  gp("at-consumer-features", win("18.10.12.3"), "Microsoft consumer experiences are off", `${PW}\\CloudContent`, "DisableWindowsConsumerFeatures", "dword", 1, undefined, "low"),
  gp("at-pairing-pin", win("18.10.13.1"), "Projecting to this PC needs a PIN for pairing", `${PW}\\Connect`, "RequirePinForPairing", "dword", 1, { op: "one_of", values: [1, 2] }),
  gp("at-password-reveal", both("18.10.14.1", "18.10.14.1"), "The password reveal button isn't shown", `${PW}\\CredUI`, "DisablePasswordReveal", "dword", 1),
  gp("at-enum-admins", both("18.10.14.2", "18.10.14.2"), "Administrator accounts aren't listed when elevating", `${CV_POL}\\CredUI`, "EnumerateAdministrators", "dword", 0),
  gp("at-security-questions", win("18.10.14.3"), "Local accounts can't use security questions", `${PW}\\System`, "NoLocalPasswordResetQuestions", "dword", 1),
  gp("at-telemetry", both("18.10.15.1", "18.10.15.1"), "Diagnostic data is limited to required data or off", `${PW}\\DataCollection`, "AllowTelemetry", "dword", 1, atMost(1)),
  gp("at-onesettings-downloads", both("18.10.15.3", "18.10.15.3"), "OneSettings downloads are off", `${PW}\\DataCollection`, "DisableOneSettingsDownloads", "dword", 1, undefined, "low"),
  gp("at-feedback-notifications", both("18.10.15.4", "18.10.15.4"), "Feedback notifications aren't shown", `${PW}\\DataCollection`, "DoNotShowFeedbackNotifications", "dword", 1, undefined, "low"),
  gp("at-onesettings-auditing", both("18.10.15.5", "18.10.15.5"), "OneSettings changes are audited", `${PW}\\DataCollection`, "EnableOneSettingsAuditing", "dword", 1, undefined, "low"),
  gp("at-diag-logs", both("18.10.15.6", "18.10.15.6"), "Diagnostic log collection is limited", `${PW}\\DataCollection`, "LimitDiagnosticLogCollection", "dword", 1, undefined, "low"),
  gp("at-dump-collection", both("18.10.15.7", "18.10.15.7"), "Dump collection is limited", `${PW}\\DataCollection`, "LimitDumpCollection", "dword", 1, undefined, "low"),
  gp("at-insider-builds", both("18.10.15.8", "18.10.15.8"), "Users can't join Insider builds", `${PW}\\PreviewBuilds`, "AllowBuildPreview", "dword", 0),
  gp("at-delivery-optimization", win("18.10.16.1"), "Delivery Optimization doesn't share with Internet peers", `${PW}\\DeliveryOptimization`, "DODownloadMode", "dword", 1, { op: "one_of", values: [0, 1, 2, 99, 100] }, "low"),
  gp("at-appinstaller-experimental", win("18.10.17.1"), "App Installer experimental features are off", `${PW}\\AppInstaller`, "EnableExperimentalFeatures", "dword", 0, undefined, "low"),
  gp("at-appinstaller-hash-override", win("18.10.17.2"), "App Installer can't skip the hash check", `${PW}\\AppInstaller`, "EnableHashOverride", "dword", 0),
  gp("at-appinstaller-protocol", win("18.10.17.3"), "The ms-appinstaller protocol is off", `${PW}\\AppInstaller`, "EnableMSAppInstallerProtocol", "dword", 0),
  gp("at-log-application-retention", both("18.10.25.1.1", "18.10.25.1.1"), "The Application log isn't overwritten silently when full", `${PW}\\EventLog\\Application`, "Retention", "string", "0", undefined, "low"),
  gp("at-log-application-size", both("18.10.25.1.2", "18.10.25.1.2"), "The Application log holds at least 32 MB", `${PW}\\EventLog\\Application`, "MaxSize", "dword", 32768, atLeast(32768), "low"),
  gp("at-log-security-retention", both("18.10.25.2.1", "18.10.25.2.1"), "The Security log isn't overwritten silently when full", `${PW}\\EventLog\\Security`, "Retention", "string", "0", undefined, "low"),
  gp("at-log-security-size", both("18.10.25.2.2", "18.10.25.2.2"), "The Security log holds at least 192 MB", `${PW}\\EventLog\\Security`, "MaxSize", "dword", 196608, atLeast(196608)),
  gp("at-log-setup-retention", both("18.10.25.3.1", "18.10.25.3.1"), "The Setup log isn't overwritten silently when full", `${PW}\\EventLog\\Setup`, "Retention", "string", "0", undefined, "low"),
  gp("at-log-setup-size", both("18.10.25.3.2", "18.10.25.3.2"), "The Setup log holds at least 32 MB", `${PW}\\EventLog\\Setup`, "MaxSize", "dword", 32768, atLeast(32768), "low"),
  gp("at-log-system-retention", both("18.10.25.4.1", "18.10.25.4.1"), "The System log isn't overwritten silently when full", `${PW}\\EventLog\\System`, "Retention", "string", "0", undefined, "low"),
  gp("at-log-system-size", both("18.10.25.4.2", "18.10.25.4.2"), "The System log holds at least 32 MB", `${PW}\\EventLog\\System`, "MaxSize", "dword", 32768, atLeast(32768), "low"),
  gp("at-explorer-dep", both("18.10.28.2", "18.10.28.2"), "Data Execution Prevention stays on for File Explorer", `${PW}\\Explorer`, "NoDataExecutionPrevention", "dword", 0),
  gp("at-explorer-heap", both("18.10.28.3", "18.10.28.3"), "Heap termination on corruption stays on for File Explorer", `${PW}\\Explorer`, "NoHeapTerminationOnCorruption", "dword", 0),
  gp("at-shell-protocol", both("18.10.28.4", "18.10.28.4"), "The shell protocol runs in protected mode", `${CV_POL}\\Explorer`, "PreXPSP2ShellProtocolBehavior", "dword", 0),
  gp("at-location", both("18.10.36.1", "18.10.36.1", 2), "Location services are off", `${PW}\\LocationAndSensors`, "DisableLocation", "dword", 1, undefined, "low"),
  gp("at-message-sync", both("18.10.40.1", "18.10.40.1", 2), "Message cloud sync is off", `${PW}\\Messaging`, "AllowMessageSync", "dword", 0, undefined, "low"),
  gp("at-consumer-msa", both("18.10.41.1", "18.10.41.1"), "Consumer Microsoft account authentication is blocked", `${P}\\MicrosoftAccount`, "DisableUserAuth", "dword", 1),
  gp("at-maps-local-override", both("18.10.42.5.1", "18.10.42.5.1"), "Users can't override the MAPS reporting setting", `${DEF}\\Spynet`, "LocalSettingOverrideSpynetReporting", "dword", 0),
  gp("at-maps-join", both("18.10.42.5.2", "18.10.42.5.2", 2), "Microsoft MAPS is not joined", `${DEF}\\Spynet`, "SpynetReporting", "dword", 0, undefined, "low"),
  gp("at-asr-on", both("18.10.42.6.1.1", "18.10.42.6.1.1"), "Attack Surface Reduction rules are on", `${DEF}\\Windows Defender Exploit Guard\\ASR`, "ExploitGuard_ASR_Rules", "dword", 1, undefined, "high"),
  ...asrRules.map(([guid, title]) =>
    gp(`at-asr-${guid.slice(0, 8)}`, both("18.10.42.6.1.2", "18.10.42.6.1.2"), `ASR: ${title}`, `${ASR}\\Rules`, guid, "string", "1", { op: "one_of", values: ["1", "2", "6"] }, "high"),
  ),
  gp("at-network-protection", both("18.10.42.6.3.1", "18.10.42.6.3.1"), "Network protection blocks dangerous websites", `${DEF}\\Windows Defender Exploit Guard\\Network Protection`, "EnableNetworkProtection", "dword", 1, undefined, "high"),
  gp("at-file-hash", both("18.10.42.7.1", "18.10.42.7.1", 2), "Defender computes file hashes", `${DEF}\\MpEngine`, "EnableFileHashComputation", "dword", 1, undefined, "low"),
  gp("at-scan-downloads", both("18.10.42.10.1", "18.10.42.10.1"), "Downloaded files and attachments are scanned", `${DEF}\\Real-Time Protection`, "DisableIOAVProtection", "dword", 0, undefined, "high"),
  gp("at-realtime", both("18.10.42.10.2", "18.10.42.10.2"), "Real-time protection stays on", `${DEF}\\Real-Time Protection`, "DisableRealtimeMonitoring", "dword", 0, undefined, "high"),
  gp("at-behavior-monitoring", both("18.10.42.10.3", "18.10.42.10.3"), "Behavior monitoring is on", `${DEF}\\Real-Time Protection`, "DisableBehaviorMonitoring", "dword", 0, undefined, "high"),
  gp("at-script-scanning", both("18.10.42.10.4", "18.10.42.10.4"), "Script scanning is on", `${DEF}\\Real-Time Protection`, "DisableScriptScanning", "dword", 0, undefined, "high"),
  gp("at-scan-packed", both("18.10.42.13.1", "18.10.42.13.1"), "Packed executables are scanned", `${DEF}\\Scan`, "DisablePackedExeScanning", "dword", 0),
  gp("at-scan-removable", both("18.10.42.13.2", "18.10.42.13.2"), "Removable drives are scanned", `${DEF}\\Scan`, "DisableRemovableDriveScanning", "dword", 0),
  gp("at-scan-email", both("18.10.42.13.3", "18.10.42.13.3"), "Email is scanned", `${DEF}\\Scan`, "DisableEmailScanning", "dword", 0),
  gp("at-pua", both("18.10.42.16", "18.10.42.16"), "Potentially unwanted apps are blocked", DEF, "PUAProtection", "dword", 1),
  gp("at-rdp-no-saved-passwords", both("18.10.57.2.2", "18.10.57.2.2"), "Remote Desktop doesn't save passwords", TS, "DisablePasswordSaving", "dword", 1),
  gp("at-rdp-single-session", both("18.10.57.3.2.1", "18.10.57.3.2.1", 2), "Each user gets a single Remote Desktop session", TS, "fSingleSessionPerUser", "dword", 1, undefined, "low"),
  gp("at-rdp-no-com", both("18.10.57.3.3.1", "18.10.57.3.3.1", 2), "Remote Desktop doesn't redirect COM ports", TS, "fDisableCcm", "dword", 1, undefined, "low"),
  gp("at-rdp-no-drives", both("18.10.57.3.3.2", "18.10.57.3.3.2"), "Remote Desktop doesn't redirect drives", TS, "fDisableCdm", "dword", 1),
  gp("at-rdp-no-location", both("18.10.57.3.3.3", "18.10.57.3.3.3", 2), "Remote Desktop doesn't redirect location", TS, "fDisableLocationRedir", "dword", 1, undefined, "low"),
  gp("at-rdp-no-lpt", both("18.10.57.3.3.4", "18.10.57.3.3.4", 2), "Remote Desktop doesn't redirect LPT ports", TS, "fDisableLPT", "dword", 1, undefined, "low"),
  gp("at-rdp-no-pnp", both("18.10.57.3.3.5", "18.10.57.3.3.5", 2), "Remote Desktop doesn't redirect Plug and Play devices", TS, "fDisablePNPRedir", "dword", 1, undefined, "low"),
  gp("at-rdp-prompt-password", both("18.10.57.3.9.1", "18.10.57.3.9.1"), "Remote Desktop always asks for the password", TS, "fPromptForPassword", "dword", 1),
  gp("at-rdp-secure-rpc", both("18.10.57.3.9.2", "18.10.57.3.9.2"), "Remote Desktop requires secure RPC", TS, "fEncryptRPCTraffic", "dword", 1),
  gp("at-rdp-tls", both("18.10.57.3.9.3", "18.10.57.3.9.3"), "Remote Desktop uses the TLS security layer", TS, "SecurityLayer", "dword", 2, undefined, "high"),
  gp("at-rdp-nla", both("18.10.57.3.9.4", "18.10.57.3.9.4"), "Remote Desktop requires Network Level Authentication", TS, "UserAuthentication", "dword", 1, undefined, "high"),
  gp("at-rdp-encryption", both("18.10.57.3.9.5", "18.10.57.3.9.5"), "Remote Desktop uses high encryption", TS, "MinEncryptionLevel", "dword", 3),
  gp("at-rdp-idle", both("18.10.57.3.10.1", "18.10.57.3.10.1", 2), "Idle Remote Desktop sessions end after at most 15 minutes", TS, "MaxIdleTime", "dword", 900000, between(1, 900000), "low"),
  gp("at-rdp-disconnected", both("18.10.57.3.10.2", "18.10.57.3.10.2", 2), "Disconnected Remote Desktop sessions end after a minute", TS, "MaxDisconnectionTime", "dword", 60000, between(1, 60000), "low"),
  gp("at-rdp-temp-folders", both("18.10.57.3.11.1", "18.10.57.3.11.1"), "Remote Desktop temporary folders are deleted at sign-out", TS, "DeleteTempDirsOnExit", "dword", 1, undefined, "low"),
  gp("at-rdp-off", win("18.10.57.3.2.2", 2), "Remote Desktop connections to this PC are off", TS, "fDenyTSConnections", "dword", 1),
  gp("at-feed-enclosures", both("18.10.58.1", "18.10.58.1"), "RSS feed attachments aren't downloaded", `${P}\\Internet Explorer\\Feeds`, "DisableEnclosureDownload", "dword", 1, undefined, "low"),
  gp("at-cloud-search", both("18.10.59.2", "18.10.59.2"), "Cloud Search is off", `${PW}\\Windows Search`, "AllowCloudSearch", "dword", 0, undefined, "low"),
  gp("at-index-encrypted", both("18.10.59.3", "18.10.59.3"), "Encrypted files aren't indexed", `${PW}\\Windows Search`, "AllowIndexingEncryptedStoresOrItems", "dword", 0),
  gp("at-search-highlights", win("18.10.59.4", 2), "Search highlights are off", `${PW}\\Windows Search`, "EnableDynamicContentInWSB", "dword", 0, undefined, "low"),
  gp("at-kms-avs", both("18.10.63.1", "18.10.63.1", 2), "KMS client online activation validation is off", `${PNT}\\CurrentVersion\\Software Protection Platform`, "NoGenTicket", "dword", 1, undefined, "low"),
  gp("at-store-os-upgrade", win("18.10.66.4"), "The Store doesn't offer an upgrade to the latest Windows", `${P}\\WindowsStore`, "DisableOSUpgrade", "dword", 1, undefined, "low"),
  gp("at-widgets", win("18.10.72.1"), "Widgets are off", `${P}\\Dsh`, "AllowNewsAndInterests", "dword", 0, undefined, "low"),
  gp("at-smartscreen", both("18.10.76.1.1", "18.10.76.1.1"), "SmartScreen for apps and files is on", `${PW}\\System`, "EnableSmartScreen", "dword", 1, undefined, "high"),
  gp("at-smartscreen-block", both("18.10.76.1.2", "18.10.76.1.2"), "SmartScreen warns and blocks (no bypass)", `${PW}\\System`, "ShellSmartScreenLevel", "string", "Block", undefined, "high"),
  gp("at-game-dvr", win("18.10.77.1"), "Game Recording and Broadcasting is off", `${PW}\\GameDVR`, "AllowGameDVR", "dword", 0, undefined, "low"),
  gp("at-ink-suggested", win("18.10.79.1", 2), "No suggested apps in Windows Ink Workspace", `${P}\\WindowsInkWorkspace`, "AllowSuggestedAppsInWindowsInkWorkspace", "dword", 0, undefined, "low"),
  gp("at-ink-above-lock", win("18.10.79.2"), "Windows Ink Workspace isn't available above the lock screen", `${P}\\WindowsInkWorkspace`, "AllowWindowsInkWorkspace", "dword", 1, atMost(1), "low"),
  gp("at-installer-user-control", both("18.10.80.1", "18.10.80.1"), "Users can't change installation options", `${PW}\\Installer`, "EnableUserControl", "dword", 0),
  gp("at-installer-elevated", both("18.10.80.2", "18.10.80.2"), "Installers never run with elevated privileges for everyone", `${PW}\\Installer`, "AlwaysInstallElevated", "dword", 0, undefined, "high"),
  gp("at-installer-scripts", both("18.10.80.3", "18.10.80.3", 2), "Internet Explorer prompts for Windows Installer scripts", `${PW}\\Installer`, "SafeForScripting", "dword", 0, undefined, "low"),
  gp("at-mpr-notifications", both("18.10.81.1", "18.10.81.1"), "Network provider (MPR) notifications are off", `${CV_POL}\\System`, "EnableMPR", "dword", 0),
  gp("at-auto-restart-signon", both("18.10.81.2", "18.10.81.2"), "Windows doesn't sign in and lock automatically after a restart", `${CV_POL}\\System`, "DisableAutomaticRestartSignOn", "dword", 1),
  gp("at-ps-script-block-logging", both("18.10.86.1", "18.10.86.1"), "PowerShell script block logging is on", `${PW}\\PowerShell\\ScriptBlockLogging`, "EnableScriptBlockLogging", "dword", 1),
  gp("at-ps-transcription", both("18.10.86.2", "18.10.86.2", 2), "PowerShell transcription is on", `${PW}\\PowerShell\\Transcription`, "EnableTranscripting", "dword", 1, undefined, "low"),
  gp("at-winrm-client-basic", both("18.10.88.1.1", "18.10.88.1.1"), "The WinRM client doesn't use Basic authentication", `${WINRM}\\Client`, "AllowBasic", "dword", 0, undefined, "high"),
  gp("at-winrm-client-unencrypted", both("18.10.88.1.2", "18.10.88.1.2"), "The WinRM client doesn't send unencrypted traffic", `${WINRM}\\Client`, "AllowUnencryptedTraffic", "dword", 0, undefined, "high"),
  gp("at-winrm-client-digest", both("18.10.88.1.3", "18.10.88.1.3"), "The WinRM client doesn't use Digest authentication", `${WINRM}\\Client`, "AllowDigest", "dword", 0),
  gp("at-winrm-service-basic", both("18.10.88.2.1", "18.10.88.2.1"), "The WinRM service doesn't accept Basic authentication", `${WINRM}\\Service`, "AllowBasic", "dword", 0, undefined, "high"),
  gp("at-winrm-service-auto", both("18.10.88.2.2", "18.10.88.2.2", 2), "Remote management through WinRM is off", `${WINRM}\\Service`, "AllowAutoConfig", "dword", 0, undefined, "low"),
  gp("at-winrm-service-unencrypted", both("18.10.88.2.3", "18.10.88.2.3"), "The WinRM service doesn't accept unencrypted traffic", `${WINRM}\\Service`, "AllowUnencryptedTraffic", "dword", 0, undefined, "high"),
  gp("at-winrm-runas", both("18.10.88.2.4", "18.10.88.2.4"), "WinRM doesn't store RunAs credentials", `${WINRM}\\Service`, "DisableRunAs", "dword", 1),
  gp("at-winrs", both("18.10.89.1", "18.10.89.1", 2), "Remote Shell access is off", `${WINRM}\\Service\\WinRS`, "AllowRemoteShellAccess", "dword", 0, undefined, "low"),
  gp("at-sandbox-clipboard", win("18.10.90.1"), "Windows Sandbox can't share the clipboard", `${PW}\\Sandbox`, "AllowClipboardRedirection", "dword", 0, undefined, "low"),
  gp("at-sandbox-network", win("18.10.90.2"), "Windows Sandbox has no network", `${PW}\\Sandbox`, "AllowNetworking", "dword", 0, undefined, "low"),
  gp("at-exploit-protection-lock", both("18.10.92.2.1", "18.10.92.2.1"), "Users can't change exploit protection settings", `${P}\\Windows Defender Security Center\\App and Browser protection`, "DisallowExploitProtectionOverride", "dword", 1),
  // Windows Update: MyDM manages updates itself (windows.updates@1, windows.update_source@1), so
  // these are reported, not forced, to avoid two owners of the same keys.
  regCheck("at-wu-no-auto-reboot", both("18.10.93.1.1", "18.10.93.1.1"), "Windows Update may restart when users are signed in (scheduled installs aren't held back)", `${PW}\\WindowsUpdate\\AU`, "NoAutoRebootWithLoggedOnUsers", { op: "one_of", values: [0] }, "low"),
  regCheck("at-wu-automatic", both("18.10.93.2.1", "18.10.93.2.1"), "Automatic updates are on", `${PW}\\WindowsUpdate\\AU`, "NoAutoUpdate", eq(0)),
  regCheck("at-wu-pause", win("18.10.93.2.3"), "Users can't pause updates", `${PW}\\WindowsUpdate`, "SetDisablePauseUXAccess", eq(1), "low"),
  regCheck("at-wu-preview", both("18.10.93.4.1", "18.10.93.4.1"), "Preview builds are off", `${PW}\\WindowsUpdate`, "ManagePreviewBuildsPolicyValue", eq(1), "low"),
  regCheck("at-wu-quality-deferral", both("18.10.93.4.2", "18.10.93.4.2"), "Quality updates aren't deferred", `${PW}\\WindowsUpdate`, "DeferQualityUpdatesPeriodInDays", { op: "one_of", values: [0] }, "low"),
];

// --- 19 Administrative Templates (user): enforced for every user, no per-user check ----------

const UPOL = "Software\\Policies\\Microsoft\\Windows";
const UCV_POL = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies";
const userTemplates = [
  userGp("user-screensaver-on", both("19.1.3.1", "19.1.3.1"), "The screen saver is on", `${UPOL}\\Control Panel\\Desktop`, "ScreenSaveActive", "string", "1"),
  userGp("user-screensaver-password", both("19.1.3.2", "19.1.3.2"), "The screen saver asks for the password", `${UPOL}\\Control Panel\\Desktop`, "ScreenSaverIsSecure", "string", "1"),
  userGp("user-screensaver-timeout", both("19.1.3.3", "19.1.3.3"), "The screen saver starts after at most 15 minutes", `${UPOL}\\Control Panel\\Desktop`, "ScreenSaveTimeOut", "string", "900"),
  userGp("user-lock-toasts", both("19.5.1.1", "19.5.1.1"), "No toast notifications on the lock screen", `${UPOL}\\CurrentVersion\\PushNotifications`, "NoToastApplicationNotificationOnLockScreen", "dword", 1),
  userGp("user-zone-info", both("19.7.5.1", "19.7.5.1"), "Downloaded attachments keep their zone information", `${UCV_POL}\\Attachments`, "SaveZoneInformation", "dword", 2),
  userGp("user-attachment-av", both("19.7.5.2", "19.7.5.2"), "Antivirus programs are told when attachments open", `${UCV_POL}\\Attachments`, "ScanWithAntiVirus", "dword", 3),
  userGp("user-spotlight-third-party", win("19.7.8.2"), "Windows Spotlight doesn't suggest third-party content", `${UPOL}\\CloudContent`, "DisableThirdPartySuggestions", "dword", 1),
  userGp("user-tailored-experiences", win("19.7.8.3", 2), "Diagnostic data isn't used for tailored experiences", `${UPOL}\\CloudContent`, "DisableTailoredExperiencesWithDiagnosticData", "dword", 1),
  userGp("user-spotlight-off", win("19.7.8.4", 2), "Windows Spotlight is off", `${UPOL}\\CloudContent`, "DisableWindowsSpotlightFeatures", "dword", 1),
  userGp("user-spotlight-desktop", win("19.7.8.5"), "Spotlight collection on the desktop is off", `${UPOL}\\CloudContent`, "DisableSpotlightCollectionOnDesktop", "dword", 1),
  userGp("user-profile-sharing", both("19.7.26.1", "19.7.26.1"), "Users can't share files from inside their profile", `${UCV_POL}\\Explorer`, "NoInplaceSharing", "dword", 1),
  userGp("user-installer-elevated", both("19.7.44.1", "19.7.44.1"), "Installers never run elevated for this user", `${UPOL}\\Installer`, "AlwaysInstallElevated", "dword", 0),
];

const ALL = [...accountPolicies, ...userRights, ...securityOptions, ...services, ...firewall, ...auditing, ...adminTemplates, ...userTemplates];

const SETTING_IDS = { [GP]: "cis-admin-templates", [SP]: "cis-security" };

export function windowsTemplates() {
  const w = (level) =>
    assemble({
      id: `cis-windows11-l${level}`,
      name: `Windows 11 hardening (CIS Level ${level} aligned)`,
      intro:
        level === 1
          ? "Hardening for Windows 11 PCs following CIS Level 1: password and lockout policy, user rights, security options, firewall, advanced auditing, Defender attack surface reduction, Remote Desktop and many Administrative Template settings."
          : "Stricter Windows 11 hardening following CIS Level 2 (all of Level 1 plus it): also turns off Bluetooth, the Print Spooler, Remote Desktop, Remote Registry, WinRM, file sharing (Server service), IPv6, the camera and location. Expect features to stop working; use it on high-security PCs only.",
      platform: "windows",
      benchmark: { title: "CIS Microsoft Windows 11 Enterprise Benchmark", version: "v3.0.0", profile: `Level ${level} (L${level})` },
      target: "w",
      level,
      controls: ALL,
      settingIds: SETTING_IDS,
    });
  const s = (level) =>
    assemble({
      id: `cis-windows-server-l${level}`,
      name: `Windows Server hardening (CIS Level ${level} aligned, member server)`,
      intro:
        level === 1
          ? "Hardening for Windows Server 2022 and 2025 member servers (not domain controllers) following CIS Level 1: password and lockout policy, member-server user rights, security options, firewall, advanced auditing and the network, Defender and Remote Desktop templates."
          : "Stricter Windows Server member-server hardening following CIS Level 2 (all of Level 1 plus it), including IPv6 off, Remote Shell off and no stored network passwords. Check every server role first.",
      platform: "windows",
      benchmark: { title: "CIS Microsoft Windows Server 2022 Benchmark", version: "v3.0.0", profile: `Level ${level} - Member Server` },
      target: "s",
      level,
      controls: ALL,
      settingIds: SETTING_IDS,
    });
  return [w(1), w(2), s(1), s(2)];
}

/** Every Windows control, for the framework templates (schema/templates/frameworks). */
export { ALL as windowsControls };
