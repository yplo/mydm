// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, getToken, setToken } from "./api";
import { WebAppsPage } from "./webApps";
import { AboutPage } from "./about";
import { Access, Audit, can, MyFactors, Sso, Users, type Me } from "./access";
import { Boxes, CloudCog, Globe, Info, MapPin, ClipboardCheck, Contact, FileSliders, KeyRound, LayoutTemplate, LogOut, MonitorSmartphone, Network, Package, PackageSearch, QrCode, RefreshCw, ScrollText, Settings as SettingsIcon, CloudDownload, ShieldCheck, ShieldBan, SquareTerminal, UserCog, Users as UsersIcon, Cpu, type LucideIcon } from "lucide-react";
import { loadBranding, productName, useBranding } from "./branding";
import { SettingsPage } from "./settings";
import { UpdatesPage } from "./updatesPage";
import { SecurityToolsPage } from "./security";
import { EndUserDetail, EndUsers } from "./endUsers";
import { UserSyncPage } from "./userSync";
import { CompliancePage } from "./compliance";
import { AdminRights } from "./adminAccess";
import { ScriptDetail, ScriptsPage, type ScriptPerms } from "./scripts";
import { AppControlPage } from "./appControl";
import { NetBoot } from "./netboot";
import { Sites } from "./sites";
import { SignIn } from "./signin";
import { AdminTemplates } from "./admx";
import { AppUpdateDetail, AppUpdates } from "./appUpdates";
import { PackageBrowser } from "./packageBrowser";
import { DriverUpdates } from "./drivers";
import { PolicyCompare } from "./policyCompare";
import { Apps, DeviceDetail, Devices, Enrollment, Groups, Keys, Policies, PolicyEditor } from "./pages";
import { applySavedTheme, LanguageSwitch, PageHeader, ThemeSwitch } from "./ui";
import { ServerStatusOverlay } from "./systemStatus";
import "./style.css";

import { applyAccountChoice, setServerDefault, t } from "./i18n";
applySavedTheme();
// Branding for the header and sign-in page, and the server-wide default language (setting
// locale.default, public through /auth/branding): used when the browser's language isn't one the
// console has. A server without the endpoint keeps the defaults and English.
loadBranding().then((b) => {
  const tag = b["locale.default"];
  setServerDefault(typeof tag === "string" ? tag : null);
});

interface PageInfo {
  label: string;
  icon: LucideIcon;
  perm: string;
  subtitle: string;
}

// Navigation, in groups. Each page: label, icon, permission needed to see it, one line under its title.
const NAV: [string, [string, PageInfo][]][] = [
  [
    t("Fleet"),
    [
      ["devices", { label: t("Devices"), icon: MonitorSmartphone, perm: "device.view", subtitle: t("Every enrolled phone, tablet and computer, their state and the commands sent to them.") }],
      ["end-users", { label: t("Device users"), icon: Contact, perm: "user.view", subtitle: t("The people who use your devices. Devices enroll without a user; create users here or import them, then assign their devices.") }],
      ["user-sync", { label: t("Settings sync"), icon: CloudCog, perm: "user_sync.view", subtitle: t("People's settings synced end-to-end encrypted between their devices: storage, limits, linked accounts and the apps whose settings can sync.") }],
      ["groups", { label: t("Groups"), icon: Boxes, perm: "group.view", subtitle: t("Devices are managed in groups. Each group gets a signed set of policies.") }],
      ["compliance", { label: t("Compliance"), icon: ClipboardCheck, perm: "device.view", subtitle: t("Compliance profiles (CIS, PCI DSS, NIST and other benchmarks): how many devices pass, the rules failing most, and benchmark import.") }],
      ["security-tools", { label: t("Security tools"), icon: ShieldCheck, perm: "device.view", subtitle: t("Anti-malware, EDR, SIEM, vulnerability and network access agents on your devices, and how fresh their signatures are.") }],
      ["admin-rights", { label: t("Admin rights"), icon: UserCog, perm: "device.view", subtitle: t("Users' requests for temporary local administrator rights on Windows and Linux: approve, deny or end them early.") }],
      ["scripts", { label: t("Scripts"), icon: SquareTerminal, perm: "script.view", subtitle: t("Scripts and commands for Windows, Linux and FreeBSD: a library with approval, runs on demand or through policies, and what each run printed.") }],
      ["enroll", { label: t("Enrollment"), icon: QrCode, perm: "enrollment.create", subtitle: t("Add Android devices with a QR code, Windows and Linux with one command.") }],
      ["netboot", { label: t("Network boot"), icon: Network, perm: "boot.view", subtitle: t("Install Windows and Linux from the network, approve new machines and reinstall known ones.") }],
      ["sites", { label: t("Sites"), icon: MapPin, perm: "site.view", subtitle: t("Branch sites and their edges: content caches on the branch network that devices download from first.") }],
    ],
  ],
  [
    t("Configuration"),
    [
      ["policies", { label: t("Policies"), icon: FileSliders, perm: "policy.view", subtitle: t("Settings for devices, published as signed versions.") }],
      ["templates", { label: t("Admin Templates"), icon: LayoutTemplate, perm: "policy.view", subtitle: t("Windows Administrative Templates (ADMX): import them, then set any of their policies in a policy.") }],
      ["apps", { label: t("Apps"), icon: Package, perm: "app.view", subtitle: t("Apps on your devices, the app catalog and the MyDM agent packages.") }],
      ["web-apps", { label: t("Web apps"), icon: Globe, perm: "app.view", subtitle: t("Web sites that devices install as apps, with their own name, icon and window.") }],
      ["app-updates", { label: t("App updates"), icon: RefreshCw, perm: "app.view", subtitle: t("New versions from Chocolatey, NuGet, winget, apt and yum/dnf repositories and F-Droid, held in quarantine, then approved and rolled out per group.") }],
      ["drivers", { label: t("Driver updates"), icon: Cpu, perm: "app.view", subtitle: t("Driver updates for the hardware your Windows devices report, from the Microsoft Update Catalog. Approved drivers are kept by the MDM; devices never contact Microsoft for them.") }],
      ["app-control", { label: t("App control"), icon: ShieldBan, perm: "app_control.view", subtitle: t("Allow and block lists for Windows, Linux and Android: train on devices, approve what they run, then enforce. Users' requests for blocked apps land here too.") }],
      ["packages", { label: t("Package browser"), icon: PackageSearch, perm: "app.view", subtitle: t("Browse what Chocolatey, NuGet, winget, apt and yum/dnf repositories, F-Droid and Google Play offer and the Windows Update products, and pick the apps you allow.") }],
    ],
  ],
  [
    t("Security"),
    [
      ["keys", { label: t("Signing keys"), icon: KeyRound, perm: "key.view", subtitle: t("The keys that sign policies and commands, and the key manifest devices trust.") }],
      ["access", { label: t("Access"), icon: UsersIcon, perm: "token.manage", subtitle: t("Who can use this console: accounts, sign-in steps, API tokens and single sign-on.") }],
      ["audit", { label: t("Audit log"), icon: ScrollText, perm: "audit.view", subtitle: t("Every change, who made it and when, in a hash chain that shows tampering.") }],
    ],
  ],
  [
    t("System"),
    [
      ["updates", { label: t("Updates"), icon: CloudDownload, perm: "app.view", subtitle: t("Update this server and the Windows and Linux agents: automatically on a schedule, or now from here.") }],
      ["settings", { label: t("Settings"), icon: SettingsIcon, perm: "setting.view", subtitle: t("Server-wide settings: console sign-in, credential vault, signing, enrollment, branding, helpdesk, language, internet access and app update defaults.") }],
    ],
  ],
];

const PAGES: Record<string, PageInfo> = Object.fromEntries(NAV.flatMap(([, items]) => items));

// The OIDC callback ends at #/auth/<session token>. Take the token and drop it from the address bar
// and history at once (fragments are never sent to a server).
{
  const m = window.location.hash.match(/^#\/auth\/(mdmses_[A-Za-z0-9_-]+)$/);
  if (m) {
    setToken(m[1]);
    history.replaceState(null, "", window.location.pathname + "#/devices");
  }
}

function scriptPerms(me: Me | null): ScriptPerms {
  return {
    view: can(me, "script.view"),
    edit: can(me, "script.edit"),
    run: can(me, "script.run"),
    adhoc: can(me, "script.run_adhoc"),
    approve: can(me, "script.approve"),
    output: can(me, "script.view_output"),
  };
}

function useRoute(): [string, (r: string) => void] {
  const read = () => window.location.hash.replace(/^#\/?/, "") || "devices";
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const on = () => setRoute(read());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return [route, (r) => (window.location.hash = `/${r}`)];
}

function App() {
  const [signed, setSigned] = useState(!!getToken());
  const [route, go] = useRoute();
  const [me, setMe] = useState<Me | null>(null);
  const branding = useBranding();
  useEffect(() => {
    if (signed)
      api
        .get<Me>("/me")
        .then((m) => {
          if (!applyAccountChoice(m.preferences?.locale)) setMe(m);
        })
        .catch(() => setSigned(false));
  }, [signed]);
  if (!signed || !getToken()) return <SignIn onDone={() => setSigned(true)} />;
  const [page, arg] = route.split("/");
  let body;
  switch (page) {
    case "account":
      // Every local account, whatever its role: its own sign-in steps (also for one that skipped them).
      body = (
        <>
          <PageHeader icon={KeyRound} title={t("Your account")} subtitle={t("Your own sign-in steps: authenticator app, security key, hardware token and recovery codes.")} />
          <MyFactors />
        </>
      );
      break;
    case "about":
      body = (
        <>
          <PageHeader icon={Info} title={t("About")} subtitle={t("Version, copyright, license and where MyDM comes from.")} />
          <AboutPage />
        </>
      );
      break;
    case "device":
      body = <DeviceDetail id={arg} tab={route.split("/")[2]} canAssign={can(me, "user.manage")} canSeeUsers={can(me, "user.view")} canResetFactors={can(me, "end_user.factors.manage")} scriptPerms={scriptPerms(me)} canSeeSync={can(me, "user_sync.view")} canManageSync={can(me, "user_sync.manage")} go={go} />;
      break;
    case "user-sync":
      body = <UserSyncPage go={go} canManage={can(me, "user_sync.manage")} canManageApps={can(me, "user_sync.manage_apps")} />;
      break;
    case "end-users":
      body = <EndUsers go={go} canImportTokens={can(me, "end_user.tokens.import")} canManageTokens={can(me, "end_user.factors.manage")} />;
      break;
    case "end-user":
      body = <EndUserDetail id={arg} go={go} canManage={can(me, "user.manage")} canResetFactors={can(me, "end_user.factors.manage")} canSeeSync={can(me, "user_sync.view")} canManageSync={can(me, "user_sync.manage")} />;
      break;
    case "groups":
      body = <Groups />;
      break;
    case "policies":
      body = <Policies go={go} />;
      break;
    case "policy-merge":
      body = <PolicyCompare args={route.split("/").slice(1)} go={go} />;
      break;
    case "policy":
      body = <PolicyEditor id={arg} canPublish={can(me, "policy.publish")} />;
      break;
    case "templates":
      body = <AdminTemplates />;
      break;
    case "admin-rights":
      body = <AdminRights go={go} />;
      break;
    case "scripts":
      body = <ScriptsPage go={go} perms={scriptPerms(me)} />;
      break;
    case "script":
      body = <ScriptDetail id={arg} go={go} perms={scriptPerms(me)} />;
      break;
    case "enroll":
      body = <Enrollment />;
      break;
    case "netboot":
      body = <NetBoot />;
      break;
    case "sites":
      body = <Sites canManage={can(me, "site.manage")} />;
      break;
    case "apps":
      body = <Apps go={go} />;
      break;
    case "web-apps":
      body = <WebAppsPage />;
      break;
    case "app-updates":
      body = <AppUpdates go={go} />;
      break;
    case "app-update":
      body = <AppUpdateDetail id={arg} />;
      break;
    case "drivers":
      body = <DriverUpdates />;
      break;
    case "app-control":
      body = <AppControlPage go={go} args={route.split("/").slice(1)} />;
      break;
    case "packages":
      body = <PackageBrowser go={go} />;
      break;
    case "compliance":
      body = <CompliancePage go={go} />;
      break;
    case "security-tools":
      body = <SecurityToolsPage go={go} />;
      break;
    case "keys":
      body = <Keys />;
      break;
    case "access":
      body = (
        <>
          <MyFactors />
          <Users />
          <Access />
          <Sso />
        </>
      );
      break;
    case "audit":
      body = <Audit />;
      break;
    case "settings":
      body = <SettingsPage />;
      break;
    case "updates":
      body = <UpdatesPage />;
      break;
    default:
      body = <Devices go={go} />;
  }
  const active = page === "about" ? "" : page === "device" ? "devices" : page === "end-user" ? "end-users" : page === "policy" || page === "policy-merge" ? "policies" : page === "app-update" ? "app-updates" : page === "script" ? "scripts" : PAGES[page] ? page : "devices";
  const info = PAGES[active];
  // Detail pages (one device, one policy) carry their own title.
  const header = page !== "device" && page !== "policy" && page !== "app-update" && page !== "end-user" && page !== "account" && page !== "about";
  const who = me ? (me.actor.startsWith("user:") ? me.actor.slice(5) : me.actor.split(":")[0]) : "";
  return (
    <div className="shell">
      <nav>
        <a className="brand" href="#/devices">
          <span className="brand-mark" aria-hidden="true">
            <MonitorSmartphone size={18} />
          </span>
          {productName(branding)}
        </a>
        {NAV.map(([group, items]) => {
          const shown = items.filter(([, p]) => can(me, p.perm));
          if (shown.length === 0) return null;
          return (
            <div key={group} className="nav-group">
              <div className="nav-title">{group}</div>
              {shown.map(([r, p]) => (
                <a key={r} href={`#/${r}`} className={active === r ? "active" : ""} aria-current={active === r ? "page" : undefined}>
                  <p.icon size={18} aria-hidden="true" />
                  {p.label}
                </a>
              ))}
            </div>
          );
        })}
        <div className="nav-foot">
          <ThemeSwitch />
          <LanguageSwitch onSave={(locale) => api.put("/me/preferences", { locale })} />
          {me && (
            <a className="who" href="#/account" title={`${me.actor}: your sign-in steps`}>
              <span className="avatar" aria-hidden="true">
                {who.slice(0, 1).toUpperCase()}
              </span>
              <span>
                <span className="who-name">{who}</span>
                <span className="who-role">{me.role.replace(/_/g, " ")}</span>
              </span>
            </a>
          )}
          <a href="#/about" className={page === "about" ? "signout active" : "signout"} aria-current={page === "about" ? "page" : undefined}>
            <Info size={18} aria-hidden="true" />
            {t("About")}
          </a>
          <a
            href="#/"
            className="signout"
            onClick={() => {
              api.post("/auth/logout").catch(() => undefined);
              setToken(null);
              setSigned(false);
            }}
          >
            <LogOut size={18} aria-hidden="true" />
            {t("Sign out")}
          </a>
        </div>
      </nav>
      <main key={route}>
        {header && info && <PageHeader icon={info.icon} title={info.label} subtitle={info.subtitle} />}
        {body}
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
    <ServerStatusOverlay />
  </StrictMode>,
);
