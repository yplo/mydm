// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { BreakGlassWarning } from "./breakGlass";
import { DashboardPage } from "./dashboard";
import { FailedCommandsPage } from "./failedCommands";
import { WaitingDevicesPage } from "./waitingDevices";
import { DeviceNamingPage } from "./deviceNaming";
import { CredentialRequestsPage } from "./credentialRequests";
import { UpgradeBanner } from "./upgradeWizard";
import { CertHealthBanner } from "./certAuthorities";
import { RansomwarePage, RansomwareWarning } from "./ransomware";
import { PortsPage } from "./ports";
import { UsbPage } from "./usbDevices";
import { ImpersonationBanner } from "./impersonate";
import { SessionTimeout } from "./sessionTimeout";
import { StrictMode, useEffect, useRef, useState } from "react";
import { SaveDock } from "./saveBar";
import { createRoot } from "react-dom/client";
import { api, getToken, setToken, shareSession, signOut } from "./api";
import { forgetPicks } from "./selection";
import { AboutPage } from "./about";
import { ApiDocsPage } from "./apiDocsView";
import { Audit, can, MyFactors, type Me } from "./access";
import { Braces, Info, KeyRound, LogOut, Menu, MonitorSmartphone, SquareTerminal, X } from "lucide-react";
import { loadBranding, productName, useBranding } from "./branding";
import { fillRegionFromBrowser } from "./region";
import { SettingsPage } from "./settings";
import { SecurityToolsPage } from "./security";
import { EndUserDetail, EndUsers } from "./endUsers";
import { UserGroups } from "./userGroups";
import { UserSyncPage } from "./userSync";
import { CompliancePage } from "./compliance";
import { AdminRights } from "./adminAccess";
import { RemovalRequestsPage } from "./removalRequests";
import { ScriptDetail, ScriptsPage, type ScriptPerms } from "./scripts";
import { NetBoot } from "./netboot";
import { Locations } from "./location";
import { NAV, navPath, pageInfo, pageKey, visibleNav, setLinkPermissions } from "./navTree";
import { settingsRedirect } from "./settingsTree";
import { NavTree, PartStrip } from "./sidebar";
import { SignIn } from "./signin";
import { CliSignInPage, CommandLines, keepForSignIn, takeAfterSignIn } from "./cliSignIn";
import { FirstRunWizard, wizardInfo, type WizardInfo } from "./wizard";
import { AdminTemplates } from "./admx";
import { AppPage, AppsPage, AppUpdateRedirect, appsRedirect } from "./apps";
import { DriverUpdates } from "./drivers";
import { DriverPackages } from "./driverPackages";
import { FirmwareUpdates } from "./firmwareUpdates";
import { PolicyCompare } from "./policyCompare";
import { DeviceDetail, Devices, Enrollment, Groups, Policies, PolicyEditor } from "./pages";
import { ProcessButton } from "./processView";
import { applySavedTheme, LanguageSwitch, Note, PageHeader, ThemeSwitch } from "./ui";
import { LoadingIndicator, ServerStatusOverlay } from "./systemStatus";
import { useNarrowLayout } from "./narrow";
import "./style.css";

import { applyAccountChoice, setServerDefault, t } from "./i18n";
import { routeOf } from "./place";
applySavedTheme();
// Branding for the header and sign-in page, and the server-wide default language (setting
// locale.default, public through /auth/branding): used when the browser's language isn't one the
// console has. A server without the endpoint keeps the defaults and English.
loadBranding().then((b) => {
  const tag = b["locale.default"];
  setServerDefault(typeof tag === "string" ? tag : null);
});

// The OIDC callback ends at #/auth/<session token>. Take the token and drop it from the address bar
// and history at once (fragments are never sent to a server).
{
  const m = window.location.hash.match(/^#\/auth\/(mdmses_[A-Za-z0-9_-]+)$/);
  if (m) {
    setToken(m[1]);
    history.replaceState(null, "", window.location.pathname + `#/${takeAfterSignIn() ?? "dashboard"}`);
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
  const read = () => routeOf(window.location.hash) || "dashboard";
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
  let [route, go] = useRoute(); // eslint-disable-line prefer-const
  const [me, setMe] = useState<Me | null>(null);
  const branding = useBranding();
  // First-run setup: a new server waits for its wizard before anyone can sign in (undefined: asking).
  const [wizard, setWizard] = useState<WizardInfo | null | undefined>(signed ? null : undefined);
  const [newOwner, setNewOwner] = useState("");
  useEffect(() => {
    if (!signed) void wizardInfo().then(setWizard);
  }, [signed]);
  useEffect(() => {
    if (!signed) keepForSignIn(route);
  }, [signed, route]);
  // Narrow screens: the navigation is a drawer opened from the top bar.
  const [menu, setMenu] = useState(false);
  const menuButton = useRef<HTMLButtonElement>(null);
  const content = useRef<HTMLElement>(null);
  useNarrowLayout(content, `${signed} ${route}`);
  useEffect(() => {
    if (!menu) return;
    const esc = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return; // i18n-ignore
      setMenu(false);
      menuButton.current?.focus();
    };
    document.body.classList.add("menu-open");
    window.addEventListener("keydown", esc);
    return () => {
      document.body.classList.remove("menu-open");
      window.removeEventListener("keydown", esc);
    };
  }, [menu]);
  useEffect(() => {
    if (signed)
      api
        .get<Me>("/me")
        .then((m) => {
          if (!applyAccountChoice(m.preferences?.locale)) setMe(m);
          // The organization's region, from the first admin's browser while it is still empty.
          if (can(m, "setting.edit"))
            loadBranding().then((b) => {
              if (b["locale.region"] === "") void fillRegionFromBrowser().then((r) => {
                if (r) void loadBranding();
              });
            });
        })
        .catch(() => setSigned(false));
  }, [signed]);
  if (!signed || !getToken()) {
    forgetPicks();
    if (wizard === undefined) return null;
    if (wizard)
      return (
        <FirstRunWizard
          info={wizard}
          onDone={(u) => {
            setNewOwner(u);
            setWizard(null);
          }}
        />
      );
    return <SignIn username={newOwner} onDone={() => setSigned(true)} />;
  }
  // Pages that moved under Apps keep their old addresses working.
  const moved = appsRedirect(route) ?? settingsRedirect(route);
  if (moved) {
    history.replaceState(null, "", `#/${moved}`);
    route = moved;
  }
  // Links on every page go only where this account may go (navTree.ts `mayOpen`).
  setLinkPermissions(me?.permissions ?? null);
  // `devices?compliance=…`: the query is the page's own (deviceFilters.ts), not part of its name.
  const [page, arg] = route.split("?")[0].split("/");
  let body;
  switch (page) {
    case "account":
      // Every local account, whatever its role: its own sign-in steps (also for one that skipped them).
      body = (
        <>
          <PageHeader icon={KeyRound} title={t("Your account")} subtitle={t("Your own sign-in steps: authenticator app, security key, hardware token and recovery codes.")} />
          {me?.impersonating ? <Note>{t("Return to your own account to see and change your sign-in steps.")}</Note> : <MyFactors />}
          {!me?.impersonating && <CommandLines />}
        </>
      );
      break;
    case "command-line":
      // `mydmctl login --sso` opens this address with its code.
      body = (
        <>
          <PageHeader icon={SquareTerminal} title={t("Sign in the command line")} subtitle={t("mydmctl on a computer asks to be signed in with your account.")} />
          {me && <CliSignInPage code={arg} own={!me.impersonating} go={go} />}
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
    case "api-docs":
      body = (
        <>
          <PageHeader icon={Braces} title={t("API documentation")} subtitle={t("The admin API for scripts and integrations: what each call takes and answers.")} />
          <ApiDocsPage operation={arg} />
        </>
      );
      break;
    case "device":
      body = <DeviceDetail id={arg} tab={route.split("/")[2]} canWipe={can(me, "device.wipe")} canAssign={can(me, "user.manage")} canSeeUsers={can(me, "user.view")} canResetFactors={can(me, "end_user.factors.manage")} canResetPasswords={can(me, "device.password_reset")} scriptPerms={scriptPerms(me)} canSeeSync={can(me, "user_sync.view")} canManageSync={can(me, "user_sync.manage")} canManageBoot={can(me, "boot.manage")} canLocate={can(me, "device.locate")} canLostMode={can(me, "device.lost_mode")} canSetup={can(me, "device.setup")} canReconnect={can(me, "device.reconnect")} canRename={can(me, "device.command")} canSeeRansomware={can(me, "ransomware.view")} canManageRansomware={can(me, "ransomware.manage")} canSeeUsb={can(me, "usb.view")} canManageUsb={can(me, "usb.manage")} canCleanDrivers={can(me, "app.update.approve")} go={go} />;
      break;
    case "user-sync":
      body = <UserSyncPage query={route.split("?")[1]} canManage={can(me, "user_sync.manage")} canManageApps={can(me, "user_sync.manage_apps")} />;
      break;
    case "end-users":
      body = <EndUsers go={go} canImportTokens={can(me, "end_user.tokens.import")} canManageTokens={can(me, "end_user.factors.manage")} />;
      break;
    case "end-user":
      body = <EndUserDetail id={arg} go={go} canManage={can(me, "user.manage")} canResetFactors={can(me, "end_user.factors.manage")} canSeeSso={can(me, "sso.apps.view")} canEndSso={can(me, "sso.sessions.manage")} canSeeSync={can(me, "user_sync.view")} canManageSync={can(me, "user_sync.manage")} />;
      break;
    case "user-groups":
      body = <UserGroups id={arg} go={go} canManage={can(me, "user.manage")} canSeePolicies={can(me, "group.view")} />;
      break;
    case "groups":
      body = <Groups id={arg} go={go} />;
      break;
    case "policies":
      body = <Policies go={go} />;
      break;
    case "policy-merge":
      body = <PolicyCompare args={route.split("/").slice(1)} go={go} />;
      break;
    case "policy":
      body = <PolicyEditor id={arg} canPublish={can(me, "policy.publish")} canApprove={can(me, "app.update.approve")} canElevate={can(me, "policy.app_elevation")} />;
      break;
    case "templates":
      body = <AdminTemplates />;
      break;
    case "admin-rights":
      body = <AdminRights go={go} />;
      break;
    case "removal-requests":
      body = <RemovalRequestsPage go={go} canDecide={can(me, "device.wipe")} />;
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
      body = <NetBoot part={arg} canManage={can(me, "boot.manage")} />;
      break;
    case "locations":
      body = <Locations canManage={can(me, "location.manage")} />;
      break;
    case "apps":
      body = <AppsPage args={route.split("/").slice(1)} go={go} can={(p) => can(me, p)} />;
      break;
    case "app":
      body = <AppPage id={arg} go={go} can={(p) => can(me, p)} />;
      break;
    case "app-update":
      body = <AppUpdateRedirect id={arg} />;
      break;
    case "drivers":
      body = arg === "linux" || arg === "freebsd" ? <><DriverPackages platform={arg} />{arg === "linux" && <FirmwareUpdates />}</> : <DriverUpdates />;
      break;
    case "compliance":
      body = <CompliancePage part={arg} args={route.split("?")[0].split("/").slice(2)} query={route.split("?")[1]} go={go} can={(p) => can(me, p)} />;
      break;
    case "usb":
      body = <UsbPage canManage={can(me, "usb.manage")} />;
      break;
    case "ports":
      body = <PortsPage perms={{ review: can(me, "policy.edit"), publish: can(me, "policy.edit") && can(me, "policy.publish"), assign: can(me, "group.assign") && can(me, "group.view"), close: can(me, "setting.edit") }} />;
      break;
    case "ransomware":
      body = <RansomwarePage canManage={can(me, "ransomware.manage")} />;
      break;
    case "security-tools":
      body = <SecurityToolsPage go={go} />;
      break;
    case "audit":
      body = <Audit only={route.split("/").slice(1)} />;
      break;
    case "dashboard":
      body = <DashboardPage canView={can(me, "device.view")} go={go} />;
      break;
    case "waiting-devices":
      body = <WaitingDevicesPage canAdd={can(me, "enrollment.create")} canAssign={can(me, "user.manage")} />;
      break;
    case "naming":
      body = <DeviceNamingPage canEdit={can(me, "group.edit") && can(me, "device.command")} go={go} />;
      break;
    case "failed-commands":
      body = <FailedCommandsPage />;
      break;
    case "credential-requests":
      body = <CredentialRequestsPage />;
      break;
    case "settings":
      body = <SettingsPage section={arg} fix={route.split("?")[0].split("/")[2]} go={go} can={(p) => can(me, p)} ready={!!me} />;
      break;
    default:
      body = <Devices go={go} route={route} />;
  }
  const nav = visibleNav(NAV, (p) => can(me, p));
  const path = page === "about" || page === "account" || page === "command-line" ? [] : navPath(nav, route);
  // A page the menu hides for want of permissions still has its title and its process diagram.
  const info = pageInfo(path.length ? path : navPath(NAV, route));
  // Detail pages (one device, one policy) carry their own title.
  const header = page !== "device" && page !== "policy" && page !== "app-update" && page !== "app" && page !== "end-user" && page !== "account" && page !== "command-line" && page !== "about" && page !== "api-docs";
  const who = me?.impersonating ? me.impersonating.username : me ? (me.actor.startsWith("user:") ? me.actor.slice(5) : me.actor.split(":")[0]) : "";
  return (
    <div className="shell">
      <header className="topbar">
        <button ref={menuButton} className="icon-only" aria-label={menu ? t("Close menu") : t("Open menu")} aria-expanded={menu} aria-controls="main-nav" onClick={() => setMenu(!menu)}>
          {menu ? <X aria-hidden="true" /> : <Menu aria-hidden="true" />}
        </button>
        <a className="topbar-brand" href="#/dashboard">
          {productName(branding)}
        </a>
      </header>
      {menu && <div className="nav-backdrop" onClick={() => setMenu(false)} />}
      <nav
        id="main-nav"
        className={menu ? "main-nav open" : "main-nav"}
        onClick={(e) => {
          if ((e.target as Element).closest("a")) setMenu(false);
        }}
      >
        <a className="brand" href="#/dashboard">
          <span className="brand-mark" aria-hidden="true">
            <MonitorSmartphone size={18} />
          </span>
          {productName(branding)}
        </a>
        <NavTree nodes={nav} path={path} />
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
                <span className="who-role">{me.role_name ?? me.role.replace(/_/g, " ")}</span>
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
              signOut();
              setSigned(false);
            }}
          >
            <LogOut size={18} aria-hidden="true" />
            {t("Sign out")}
          </a>
        </div>
      </nav>
      <main key={pageKey(route)} ref={content}>
        {me?.impersonating && <ImpersonationBanner as={me.impersonating} role={me.role_name ?? me.role.replace(/_/g, " ")} />}
        {me?.session && <SessionTimeout session={me.session} hard={!me.impersonating} />}
        {can(me, "user.break_glass") && <BreakGlassWarning route={route} />}
        {can(me, "setting.edit") && <UpgradeBanner route={route} />}
        {can(me, "key.view") && <CertHealthBanner route={route} />}
        {can(me, "ransomware.view") && <RansomwareWarning route={route} />}
        {header && info && <PageHeader icon={info.icon} title={info.title} subtitle={info.subtitle} trail={info.trail} help={<ProcessButton key={page} route={route} me={me} />} />}
        {header && <PartStrip path={path} />}
        {body}
        <SaveDock />
      </main>
    </div>
  );
}

// A link opened in a new tab starts with no session: take the one of another open console tab
// before deciding whether to show the sign-in page.
void shareSession().then(() =>
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <App />
      <LoadingIndicator />
      <ServerStatusOverlay />
    </StrictMode>,
  ),
);
