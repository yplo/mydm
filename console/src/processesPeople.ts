// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The process diagrams of the People and Policies pages and of console accounts (mdm-api policy.rs,
// policy_drafts.rs, end_users.rs, user_groups.rs, signin_factors.rs, admin_access.rs, user_sync.rs,
// accounts.rs, roles.rs, tokens.rs, impersonate.rs, break_glass.rs).
import { t } from "./i18n";
import type { Process } from "./processes";

export const POLICIES: Process = {
  id: "policies",
  title: t("How a policy reaches devices"),
  intro: t("Writing, publishing and assigning a policy are three permissions, so one person can prepare what another puts into effect."),
  routes: ["policies", "policy-merge", "templates", "groups", "settings/company-admin"],
  stages: [
    {
      title: t("Write it"),
      steps: [
        { id: "create", label: t("Create a policy"), detail: t("Start empty or from a template."), who: { calls: ["POST /policies"], perms: ["policy.edit"] }, route: "policies" },
        { id: "draft", label: t("Save a draft"), detail: t("Change settings without any effect on devices."), who: { calls: ["PUT /policies/{id}/draft"], perms: ["policy.edit"] }, route: "policies" },
        { id: "admx", label: t("Import Admin Templates"), detail: t("Bring in ADMX files to use their Windows policies."), who: { calls: ["PUT /admx/{file}"], perms: ["policy.edit"] }, route: "templates" },
      ],
    },
    {
      title: t("Put it into effect"),
      steps: [
        { id: "publish", label: t("Publish a version"), detail: t("The settings are checked and signed. A published version never changes."), who: { calls: ["POST /policies/{id}/versions", "POST /policies/{id}/draft/publish"], perms: ["policy.publish"] }, route: "policies" },
        { id: "group", label: t("Create a device group"), detail: t("Every device belongs to a group, and the group brings the policies."), who: { calls: ["POST /device-groups"], perms: ["group.edit"] }, route: "groups" },
        { id: "assign", label: t("Assign a version to a group"), detail: t("Also how to move a group to a newer version, or back to an older one."), who: { calls: ["PUT /device-groups/{id}/policies"], perms: ["group.assign"] }, route: "groups" },
      ],
    },
    {
      title: t("On the device"),
      steps: [
        { id: "merge", label: t("Combine all policies"), detail: t("The device combines the policies of its group and its person. Priority decides where they differ."), who: "device" },
        { id: "apply", label: t("Apply and report"), detail: t("Each setting is applied, and the device reports whether it worked."), who: "device" },
        { id: "check", label: t("See the result"), detail: t("A device's Effective policy shows which policy each setting comes from."), who: { calls: ["GET /devices/{id}/effective-policy"], perms: ["device.view"] }, route: "devices" },
      ],
    },
  ],
  arrows: [
    ["create", "draft"],
    ["admx", "draft"],
    ["draft", "publish"],
    ["publish", "assign"],
    ["group", "assign"],
    ["assign", "merge"],
    ["merge", "apply"],
    ["apply", "check"],
  ],
};

export const PEOPLE: Process = {
  id: "people",
  title: t("How people, their devices and policies fit together"),
  intro: t("Device users are the people who use the devices. They are not console accounts."),
  routes: ["end-users", "user-groups", "settings/people", "settings/user_signin", "settings/user_groups"],
  stages: [
    {
      title: t("Add people"),
      steps: [
        { id: "add", label: t("Add or import people"), detail: t("One by one, or many from a CSV file."), who: { calls: ["POST /end-users", "POST /end-users/import"], perms: ["user.manage"] }, route: "end-users" },
        { id: "device", label: t("Assign the device to a person"), detail: t("Optional: choose who uses the device."), who: { calls: ["PATCH /devices/{id}"], perms: ["device.command"], also: ["user.manage"] }, route: "devices" },
      ],
    },
    {
      title: t("Group them"),
      steps: [
        { id: "group", label: t("Create a user group"), detail: t("Not for an account limited to some device groups, because people can have devices in any group."), who: { calls: ["POST /user-groups"], perms: ["user.manage"], everyGroup: true }, route: "user-groups" },
        { id: "members", label: t("Choose the members"), detail: t("Pick people by hand, or name groups of your identity provider. If the group has policies, this also needs the right to assign them."), who: { calls: ["PUT /user-groups/{id}/members", "PUT /user-groups/{id}/mappings"], perms: ["user.manage"], everyGroup: true }, route: "user-groups" },
        { id: "attach", label: t("Attach policies"), detail: t("The policies follow the members to all their devices."), who: { calls: ["PUT /user-groups/{id}/policies"], perms: ["group.assign"], everyGroup: true }, route: "user-groups" },
        { id: "apply", label: t("Apply the person's policies"), detail: t("The device adds them to the policies of its own group."), who: "device" },
      ],
    },
    {
      title: t("Help with signing in"),
      steps: [
        { id: "password", label: t("Set a password"), detail: t("Set or generate the password a person signs in to devices with."), who: { calls: ["POST /end-users/{id}/password"], perms: ["user.manage"] }, route: "end-users" },
        { id: "token", label: t("Import hardware tokens"), detail: t("Load the list of tokens you bought."), who: { calls: ["POST /signin-tokens/import"], perms: ["end_user.tokens.import"] }, route: "end-users" },
        { id: "give", label: t("Give a token to a person"), detail: t("Assign a token by its serial number."), who: { calls: ["POST /signin-tokens/{id}/assign"], perms: ["end_user.factors.manage"] }, route: "end-users" },
        { id: "reset", label: t("Reset the second step"), detail: t("For a lost phone or token. You confirm it with your own second step and give a reason."), who: { calls: ["POST /end-users/{id}/signin-factors/reset"], perms: ["end_user.factors.manage"] }, route: "end-users" },
      ],
    },
  ],
  arrows: [
    ["add", "device"],
    ["add", "members"],
    ["group", "members"],
    ["members", "attach"],
    ["attach", "apply"],
    ["device", "apply"],
    ["add", "password"],
    ["token", "give"],
    ["give", "reset", t("Lost")],
  ],
};

export const ADMIN_RIGHTS: Process = {
  id: "admin-rights",
  title: t("How someone gets admin rights for a while"),
  intro: t("People work without administrator rights and ask for them when they need them. The rights end by themselves."),
  routes: ["admin-rights", "settings/admin_access"],
  stages: [
    {
      title: t("Ask"),
      steps: [
        { id: "ask", label: t("Ask for admin rights"), detail: t("The person asks on the device, with a reason and for how long."), who: "user" },
        { id: "auto", label: t("Approved by policy"), detail: t("The policy can approve some people or requests without an admin."), who: "device" },
      ],
    },
    {
      title: t("Decide"),
      steps: [
        { id: "decide", label: t("Approve or deny"), detail: t("You can shorten the time. Nobody can approve rights for their own account."), who: { calls: ["POST /admin-access/{rid}/approve", "POST /admin-access/{rid}/deny"], perms: ["device.admin_access"] }, route: "admin-rights" },
        { id: "second", label: t("Second admin approves"), detail: t("Only if two-admin approval is on: a different admin approves as well."), who: { calls: ["POST /admin-access/{rid}/approve"], perms: ["device.admin_access"] }, route: "admin-rights" },
        { id: "grant", label: t("Grant without a request"), detail: t("Give an account on a device rights directly."), who: { calls: ["POST /devices/{id}/admin-access"], perms: ["device.admin_access"] }, route: "devices" },
      ],
    },
    {
      title: t("Use and end"),
      steps: [
        { id: "use", label: t("Give the rights"), detail: t("The device adds the account to the administrators and counts the time."), who: "device" },
        { id: "end", label: t("Take the rights away"), detail: t("When the time is over, also while the device is offline."), who: "device" },
        { id: "revoke", label: t("End them early"), detail: t("Take the rights back before the time is over."), who: { calls: ["POST /admin-access/{rid}/revoke"], perms: ["device.admin_access"] }, route: "admin-rights" },
      ],
    },
  ],
  arrows: [
    ["ask", "decide"],
    ["ask", "auto", t("If the policy allows")],
    ["decide", "second", t("If required")],
    ["decide", "use"],
    ["second", "use"],
    ["grant", "use"],
    ["auto", "use"],
    ["use", "end", t("Time over")],
    ["use", "revoke"],
    ["revoke", "end"],
  ],
};

export const SETTINGS_SYNC: Process = {
  id: "settings-sync",
  title: t("How people's settings sync between devices"),
  intro: t("Settings are encrypted on the device. The server stores them but can't read them, and neither can you."),
  routes: ["user-sync", "settings/user_sync"],
  stages: [
    {
      title: t("Allow it"),
      steps: [
        { id: "policy", label: t("Publish a policy with settings sync"), detail: t("The policy says which apps' settings may sync."), who: { calls: ["POST /policies/{id}/versions"], perms: ["policy.publish"] }, route: "policies" },
        { id: "apps", label: t("Add an app definition"), detail: t("Describe which files and settings of another app can sync."), who: { calls: ["POST /user-sync/apps"], perms: ["user_sync.manage_apps"] }, route: "user-sync" },
        { id: "limit", label: t("Set a storage limit"), detail: t("For one person or for a device group."), who: { calls: ["PUT /end-users/{id}/user-sync/limit", "PUT /device-groups/{id}/user-sync/limit"], perms: ["user_sync.manage"] }, route: "user-sync" },
      ],
    },
    {
      title: t("Connect"),
      steps: [
        { id: "code", label: t("Make a link code"), detail: t("A code that works once, for a person who can't sign in by themselves."), who: { calls: ["POST /end-users/{id}/user-sync/link-codes"], perms: ["user_sync.manage"], everyGroup: true }, route: "end-users" },
        { id: "link", label: t("Link the account and choose a sync password"), detail: t("The person does this on each device. The sync password never leaves it."), who: "user" },
        { id: "sync", label: t("Encrypt and sync"), detail: t("Changes travel encrypted between the person's devices."), who: "device" },
        { id: "reset", label: t("Reset a person's sync data"), detail: t("If the sync password is lost. The stored settings are deleted and the person starts again."), who: { calls: ["DELETE /end-users/{id}/user-sync"], perms: ["user_sync.manage"], everyGroup: true }, route: "end-users" },
      ],
    },
  ],
  arrows: [
    ["apps", "policy"],
    ["limit", "sync"],
    ["policy", "link"],
    ["code", "link"],
    ["link", "sync"],
    ["sync", "reset", t("Password lost")],
    ["reset", "link"],
  ],
};

export const ACCOUNTS: Process = {
  id: "accounts",
  title: t("Who can sign in to the console and what they may do"),
  intro: t("Every account has one role, and the role holds the permissions. Only Owners decide about accounts and roles."),
  routes: ["settings/accounts", "settings/roles", "settings/api-tokens", "settings/sso", "settings/sign-in-as", "settings/sign-in", "settings/sign_in"],
  stages: [
    {
      title: t("Give access"),
      steps: [
        { id: "role", label: t("Make a custom role"), detail: t("Copy a built-in role and tick permissions on or off. Rights that only Owners have can't be added."), who: { calls: ["POST /roles"], perms: ["role.manage"] }, route: "settings/roles" },
        { id: "account", label: t("Create an account"), detail: t("Choose the role, and limit the account to some device groups if you want."), who: { calls: ["POST /users"], perms: ["token.manage"] }, route: "settings/accounts" },
        { id: "sso", label: t("Connect your identity provider"), detail: t("People sign in with their company account, and its groups decide the role."), who: { calls: ["PUT /oidc", "PUT /saml"], perms: ["token.manage"] }, route: "settings/sso" },
        { id: "token", label: t("Create an API token"), detail: t("For scripts and other systems, with a role and an end date."), who: { calls: ["POST /api-tokens"], perms: ["token.manage"] }, route: "settings/api-tokens" },
      ],
    },
    {
      title: t("Sign in"),
      steps: [
        { id: "check", label: t("Check role and device groups"), detail: t("The server checks the permission again on every action."), who: "server" },
        { id: "as", label: t("Sign in as another account"), detail: t("See the console as someone else does. Admins can't use an Owner's or another Admin's account."), who: { calls: ["POST /users/{id}/impersonate"], perms: ["user.impersonate"] }, route: "settings/sign-in-as" },
      ],
    },
    {
      title: t("When someone can't get in"),
      steps: [
        { id: "reset", label: t("Reset an account"), detail: t("Set a new password, remove the second step, or disable the account."), who: { calls: ["POST /users/{id}/reset"], perms: ["token.manage"] }, route: "settings/accounts" },
        { id: "glass", label: t("Keep an emergency account"), detail: t("For the day nobody else can sign in. Every use is shown to all Owners until one confirms it."), who: { calls: ["POST /break-glass"], perms: ["user.break_glass"] }, route: "settings/accounts" },
      ],
    },
  ],
  arrows: [
    ["role", "account"],
    ["role", "sso"],
    ["role", "token"],
    ["account", "check"],
    ["sso", "check"],
    ["token", "check"],
    ["check", "as"],
    ["check", "reset", t("Locked out")],
    ["check", "glass", t("Nobody can sign in")],
  ],
};
