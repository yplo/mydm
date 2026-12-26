// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The process diagrams of the Apps pages: apps from a feed to the devices, app control, web apps, Windows and
// driver updates, and MyDM's own updates (mdm-api app_updates.rs, apps.rs, store_requests.rs, app_control.rs,
// web_apps.rs, update_approvals.rs, agent_updates.rs).
import { t } from "./i18n";
import type { Process } from "./processes";

export const APPS: Process = {
  id: "apps",
  title: t("How apps get tracked and approved"),
  intro: t("An app is tracked from a feed, each new version waits and is checked, someone (or a rule) approves it, and a policy brings it to the devices."),
  routes: ["apps", "settings/app-feeds", "settings/app-updates", "settings/updates", "settings/app-rules", "settings/scan"],
  stages: [
    {
      title: t("Get the app"),
      steps: [
        { id: "feed", label: t("Add a feed"), detail: t("Connect a source such as winget, Chocolatey, apt or F-Droid, once per source."), who: { calls: ["POST /app-feeds"], perms: ["app.feed.manage"] }, route: "settings/app-feeds" },
        { id: "track", label: t("Track the app"), detail: t("Pick the app in a feed. New versions are followed from then on, with the approval rule and quarantine you choose."), who: { calls: ["POST /app-updates/sources"], perms: ["app.feed.manage"] }, route: "apps/add" },
        { id: "ask", label: t("Someone asks for an app"), detail: t("A person asks for an app in the App Store on their device."), who: "user" },
        { id: "request", label: t("Approve the request"), detail: t("Approving a store request tracks the app. No version is approved by it."), who: { calls: ["POST /store-requests/{id}/approve"], perms: ["app.feed.manage"] }, route: "apps/requests" },
        { id: "upload", label: t("Upload your own app"), detail: t("Upload a package that is in no feed. It has no quarantine, so check it before you upload it."), who: { calls: ["POST /apps/desktop", "POST /apps/android"], perms: ["app.upload"] }, route: "apps/add" },
      ],
    },
    {
      title: t("Check and approve each version"),
      steps: [
        { id: "fetch", label: t("Download and check"), detail: t("The server fetches the new version, checks and converts it, and scans it for malware if a scanner is set up."), who: "server" },
        { id: "wait", label: t("Quarantine"), detail: t("The version waits for the days set for the app. One that disappears from the feed is withdrawn."), who: "server" },
        { id: "auto", label: t("Approved by the app's rule"), detail: t("With automatic approval, the version is approved when its quarantine ends."), who: "server" },
        { id: "approve", label: t("Approve the version"), detail: t("Approve a version whose quarantine is over. This affects every device group."), who: { calls: ["POST /app-updates/sources/{id}/versions/{version}/approve"], perms: ["app.update.approve"], everyGroup: true }, route: "apps/waiting" },
        { id: "early", label: t("Approve early or despite notes"), detail: t("Approve a version still in quarantine, or one that needs review. A reason is required."), who: { calls: ["POST /app-updates/sources/{id}/versions/{version}/approve"], perms: ["app.update.approve"], also: ["policy.publish"], everyGroup: true }, route: "apps/waiting" },
        { id: "anyway", label: t("Approve despite malware"), detail: t("Approve a version the malware scan rejected. A reason is required and it is recorded in the audit log."), who: { calls: ["POST /app-updates/sources/{id}/versions/{version}/approve"], perms: ["app.update.approve"], also: ["setting.edit_security"], everyGroup: true }, route: "apps/waiting" },
      ],
      forks: [
        { id: "found", question: t("Problem found?") },
        { id: "rule", question: t("Approval rule?") },
        { id: "approved", question: t("Approved") },
      ],
    },
    {
      title: t("Bring it to devices"),
      steps: [
        { id: "policy", label: t("Add to policy"), detail: t("Choose a policy and how the app is offered. This publishes a new signed version of the policy."), who: { calls: ["POST /apps/{id}/add-to-policy"], perms: ["policy.publish"] }, route: "apps" },
        { id: "queue", label: t("Add to policy before approval"), detail: t("The policy lists the app as pending at once. Devices get nothing until a version is approved."), who: { calls: ["POST /apps/{id}/add-to-policy"], perms: ["policy.publish"] }, route: "apps" },
        { id: "goes-in", label: t("Pending app goes into the policy"), detail: t("Once a version is approved, the server publishes a new version of the policy with the app."), who: "server" },
        { id: "assign", label: t("Assign the policy to a group"), detail: t("Only devices in the policy's groups get the app."), who: { calls: ["PUT /device-groups/{id}/policies"], perms: ["group.assign"] }, route: "groups" },
        { id: "install", label: t("Install or offer the app"), detail: t("Devices install the app, or show it in the App Store, at their next sync."), who: "device" },
        { id: "move", label: t("Move groups to a newer version"), detail: t("Newer approved versions follow each group's rollout rule by themselves. Moving a group at once is done by hand."), who: { calls: ["POST /app-updates/sources/{id}/rollout"], perms: ["policy.publish"], also: ["group.assign"] }, route: "apps/waiting" },
      ],
    },
  ],
  arrows: [
    ["feed", "track"],
    ["ask", "request"],
    ["track", "fetch"],
    ["request", "fetch"],
    ["upload", "policy"],
    ["fetch", "found"],
    ["found", "wait", t("No")],
    ["found", "early", t("Needs review")],
    ["found", "anyway", t("Malware")],
    ["wait", "rule"],
    ["wait", "early", t("Can't wait")],
    ["rule", "auto", t("Automatic")],
    ["rule", "approve", t("Manual")],
    ["auto", "approved"],
    ["approve", "approved"],
    ["early", "approved"],
    ["anyway", "approved"],
    ["track", "queue", t("Not approved yet")],
    ["queue", "goes-in"],
    ["approved", "goes-in", t("Pending in a policy")],
    ["approved", "policy"],
    ["policy", "assign"],
    ["goes-in", "assign"],
    ["assign", "install"],
    ["install", "move", t("Newer version approved")],
  ],
};

export const APP_CONTROL: Process = {
  id: "app-control",
  title: t("How app control decides what may run"),
  intro: t("Devices first report what runs, you turn that into a list, and a policy then enforces the list."),
  routes: ["apps/control", "apps/games", "settings/app_control"],
  stages: [
    {
      title: t("Learn what runs"),
      steps: [
        { id: "train", label: t("Train one device"), detail: t("The device reports the programs it runs for a while and blocks nothing. A policy can do the same for a whole group."), who: { calls: ["POST /devices/{id}/app-control/training"], perms: ["app_control.train"] }, route: "devices" },
        { id: "report", label: t("Report programs"), detail: t("The device sends what ran, with signer, package and version."), who: "device" },
      ],
    },
    {
      title: t("Make the list"),
      steps: [
        { id: "decide", label: t("Approve, block or ignore programs"), detail: t("Go through the suggestions and decide for each program. Lists apply to every device."), who: { calls: ["POST /app-lists/{id}/decisions"], perms: ["app_control.manage"], everyGroup: true }, route: "apps/control" },
        { id: "rules", label: t("Approved by the list's rules"), detail: t("Rules approve programs by themselves, such as catalog apps or a trusted publisher."), who: "server" },
        { id: "publish", label: t("Publish the list"), detail: t("Changes wait in a draft until the list is published as a new version."), who: { calls: ["POST /app-lists/{id}/publish"], perms: ["app_control.manage"], everyGroup: true }, route: "apps/control" },
      ],
    },
    {
      title: t("Enforce it"),
      steps: [
        { id: "policy", label: t("Publish the policy that uses it"), detail: t("The App control setting names the list and the mode: train, audit or enforce."), who: { calls: ["POST /policies/{id}/versions"], perms: ["policy.publish"] }, route: "policies" },
        { id: "block", label: t("Allow or block programs"), detail: t("In enforce mode the device stops what the list doesn't allow. In audit mode it only reports it."), who: "device" },
        { id: "ask", label: t("Ask for a blocked program"), detail: t("The person sees that a program was blocked and can ask for it."), who: "user" },
        { id: "answer", label: t("Approve or deny the request"), detail: t("Allow the program on that device for a time, or deny it."), who: { calls: ["POST /app-control/requests/{rid}/approve", "POST /app-control/requests/{rid}/deny"], perms: ["app_control.exception"] }, route: "apps/control/requests" },
        { id: "suspend", label: t("Pause app control on a device"), detail: t("Switch blocking off on one device for a while, for example to repair it."), who: { calls: ["POST /devices/{id}/app-control/suspend"], perms: ["app_control.train"] }, route: "devices" },
      ],
    },
  ],
  arrows: [
    ["train", "report"],
    ["report", "decide"],
    ["report", "rules"],
    ["decide", "publish"],
    ["rules", "publish"],
    ["publish", "policy"],
    ["policy", "block"],
    ["block", "ask", t("Blocked")],
    ["ask", "answer"],
    ["block", "suspend", t("In an emergency")],
  ],
};

export const WEB_APPS: Process = {
  id: "web-apps",
  title: t("How web apps reach devices"),
  intro: t("A web app is a website that looks like an app: an entry in the catalog, a policy, and an icon on the device."),
  routes: ["apps/web", "settings/web_apps"],
  stages: [
    {
      title: t("Create it"),
      steps: [
        { id: "add", label: t("Add the web app"), detail: t("Enter its name and address."), who: { calls: ["POST /web-apps"], perms: ["app.upload"] }, route: "apps/web" },
        { id: "find", label: t("Find its icon"), detail: t("The server looks for the icon on the site and uses a drawn one until it finds it."), who: "server" },
        { id: "icon", label: t("Upload an icon"), detail: t("Use your own picture instead."), who: { calls: ["POST /web-apps/{id}/icon"], perms: ["app.upload"] }, route: "apps/web" },
      ],
    },
    {
      title: t("Bring it to devices"),
      steps: [
        { id: "policy", label: t("Publish a policy with it"), detail: t("Add the web app setting to a policy and publish it."), who: { calls: ["POST /policies/{id}/versions"], perms: ["policy.publish"] }, route: "policies" },
        { id: "assign", label: t("Assign the policy to a group"), detail: t("Only devices in the policy's groups get the app."), who: { calls: ["PUT /device-groups/{id}/policies"], perms: ["group.assign"] }, route: "groups" },
        { id: "show", label: t("Show the web app"), detail: t("The device adds it like any other app."), who: "device" },
      ],
    },
  ],
  arrows: [
    ["add", "find"],
    ["find", "icon", t("Not the right one")],
    ["find", "policy"],
    ["icon", "policy"],
    ["policy", "assign"],
    ["assign", "show"],
  ],
};

export const UPDATES: Process = {
  id: "updates",
  title: t("How Windows and driver updates get approved"),
  intro: t("MyDM learns which updates exist and which devices they fit. Devices install only what is approved for them."),
  routes: ["drivers", "settings/windows-updates", "settings/windows_update", "settings/os_catalog", "settings/os_update_rollout", "settings/drivers"],
  stages: [
    {
      title: t("Find updates"),
      steps: [
        { id: "report", label: t("Report hardware and updates"), detail: t("Devices send their hardware IDs, drivers and installed updates."), who: "device" },
        { id: "look", label: t("Look up matching drivers"), detail: t("The server searches the update catalogs for the hardware the devices report."), who: "server" },
        { id: "catalog", label: t("Get the Windows update catalog"), detail: t("Download it from Microsoft now, or import the file on a site without internet. A schedule can do it too."), who: { calls: ["POST /os-updates/catalog-sync", "POST /os-updates/import"], perms: ["app.update.approve"] }, route: "settings/windows-updates" },
        { id: "manual", label: t("Add a driver by hand"), detail: t("Upload a driver package that the catalogs don't offer. Its signature is checked."), who: { calls: ["POST /drivers/manual"], perms: ["app.update.approve"] }, route: "drivers" },
      ],
    },
    {
      title: t("Decide"),
      steps: [
        { id: "rule", label: t("Set an approval rule"), detail: t("A standing rule approves matching Windows updates by itself."), who: { calls: ["POST /approval-rules"], perms: ["app.feed.manage"] }, route: "settings/windows-updates" },
        { id: "all", label: t("Approve for every group"), detail: t("The update goes to all devices it fits."), who: { calls: ["POST /update-approvals", "POST /drivers/{update_id}/approve"], perms: ["app.update.approve"], everyGroup: true }, route: "drivers" },
        { id: "one", label: t("Approve for one group"), detail: t("This changes what that group gets, so it also needs the rights to publish and assign policies."), who: { calls: ["POST /update-approvals", "POST /drivers/{update_id}/approve"], perms: ["app.update.approve"], also: ["policy.publish", "group.assign"] }, route: "drivers" },
        { id: "block", label: t("Block a driver"), detail: t("A block wins over every approval, for one group or for all."), who: { calls: ["POST /drivers/blocks"], perms: ["app.update.approve"] }, route: "drivers" },
      ],
    },
    {
      title: t("Roll out"),
      steps: [
        { id: "phases", label: t("Trial group, test, then stages"), detail: t("If these are set, a Windows update moves through them before everyone gets it."), who: "server" },
        { id: "promote", label: t("Promote"), detail: t("Let an update go on after its trial, when promotion by hand is set."), who: { calls: ["POST /deployments/{kind}/{item}/promote"], perms: ["app.update.approve"] }, route: "settings/windows-updates" },
        { id: "install", label: t("Install the update"), detail: t("Devices install it within their update schedule."), who: "device" },
      ],
    },
  ],
  arrows: [
    ["report", "look"],
    ["look", "all"],
    ["look", "one"],
    ["look", "block"],
    ["manual", "one"],
    ["catalog", "rule"],
    ["catalog", "all"],
    ["catalog", "one"],
    ["rule", "phases"],
    ["all", "phases"],
    ["one", "phases"],
    ["phases", "promote", t("Waits for you")],
    ["phases", "install"],
    ["promote", "install"],
  ],
};

export const MYDM_UPDATES: Process = {
  id: "mydm-updates",
  title: t("How MyDM itself gets updated"),
  intro: t("Agents on devices and the server are updated separately. Both come from a signed release."),
  routes: ["apps/agent", "settings/mydm-updates", "settings/agent-server-updates", "settings/upgrade", "settings/agent_source", "settings/agent_updates", "settings/server_updates"],
  stages: [
    {
      title: t("Get the release"),
      steps: [
        { id: "index", label: t("Check for a new release"), detail: t("The server reads the publisher's signed list and checks its signature."), who: "server" },
        { id: "refresh", label: t("Check now"), detail: t("Read the list again without waiting for the schedule."), who: { calls: ["POST /agent-source/refresh"], perms: ["agent_update.manage"] }, route: "settings/agent-server-updates" },
        { id: "bundle", label: t("Import a bundle"), detail: t("Bring in the packages as a file on a site without internet."), who: { calls: ["POST /agent-source/bundle"], perms: ["agent_update.manage"] }, route: "settings/agent-server-updates" },
        { id: "upload", label: t("Upload an agent package"), detail: t("Upload a single agent package and make it the current one."), who: { calls: ["POST /agent-releases/desktop", "POST /agent-releases/android"], perms: ["agent_release.upload"] }, route: "apps/agent" },
      ],
    },
    {
      title: t("Update the agents"),
      steps: [
        { id: "group", label: t("Choose how groups update"), detail: t("Per group: automatic, with extra days, pinned to a version, or paused."), who: { calls: ["PUT /agent-updates/groups/{id}"], perms: ["agent_update.manage"] }, route: "settings/agent-server-updates" },
        { id: "stages", label: t("Trial group, then stages"), detail: t("The release reaches a trial group first, then more devices step by step. Too many failures stop it."), who: "server" },
        { id: "steer", label: t("Promote, stop or resume"), detail: t("Let the release go on, stop it, or start it again."), who: { calls: ["POST /agent-updates/releases/{version}/promote", "POST /agent-updates/releases/{version}/halt", "POST /agent-updates/releases/{version}/resume"], perms: ["agent_update.manage"] }, route: "settings/agent-server-updates" },
        { id: "agent", label: t("Update the agent"), detail: t("The device checks the signature, updates itself, and goes back if the new version doesn't work."), who: "device" },
      ],
    },
    {
      title: t("Update the server"),
      steps: [
        { id: "server", label: t("Approve the server update"), detail: t("The update on the server's own machine starts after this approval."), who: { calls: ["POST /server-update"], perms: ["server.update"] }, route: "settings/agent-server-updates" },
        { id: "notes", label: t("Go through the upgrade notes"), detail: t("See what changed and what is left to do by hand, then mark the notes as read."), who: { calls: ["POST /upgrade/acknowledge"], perms: ["setting.edit"] }, route: "settings/upgrade" },
      ],
    },
  ],
  arrows: [
    ["refresh", "index"],
    ["index", "group"],
    ["bundle", "group"],
    ["upload", "group"],
    ["group", "stages"],
    ["stages", "steer"],
    ["steer", "agent"],
    ["stages", "agent"],
    ["index", "server"],
    ["server", "notes"],
  ],
};
