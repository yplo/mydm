// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The process diagrams of the Devices pages (mdm-api handlers.rs, waiting_devices.rs, naming.rs, boot.rs,
// replace.rs, removal_requests.rs, reconnect.rs, locations.rs, scripts.rs).
import { t } from "./i18n";
import type { Process } from "./processes";

export const ENROLL: Process = {
  id: "enroll",
  title: t("How a device gets enrolled"),
  intro: t("Someone with the right role makes a code or link, the device uses it once, and its group decides which policies it gets."),
  routes: ["enroll", "waiting-devices", "naming", "settings/enrollment", "settings/devices"],
  stages: [
    {
      title: t("Prepare"),
      steps: [
        { id: "group", label: t("Create a device group"), detail: t("Every device belongs to a group, and the group brings the policies."), who: { calls: ["POST /device-groups"], perms: ["group.edit"] }, route: "groups" },
        { id: "names", label: t("Set a naming rule"), detail: t("Devices are named from a template. This also renames devices, so it needs the right to send commands."), who: { calls: ["PUT /naming-rules"], perms: ["group.edit"], also: ["device.command"] }, route: "naming" },
      ],
    },
    {
      title: t("Hand out the way in"),
      steps: [
        { id: "qr", label: t("Show a QR code"), detail: t("For company Android phones and tablets, scanned at their first start."), who: { calls: ["POST /enrollment/android-qr"], perms: ["enrollment.create"] }, route: "enroll" },
        { id: "link", label: t("Send a link"), detail: t("For personal phones, which get a separate work profile."), who: { calls: ["POST /enrollment/android-byod"], perms: ["enrollment.create"] }, route: "enroll" },
        { id: "line", label: t("Copy the install command"), detail: t("One command for Windows, one for Linux."), who: { calls: ["POST /enrollment/one-liners"], perms: ["enrollment.create"] }, route: "enroll" },
        { id: "waiting", label: t("Prepare a waiting device"), detail: t("Give a device its name and group in advance, with a pairing code that works once."), who: { calls: ["POST /waiting-devices"], perms: ["enrollment.create"] }, route: "waiting-devices" },
      ],
    },
    {
      title: t("Enroll"),
      steps: [
        { id: "enroll", label: t("Enroll with the code"), detail: t("The device makes its own key and gets a certificate. A used or expired code is refused."), who: "device" },
        { id: "sync", label: t("Get the group's policies"), detail: t("The device checks the signatures and applies the settings."), who: "device" },
        { id: "person", label: t("Assign the device to a person"), detail: t("Optional: choose who uses the device."), who: { calls: ["PATCH /devices/{id}"], perms: ["device.command"], also: ["user.manage"] }, route: "devices" },
      ],
    },
  ],
  arrows: [
    ["group", "names"],
    ["group", "qr"],
    ["group", "link"],
    ["group", "line"],
    ["group", "waiting"],
    ["qr", "enroll"],
    ["link", "enroll"],
    ["line", "enroll"],
    ["waiting", "enroll"],
    ["enroll", "sync"],
    ["sync", "person"],
  ],
};

export const NETBOOT: Process = {
  id: "netboot",
  title: t("How a computer gets installed from the network"),
  intro: t("Installing erases the computer's disk, so a person approves it: at the machine's number, with a code, or in advance."),
  routes: ["netboot"],
  stages: [
    {
      title: t("Prepare"),
      steps: [
        { id: "image", label: t("Add a boot image"), detail: t("Upload or download the installer of Windows or Linux."), who: { calls: ["POST /boot/images", "POST /boot/downloads"], perms: ["boot.manage"] }, route: "netboot/images" },
        { id: "profile", label: t("Create a boot profile"), detail: t("Choose the image, the device group and the answers for the installer."), who: { calls: ["POST /boot/profiles"], perms: ["boot.manage"] }, route: "netboot/profiles" },
      ],
    },
    {
      title: t("Approve the installation"),
      steps: [
        { id: "number", label: t("Show a pairing number"), detail: t("A new machine starts from the network and shows six digits."), who: "device" },
        { id: "approve", label: t("Approve the machine"), detail: t("Type the machine's number and choose its boot profile."), who: { calls: ["POST /boot/pairings/{id}/approve"], perms: ["boot.approve"] }, route: "netboot" },
        { id: "code", label: t("Make an enrollment code"), detail: t("For a batch of machines: whoever has the code can install that many of them."), who: { calls: ["POST /boot/codes"], perms: ["boot.manage"] }, route: "netboot/codes" },
        { id: "hosts", label: t("Register hardware in advance"), detail: t("Known machines install by themselves at their next network start."), who: { calls: ["POST /boot/hosts", "POST /boot/hosts/import"], perms: ["boot.manage"] }, route: "netboot/hardware" },
        { id: "again", label: t("Reinstall an enrolled device"), detail: t("Its next network start installs it again and brings back its name, group and policies."), who: { calls: ["POST /devices/{id}/reinstall"], perms: ["boot.approve"] }, route: "devices" },
      ],
      forks: [{ id: "approved", question: t("Approved") }],
    },
    {
      title: t("Install"),
      steps: [
        { id: "install", label: t("Install the system"), detail: t("The disk is erased and the system installed without questions."), who: "device" },
        { id: "enroll", label: t("Enroll by itself"), detail: t("The agent is installed with the system and enrolls into the profile's group."), who: "device" },
      ],
    },
  ],
  arrows: [
    ["image", "profile"],
    ["profile", "approve"],
    ["profile", "code"],
    ["profile", "hosts"],
    ["profile", "again"],
    ["number", "approve"],
    ["approve", "approved"],
    ["code", "approved"],
    ["hosts", "approved"],
    ["again", "approved"],
    ["approved", "install"],
    ["install", "enroll"],
  ],
};

export const LIFECYCLE: Process = {
  id: "lifecycle",
  title: t("How a device is looked after and leaves"),
  intro: t("Everyday commands need one permission. Anything that erases a device or ends its management needs another."),
  routes: ["devices", "removal-requests", "failed-commands"],
  stages: [
    {
      title: t("Look after it"),
      steps: [
        { id: "command", label: t("Send a command"), detail: t("Sync, restart, lock or show a message, or rename the device."), who: { calls: ["POST /devices/{id}/commands", "POST /devices/{id}/rename"], perms: ["device.command"] }, route: "devices" },
        { id: "run", label: t("Carry out the command"), detail: t("The device checks the signature and reports the result. An offline device does it when it is back."), who: "device" },
        { id: "failed", label: t("Look at what failed"), detail: t("Failed commands are listed with the reason the device gave."), who: { calls: ["GET /commands/failed"], perms: ["device.view"] }, route: "failed-commands" },
        { id: "back", label: t("Let a device back in"), detail: t("A device whose certificate has ended gets a new one within 7 days."), who: { calls: ["POST /devices/{id}/reconnect"], perms: ["device.reconnect"] }, route: "devices" },
      ],
    },
    {
      title: t("Replace it"),
      steps: [
        { id: "replace", label: t("Replace the device"), detail: t("New hardware takes over the name, group and person of the old one."), who: { calls: ["POST /devices/{id}/replace"], perms: ["device.replace"] }, route: "devices" },
        { id: "second", label: t("Second admin approves"), detail: t("Only if the approval setting is on: an admin other than the one who asked."), who: { calls: ["POST /replacements/{id}/approve"], perms: ["device.replace"] }, route: "devices" },
        { id: "takeover", label: t("Enroll the new hardware"), detail: t("The new device enrolls with the code of the replacement."), who: "device" },
      ],
    },
    {
      title: t("Let it go"),
      steps: [
        { id: "ask", label: t("Ask for removal"), detail: t("The person asks to take their device out of management."), who: "user" },
        { id: "decide", label: t("Approve or decline the removal"), detail: t("Approving ends the management at the device's next connection."), who: { calls: ["POST /removal-requests/{id}/approve", "POST /removal-requests/{id}/decline"], perms: ["device.wipe"] }, route: "removal-requests" },
        { id: "wipe", label: t("Wipe or unenroll"), detail: t("Erase the device, or end its management."), who: { calls: ["POST /devices/{id}/commands"], perms: ["device.command"], also: ["device.wipe"] }, route: "devices" },
        { id: "gone", label: t("No longer managed"), detail: t("The device removes what MyDM set up and is retired in the console. Its history stays."), who: "device" },
      ],
    },
  ],
  arrows: [
    ["command", "run"],
    ["run", "failed", t("Failed")],
    ["run", "replace", t("Broken or old")],
    ["failed", "back", t("Can't connect")],
    ["replace", "second", t("If required")],
    ["replace", "takeover"],
    ["second", "takeover"],
    ["takeover", "wipe", t("Old hardware")],
    ["ask", "decide"],
    ["decide", "gone", t("Approved")],
    ["wipe", "gone"],
  ],
};

export const LOST: Process = {
  id: "lost",
  title: t("What to do when a device is lost"),
  intro: t("Find it, lock it, and erase it if it doesn't come back. Every look at a location is recorded in the audit log."),
  routes: ["locations"],
  stages: [
    {
      title: t("Find it"),
      steps: [
        { id: "last", label: t("See the last location"), detail: t("Where the device last reported it was."), who: { calls: ["GET /devices/{id}/locations"], perms: ["device.locate"] }, route: "locations" },
        { id: "now", label: t("Ask where it is now"), detail: t("The device sends one report as soon as it is online."), who: { calls: ["POST /devices/{id}/locate"], perms: ["device.locate"] }, route: "devices" },
        { id: "sites", label: t("Name your own places"), detail: t("Match reports to your sites by Wi-Fi or network."), who: { calls: ["POST /location-sites"], perms: ["location.manage"] }, route: "locations" },
      ],
    },
    {
      title: t("Protect it"),
      steps: [
        { id: "lost", label: t("Start lost mode"), detail: t("The device locks and shows your message and phone number."), who: { calls: ["POST /devices/{id}/lost-mode"], perms: ["device.lost_mode"] }, route: "devices" },
        { id: "timer", label: t("Lost mode with a wipe timer"), detail: t("The device also erases itself after the hours you set."), who: { calls: ["POST /devices/{id}/lost-mode"], perms: ["device.lost_mode"], also: ["device.wipe"] }, route: "devices" },
        { id: "lock", label: t("Lock and report"), detail: t("The device stays locked and keeps reporting where it is."), who: "device" },
      ],
    },
    {
      title: t("End it"),
      steps: [
        { id: "stop", label: t("End lost mode"), detail: t("The device was found and works as before."), who: { calls: ["DELETE /devices/{id}/lost-mode"], perms: ["device.lost_mode"] }, route: "devices" },
        { id: "wipe", label: t("Erase the device"), detail: t("Everything on it is deleted. This can't be undone."), who: { calls: ["POST /devices/{id}/commands"], perms: ["device.command"], also: ["device.wipe"] }, route: "devices" },
      ],
    },
  ],
  arrows: [
    ["sites", "last"],
    ["last", "now"],
    ["now", "lost"],
    ["now", "timer"],
    ["lost", "lock"],
    ["timer", "lock"],
    ["lock", "stop", t("Device found")],
    ["lock", "wipe", t("Not found")],
  ],
};

export const SCRIPTS: Process = {
  id: "scripts",
  title: t("How scripts get approved and run"),
  intro: t("Scripts run with full rights on devices, so writing, approving and running them are separate permissions."),
  routes: ["scripts", "script", "settings/elevated", "settings/scripts"],
  stages: [
    {
      title: t("Write and approve"),
      steps: [
        { id: "write", label: t("Write a script"), detail: t("Each change is saved as a new version."), who: { calls: ["POST /scripts", "POST /scripts/{id}/versions"], perms: ["script.edit"] }, route: "scripts" },
        { id: "approve", label: t("Second admin approves"), detail: t("Only if the approval setting is on: an admin other than the one who wrote the version."), who: { calls: ["POST /scripts/{id}/versions/{version}/approve"], perms: ["script.approve"] }, route: "scripts" },
      ],
    },
    {
      title: t("Run it"),
      steps: [
        { id: "run", label: t("Run it on a device or group"), detail: t("Only approved scripts from the library can be run this way."), who: { calls: ["POST /scripts/{id}/run"], perms: ["script.run"] }, route: "scripts" },
        { id: "policy", label: t("Run it through a policy"), detail: t("The policy runs the script on its groups, once or on a schedule."), who: { calls: ["POST /policies/{id}/versions"], perms: ["policy.publish"], also: ["script.edit"] }, route: "policies" },
        { id: "free", label: t("Type a command"), detail: t("Run a command that isn't in the library. The settings can switch this off."), who: { calls: ["POST /devices/{id}/run-command", "POST /device-groups/{id}/run-command"], perms: ["script.run_adhoc"] }, route: "devices" },
        { id: "device", label: t("Check and run"), detail: t("The device checks the signature and the script's hash before it runs it."), who: "device" },
        { id: "output", label: t("Read the output"), detail: t("What a script printed can hold private data, so it has its own permission."), who: { calls: ["GET /scripts/runs/{run_id}"], perms: ["script.view"], also: ["script.view_output"] }, route: "scripts" },
      ],
    },
  ],
  arrows: [
    ["write", "approve", t("If required")],
    ["write", "run"],
    ["write", "policy"],
    ["approve", "run"],
    ["approve", "policy"],
    ["run", "device"],
    ["policy", "device"],
    ["free", "device"],
    ["device", "output"],
  ],
};
