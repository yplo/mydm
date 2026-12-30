// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The process diagrams of the Security pages, device passwords, keys and the server's settings (mdm-api
// compliance.rs, compliance_actions.rs, usb_control.rs, ransomware.rs, vault.rs, password_resets.rs, policy.rs
// keys, pki.rs, settings.rs).
import { t } from "./i18n";
import type { Process } from "./processes";

export const COMPLIANCE: Process = {
  id: "compliance",
  title: t("How compliance is checked"),
  intro: t("A profile lists the rules, devices check themselves against it, and a group's plan says what happens to devices that fail."),
  routes: ["compliance"],
  stages: [
    {
      title: t("Set the rules"),
      steps: [
        { id: "import", label: t("Import a benchmark"), detail: t("Turn an SCAP or Microsoft baseline file into a profile you can edit."), who: { calls: ["POST /compliance/import", "POST /compliance/baselines/import"], perms: ["policy.edit"] }, route: "compliance/import" },
        { id: "publish", label: t("Publish a policy with the profile"), detail: t("Use an imported profile or one that comes with MyDM."), who: { calls: ["POST /policies/{id}/versions"], perms: ["policy.publish"] }, route: "policies" },
        { id: "assign", label: t("Assign the policy to a group"), detail: t("Only devices in the policy's groups are checked."), who: { calls: ["PUT /device-groups/{id}/policies"], perms: ["group.assign"] }, route: "groups" },
      ],
    },
    {
      title: t("Check"),
      steps: [
        { id: "check", label: t("Check every rule"), detail: t("The device checks itself and can repair what the profile allows it to."), who: "device" },
        { id: "view", label: t("See results and evidence"), detail: t("Failing rules, results by framework, and a signed file for auditors."), who: { calls: ["GET /compliance/results", "POST /compliance/evidence"], perms: ["device.view"] }, route: "compliance" },
      ],
      forks: [{ id: "ok", question: t("Compliant?") }],
    },
    {
      title: t("Act on failures"),
      steps: [
        { id: "plan", label: t("Set a plan for a group"), detail: t("Steps after some time: tell the person, quarantine, lock. Steps that send commands also need the right to send commands."), who: { calls: ["PUT /device-groups/{id}/compliance-actions"], perms: ["group.edit"] }, route: "compliance/actions" },
        { id: "act", label: t("Carry out the plan"), detail: t("The server runs each step when its time has come."), who: "server" },
        { id: "hand", label: t("Quarantine or release by hand"), detail: t("Your network equipment asks MyDM which devices are in quarantine."), who: { calls: ["POST /devices/{id}/quarantine", "DELETE /devices/{id}/quarantine"], perms: ["device.command"] }, route: "compliance/actions" },
      ],
    },
  ],
  arrows: [
    ["import", "publish"],
    ["publish", "assign"],
    ["assign", "check"],
    ["check", "ok"],
    ["ok", "view", t("Yes")],
    ["ok", "act", t("No")],
    ["plan", "act"],
    ["act", "hand"],
  ],
};

export const USB: Process = {
  id: "usb",
  title: t("How USB devices get allowed or blocked"),
  intro: t("A policy decides which USB devices work. People can ask for one that is blocked."),
  routes: ["usb"],
  stages: [
    {
      title: t("Set the rules"),
      steps: [
        { id: "policy", label: t("Publish a policy with USB control"), detail: t("Start with reporting only, then block."), who: { calls: ["POST /policies/{id}/versions"], perms: ["policy.publish"] }, route: "policies" },
        { id: "plug", label: t("Check a plugged-in device"), detail: t("The computer lets it work or blocks it, and reports it."), who: "device" },
      ],
    },
    {
      title: t("Exceptions"),
      steps: [
        { id: "ask", label: t("Ask for a blocked device"), detail: t("The person asks on the computer."), who: "user" },
        { id: "decide", label: t("Approve or deny"), detail: t("An approval counts for that computer and for a limited time."), who: { calls: ["POST /usb/requests/{rid}/approve", "POST /usb/requests/{rid}/deny"], perms: ["usb.manage"] }, route: "usb" },
        { id: "allow", label: t("Allow without a request"), detail: t("Allow a USB device on one computer for a while."), who: { calls: ["POST /devices/{id}/usb/allow"], perms: ["usb.manage"] }, route: "devices" },
        { id: "suspend", label: t("Pause USB control"), detail: t("Switch blocking off on one computer for up to 7 days."), who: { calls: ["POST /devices/{id}/usb/suspend"], perms: ["usb.manage"] }, route: "devices" },
      ],
    },
  ],
  arrows: [
    ["policy", "plug"],
    ["plug", "ask", t("Blocked")],
    ["ask", "decide"],
    ["plug", "allow"],
    ["plug", "suspend"],
  ],
};

export const PORTS: Process = {
  id: "ports",
  title: t("How listening ports get closed"),
  intro: t("Computers first record which ports are used. You make exceptions for those, then close all others, one group at a time."),
  routes: ["ports"],
  stages: [
    {
      title: t("Training"),
      steps: [
        { id: "record", label: t("Record what is used"), detail: t("Every computer lists its open ports and counts connections to them. Nothing is closed."), who: "device" },
        { id: "look", label: t("Look at new ports"), detail: t("See the program behind each port and mark the ones you know."), who: { calls: ["POST /ports/review"], perms: ["policy.edit"] }, route: "ports" },
      ],
    },
    {
      title: t("Exceptions"),
      steps: [
        { id: "policy", label: t("Create a policy with the exceptions"), detail: t("MyDM proposes one for each port in use."), who: { calls: ["POST /policies/{id}/versions"], perms: ["policy.publish"] }, route: "ports" },
        { id: "assign", label: t("Assign the policy to a group"), detail: t("The exceptions of several policies add up."), who: { calls: ["PUT /device-groups/{id}/policies"], perms: ["group.assign"] }, route: "groups" },
      ],
    },
    {
      title: t("Close"),
      steps: [
        { id: "close", label: t("Close the group's other ports"), detail: t("You can open them again at any time."), who: { calls: ["PATCH /settings/groups/{id}"], perms: ["setting.edit"] }, route: "ports" },
        { id: "drop", label: t("Turn away everything else"), detail: t("What is turned away is recorded too, so a missing exception shows up."), who: "device" },
      ],
    },
  ],
  arrows: [
    ["record", "look"],
    ["record", "policy"],
    ["policy", "assign"],
    ["assign", "close"],
    ["close", "drop"],
    ["drop", "policy", t("Something is missing")],
  ],
};

export const RANSOMWARE: Process = {
  id: "ransomware",
  title: t("What happens when ransomware is suspected"),
  intro: t("The device reacts at once by itself. You then decide whether it was an attack."),
  routes: ["ransomware"],
  stages: [
    {
      title: t("Detect"),
      steps: [
        { id: "policy", label: t("Publish a policy with ransomware protection"), detail: t("It says whether devices only report, or also stop the program."), who: { calls: ["POST /policies/{id}/versions"], perms: ["policy.publish"] }, route: "policies" },
        { id: "detect", label: t("Notice and stop the program"), detail: t("A program that destroys many files quickly is reported, and stopped if the policy says so."), who: "device" },
      ],
    },
    {
      title: t("React"),
      steps: [
        { id: "look", label: t("Look at the incident"), detail: t("See the program, the person and the files. File names can be private, so this has its own permission."), who: { calls: ["GET /ransomware/incidents"], perms: ["ransomware.view"] }, route: "ransomware" },
        { id: "cut", label: t("Cut the device off the network"), detail: t("It stays reachable for MyDM."), who: { calls: ["POST /devices/{id}/ransomware/actions"], perms: ["ransomware.manage"] }, route: "ransomware" },
        { id: "release", label: t("Release the program"), detail: t("It was a false alarm: let the program run again."), who: { calls: ["POST /devices/{id}/ransomware/actions"], perms: ["ransomware.manage"] }, route: "ransomware" },
        { id: "close", label: t("Resolve the incident"), detail: t("Say what it was and close it. It can be opened again."), who: { calls: ["POST /devices/{id}/ransomware/incidents/{incident_id}/resolve"], perms: ["ransomware.manage"] }, route: "ransomware" },
      ],
      forks: [{ id: "real", question: t("A real attack?") }],
    },
  ],
  arrows: [
    ["policy", "detect"],
    ["detect", "look"],
    ["look", "real"],
    ["real", "cut", t("Yes")],
    ["real", "release", t("No")],
    ["cut", "close"],
    ["release", "close"],
  ],
};

export const PASSWORDS: Process = {
  id: "passwords",
  title: t("How device passwords and recovery keys are viewed"),
  intro: t("Devices change their admin passwords by themselves and store them here. Every view needs a reason and your second step, and is recorded in the audit log."),
  routes: ["credential-requests", "settings/vault"],
  stages: [
    {
      title: t("Store"),
      steps: [
        { id: "store", label: t("Change and store the password"), detail: t("The device makes a new password and sends it encrypted. Recovery keys are stored the same way."), who: "device" },
        { id: "rotate", label: t("Change it now"), detail: t("The device makes a new password at its next connection."), who: { calls: ["POST /devices/{id}/credentials/{account}/rotate"], perms: ["device.command"] }, route: "devices" },
      ],
    },
    {
      title: t("View"),
      steps: [
        { id: "ask", label: t("Ask to view it"), detail: t("Only if approval by a second admin is on."), who: { calls: ["POST /devices/{id}/credentials/{account}/requests"], perms: ["secret.view_admin_password"] }, route: "devices" },
        { id: "second", label: t("Second admin approves"), detail: t("An admin other than the one who asked, with their own second step."), who: { calls: ["POST /credential-requests/{rid}/approve"], perms: ["secret.view_admin_password"] }, route: "credential-requests" },
        { id: "password", label: t("View an admin password"), detail: t("The password changes by itself some hours later."), who: { calls: ["POST /devices/{id}/credentials/{account}/view"], perms: ["secret.view_admin_password"] }, route: "devices" },
        { id: "recovery", label: t("View a disk recovery key"), detail: t("For a computer that asks for its recovery key at start."), who: { calls: ["POST /devices/{id}/credentials/{account}/view"], perms: ["secret.view_admin_password"], also: ["secret.view_recovery_key"] }, route: "devices" },
        { id: "glass", label: t("View break-glass codes"), detail: t("Codes that work on a device without any connection."), who: { calls: ["POST /devices/{id}/credentials/{account}/view"], perms: ["secret.view_admin_password"], also: ["secret.view_breakglass"] }, route: "devices" },
      ],
    },
    {
      title: t("Forgotten passwords"),
      steps: [
        { id: "reset", label: t("Reset a person's password"), detail: t("The device sets a temporary password, shown to you once. An administrator account may need a second admin."), who: { calls: ["POST /devices/{id}/password-resets"], perms: ["device.password_reset"] }, route: "devices" },
        { id: "code", label: t("Make an offline unlock code"), detail: t("For a device that can't connect: read the code to the person."), who: { calls: ["POST /devices/{id}/unlock-codes"], perms: ["device.offline_code"] }, route: "devices" },
      ],
    },
  ],
  arrows: [
    ["rotate", "store"],
    ["store", "ask", t("If required")],
    ["ask", "second"],
    ["store", "password"],
    ["store", "recovery"],
    ["store", "glass"],
    ["second", "password"],
    ["second", "recovery"],
    ["second", "glass"],
    ["reset", "code", t("Device is offline")],
  ],
};

export const KEYS: Process = {
  id: "keys",
  title: t("How keys are set up and changed"),
  intro: t("Devices trust one offline key, the trust root. It signs the list of all other keys, so those can be changed without touching the devices."),
  routes: ["settings/keys", "settings/signing-keys", "settings/key-setup", "settings/cert-authorities", "settings/signing", "settings/code_signing"],
  stages: [
    {
      title: t("Set up once"),
      steps: [
        { id: "root", label: t("Make the trust root"), detail: t("Made in your browser. Keep the recovery kit offline: the server never gets the private key."), who: { calls: ["POST /key-manifests/trust-roots", "POST /pki/roots"], perms: ["key.manage"] }, route: "settings/key-setup" },
        { id: "manifest", label: t("Sign the key list"), detail: t("The trust root signs which keys devices may trust."), who: { calls: ["POST /key-manifests"], perms: ["key.manage"] }, route: "settings/key-setup" },
      ],
    },
    {
      title: t("Change a key"),
      steps: [
        { id: "next", label: t("Make the next key"), detail: t("The new key waits beside the one in use."), who: { calls: ["POST /keys"], perms: ["key.manage"] }, route: "settings/signing-keys" },
        { id: "learn", label: t("Learn the new key"), detail: t("Devices get the new signed list and trust both keys."), who: "device" },
        { id: "activate", label: t("Switch to the new key"), detail: t("Everything new is signed with it from now on."), who: { calls: ["POST /keys/{kid}/activate"], perms: ["key.manage"] }, route: "settings/signing-keys" },
        { id: "retire", label: t("Retire the old key"), detail: t("When no device needs it any more."), who: { calls: ["POST /keys/{kid}/retire"], perms: ["key.manage"] }, route: "settings/signing-keys" },
      ],
    },
    {
      title: t("Leave a broken kind of code signature"),
      steps: [
        { id: "sign_again", label: t("Sign the files again"), detail: t("Files that policies use get a signature of the other kind, and the policies name the new copies."), who: { calls: ["GET /code-signing/files", "POST /code-signing/sign-again"], perms: ["key.view", "key.manage"] }, route: "settings/code_signing" },
        { id: "stop_trusting", label: t("Stop trusting the broken one"), detail: t("Windows devices remove its root and publisher certificates at their next sync."), who: { calls: ["POST /code-signing/stop-trusting", "POST /code-signing/trust-again"], perms: ["key.manage"] }, route: "settings/code_signing" },
      ],
    },
    {
      title: t("Keep watch"),
      steps: [
        { id: "watch", label: t("See keys and certificates"), detail: t("Which keys are in use and when certificates end."), who: { calls: ["GET /keys", "GET /pki/health"], perms: ["key.view"] }, route: "settings/signing-keys" },
        { id: "block", label: t("Block a revoked CA"), detail: t("Windows devices refuse what it signed. Sign the files that policies use again first."), who: { calls: ["POST /pki/intermediates/{id}/withdraw", "POST /pki/intermediates/{id}/block", "POST /pki/intermediates/{id}/unblock"], perms: ["key.manage"] }, route: "settings/cert-authorities" },
        { id: "revoke", label: t("Revoke a stolen key"), detail: t("Devices refuse it once they have the next key list."), who: { calls: ["POST /keys/{kid}/revoke"], perms: ["key.manage"] }, route: "settings/signing-keys" },
      ],
    },
  ],
  arrows: [
    ["root", "manifest"],
    ["manifest", "next"],
    ["next", "learn", t("New signed list")],
    ["learn", "activate"],
    ["activate", "retire"],
    ["sign_again", "stop_trusting"],
    ["activate", "watch"],
    ["watch", "revoke", t("In an emergency")],
    ["revoke", "next"],
    ["revoke", "block", t("A certificate authority")],
  ],
};

export const SETTINGS: Process = {
  id: "settings",
  title: t("How a server setting gets changed"),
  intro: t("Most settings need one permission. Settings that protect the server are for Owners, and can need a second Owner."),
  routes: ["settings"],
  stages: [
    {
      title: t("Change"),
      steps: [
        { id: "plain", label: t("Change an ordinary setting"), detail: t("It counts at once, for every device or for one group where that is offered."), who: { calls: ["PATCH /settings", "PATCH /settings/groups/{id}"], perms: ["setting.edit"] }, route: "settings" },
        { id: "secure", label: t("Change a security setting"), detail: t("Sign-in, password vault, signing, proxy and similar settings."), who: { calls: ["PATCH /settings"], perms: ["setting.edit"], also: ["setting.edit_security"] }, route: "settings" },
        { id: "import", label: t("Import settings"), detail: t("Compare a saved file with the current settings and apply the differences."), who: { calls: ["POST /settings/import"], perms: ["setting.edit"] }, route: "settings/export" },
      ],
      forks: [{ id: "two", question: t("Two Owners required?") }],
    },
    {
      title: t("Approve and record"),
      steps: [
        { id: "second", label: t("Second Owner approves"), detail: t("A different Owner applies or refuses the change. It expires if nobody does."), who: { calls: ["POST /settings/requests/{id}/approve", "POST /settings/requests/{id}/deny"], perms: ["setting.edit_security"] }, route: "settings/changes" },
        { id: "active", label: t("Use the new value"), detail: t("The change is recorded with who made it and when."), who: "server" },
        { id: "history", label: t("See recent changes"), detail: t("What was changed, by whom, from what to what."), who: { calls: ["GET /settings/history"], perms: ["setting.view"] }, route: "settings/history" },
      ],
    },
  ],
  arrows: [
    ["plain", "active"],
    ["import", "active"],
    ["secure", "two"],
    ["two", "second", t("Yes")],
    ["two", "active", t("No")],
    ["second", "active"],
    ["active", "history"],
  ],
};
