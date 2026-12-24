#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Builds the untrusted device template (schema/templates/untrusted-device.json;
// docs/design/untrusted-device-template.md): the strictest hardening MyDM has for Windows, Linux and
// Android in one policy, FreeBSD as its own templates stack, split into small pieces an admin can relax one at a time.
//
//   node schema/templates/untrusted/build.mjs           write the template
//   node schema/templates/untrusted/build.mjs --check   fail if the written template is out of date (CI)
//
// The controls are the CIS Level 2 and DISA STIG controls of ../cis and ../frameworks, so a rule means
// the same here as in those templates. Where a STIG sets a control's value itself, the STIG's value
// wins (a STIG names every value; where CIS and STIG differ, the STIG is the stricter one in every
// case MyDM has). Run it after ../cis/build.mjs and ../frameworks/build.mjs.
//
// Pieces: the device merge keeps the whole setting of the highest-priority policy for a type, id and
// scope (docs/design/policy-model.md). So every setting of this template carries an id that names one
// area (`untrusted-remote-desktop`, `spooler` for a service...), and an admin relaxes an area by
// putting a setting with the same type and id, with fewer values or none, in a policy of higher
// priority. The agent puts back what it changed for the values the winning setting leaves out.
// Piece ids are stable: renaming one would silently turn every exception for it off.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { windowsControls } from "../cis/windows.mjs";
import { linuxControls, serviceNote } from "../cis/linux.mjs";
import { androidTemplates } from "../cis/android.mjs";
import { STIG_TARGETS, stigControls } from "../frameworks/stig.mjs";
import { PIECES, pieceOf } from "./pieces.mjs";

const out = join(dirname(fileURLToPath(import.meta.url)), "..");
const ID = "untrusted-device";

/** Controls of a CIS target up to Level 2. */
const cisL2 = (list, target) => list.filter((c) => c.refs[target] && c.refs[target][1] <= 2);

/**
 * One list of controls from several sources: a later source's control with the same id replaces an
 * earlier one (the STIG's over CIS's), and each control keeps every reference it had.
 */
function combine(sources) {
  const byId = new Map();
  for (const { controls, refs } of sources) {
    for (const c of controls) {
      const prev = byId.get(c.id);
      const mine = refs(c);
      byId.set(c.id, { ...c, references: [...(prev?.references ?? []), ...mine.filter((r) => !prev?.references.some((p) => p.framework === r.framework && p.id === r.id))] });
    }
  }
  return [...byId.values()];
}

const cisRefs = (target) => (c) => [{ framework: "cis", id: c.refs[target][0] }];
const stigRefs = (c) => (c.stig ?? []).map((id) => ({ framework: "stig", id }));

/** Objects merge, lists append (without repeats), equal values stay; a real conflict stops the build. */
function merge(a, b, path) {
  if (Array.isArray(a) && Array.isArray(b)) return [...a, ...b.filter((x) => !a.some((y) => JSON.stringify(y) === JSON.stringify(x)))];
  if (a && b && typeof a === "object" && typeof b === "object") {
    const o = { ...a };
    for (const [k, v] of Object.entries(b)) o[k] = k in o ? merge(o[k], v, `${path}.${k}`) : v;
    return o;
  }
  if (a !== b) throw new Error(`conflicting values at ${path}: ${JSON.stringify(a)} and ${JSON.stringify(b)}`);
  return a;
}

/** A type that also runs elsewhere (desktop.*, mdm.*) is limited to the piece's own platform. */
const only = (type, platform) => (type.startsWith(`${platform}.`) ? {} : { platforms: [platform] });

/** The settings (one per piece) and the compliance rules of one platform's controls. */
function collect(platform, controls) {
  const fixes = new Map();
  const rules = [];
  for (const c of controls) {
    if (c.fix) {
      for (const { piece, value, service } of pieceOf(platform, c.fix)) {
        if (!PIECES[piece] && !service) throw new Error(`${c.id}: piece ${piece} isn't listed in pieces.mjs`);
        const at = `${c.fix.type}#${piece}`;
        const prev = fixes.get(at);
        fixes.set(at, { type: c.fix.type, id: piece, ...only(c.fix.type, platform), value: prev ? merge(prev.value, value, `${platform}:${at}`) : value });
      }
    }
    if (!c.check) continue;
    const rule = { id: c.id, title: c.title, reference: c.references[0].id, severity: c.severity, check: c.check };
    if (c.fix && !c.fix.setting) rule.remediation = { setting_type: c.fix.type, value: c.fix.value };
    rule.references = c.references;
    rules.push(rule);
  }
  return { fixes: [...fixes.values()], rules };
}

const profile = (platform, rules) => ({
  type: "desktop.compliance_profile@1",
  id: `untrusted-checks-${platform}`,
  platforms: [platform],
  value: {
    mode: "audit",
    check_interval_hours: 24,
    profile: { id: `${ID}-${platform}`, version: 1, name: `Untrusted device (${{ windows: "Windows", linux: "Linux", freebsd: "FreeBSD" }[platform]})`, benchmark: { title: "MyDM untrusted device", version: "1", profile: platform === "freebsd" ? "CIS Level 2" : "CIS Level 2 and DISA STIG" }, rules },
  },
});

// --- Windows: CIS Windows 11 Level 2, then the Windows 11 STIG ------------------------------------

const winStig = STIG_TARGETS.find((t) => t.slug === "windows11");
const windows = collect(
  "windows",
  combine([
    { controls: cisL2(windowsControls, "w"), refs: cisRefs("w") },
    { controls: stigControls(winStig, windowsControls).controls, refs: stigRefs },
  ]),
);

// --- Linux: every CIS workstation target at Level 2, then both RHEL STIGs ----------------------------
// The settings work on every distribution (a unit that isn't installed is left alone). The checks are
// written per distribution, so only those that are the same in every Linux list go in the profile.

const LINUX_TARGETS = ["uw", "ubuntu2604w", "rw", "rocky9w", "rocky10w"];
const linuxLists = LINUX_TARGETS.map((t) => ({ controls: cisL2(linuxControls, t), refs: cisRefs(t) }));
const stigLists = STIG_TARGETS.filter((t) => t.platform === "linux").map((t) => ({ controls: stigControls(t, linuxControls).controls, refs: stigRefs }));
const linuxAll = combine([...linuxLists, ...stigLists]);
const sameEverywhere = (c) =>
  [...linuxLists, ...stigLists].every(({ controls }) => {
    const mine = controls.find((x) => x.id === c.id);
    return !mine || JSON.stringify(mine.check) === JSON.stringify(c.check);
  }) && linuxLists.every(({ controls }) => controls.some((x) => x.id === c.id));
const linux = collect("linux", linuxAll.map((c) => (sameEverywhere(c) ? c : { ...c, check: null })));

// --- Android: CIS Level 2, with NIST's longer passcode history and the encryption check ------------

const androidL2 = androidTemplates().find((t) => t.id === "cis-android-l2");
const ANDROID_PIECES = {
  "android.password@1": ["untrusted-passcode", { passwordHistoryLength: 10 }],
  "android.screen_lock@1": ["untrusted-screen-lock", {}],
  "android.restrictions@1": ["untrusted-restrictions", {}],
  "android.system_update@1": ["untrusted-updates", {}],
  "android.compliance_profile@1": ["untrusted-checks-android", {}],
};
const android = androidL2.settings.map((s) => {
  const [id, extra] = ANDROID_PIECES[s.type] ?? (() => { throw new Error(`android: no piece for ${s.type}`); })();
  return { ...s, id, value: { ...s.value, ...extra } };
});
android.splice(android.length - 1, 0, { type: "mdm.disk_encryption@1", id: "untrusted-encryption", platforms: ["android"], value: { require_encryption: true } });

// --- FreeBSD: the FreeBSD templates stacked bottom to top, then CIS FreeBSD 14 Level 2 -------------
// Basic hardening, the pf firewall (inbound SSH only), automatic updates; on top the CIS Level 2
// values, which win where both set one (they are the stricter). The checks are the compliance
// baseline's and the CIS Level 2 profile's (CIS's where both have a rule). Run ../cis/build.mjs first.

const readTemplate = (id) => JSON.parse(readFileSync(join(out, `${id}.json`), "utf8"));
const FREEBSD_PIECES = {
  "freebsd.sysctl@1": "untrusted-freebsd-kernel",
  "freebsd.rc_conf@1": "untrusted-freebsd-services",
  "freebsd.pf@1": "untrusted-freebsd-firewall",
  "freebsd.updates@1": "untrusted-freebsd-updates",
  "desktop.password@1": "untrusted-freebsd-password",
};
/** `b` over `a`: objects merge key by key, anything else is replaced by the upper layer's value. */
const over = (a, b) =>
  a && b && typeof a === "object" && typeof b === "object" && !Array.isArray(a) && !Array.isArray(b)
    ? Object.fromEntries([...new Set([...Object.keys(a), ...Object.keys(b)])].map((k) => [k, k in b ? (k in a ? over(a[k], b[k]) : b[k]) : a[k]]))
    : b ?? a;
const freebsdFixes = new Map();
const freebsdRules = new Map();
for (const id of ["freebsd-hardening", "freebsd-firewall", "freebsd-automatic-updates", "freebsd-compliance-baseline", "cis-freebsd14-l2"]) {
  for (const s of readTemplate(id).settings) {
    if (s.type === "desktop.compliance_profile@1") {
      for (const r of s.value.profile.rules) freebsdRules.set(r.id, r);
      continue;
    }
    const piece = FREEBSD_PIECES[s.type] ?? (() => { throw new Error(`freebsd (${id}): no piece for ${s.type}`); })();
    const prev = freebsdFixes.get(piece);
    freebsdFixes.set(piece, { type: s.type, id: piece, ...only(s.type, "freebsd"), value: prev ? over(prev.value, s.value) : s.value });
  }
}
const freebsd = { fixes: [...freebsdFixes.values()], rules: [...freebsdRules.values()] };

// --- The template -----------------------------------------------------------------------------------

// The network troubleshooter with its defaults (every step on, each one can be turned off by an
// exception): a device this locked down is the one most likely to lose MyDM
// (docs/design/network-troubleshooter.md).
const recovery = { type: "mdm.network_recovery@1", id: "untrusted-network-recovery", platforms: ["windows", "linux", "freebsd", "android"], value: {} };
const settings = [...windows.fixes, profile("windows", windows.rules), ...linux.fixes, profile("linux", linux.rules), ...freebsd.fixes, profile("freebsd", freebsd.rules), ...android, recovery];
const pieces = new Set(settings.map((s) => s.id));
for (const p of Object.keys(PIECES)) if (!pieces.has(p)) throw new Error(`pieces.mjs lists ${p}, which no setting uses`);

const template = {
  template_format: 1,
  id: ID,
  name: "Untrusted device (full hardening)",
  description:
    `Everything MyDM can lock down, for a device you don't trust yet: Windows gets CIS Level 2 and the DISA STIG together (${windows.rules.length} checks), Linux every CIS Level 2 workstation rule and the RHEL STIGs (${linux.rules.length} checks that are the same on every distribution), FreeBSD the FreeBSD templates stacked with CIS FreeBSD 14 Level 2 on top (${freebsd.rules.length} checks), Android CIS Level 2 with encryption required. ` +
    `Remote access, file sharing, printing, Bluetooth, the camera, location, removable storage and most services are off, and FIPS mode and Credential Guard are on (turning Credential Guard off later needs someone at the PC).${serviceNote(true, true)} ` +
    `The settings come in small pieces, one per area (Remote Desktop, printing, each service...). To give devices something back, build a stacked policy on this template and add exceptions with a reason: a piece removed, a field changed, or single entries of a list taken out; the checks an exception relaxes are turned off by themselves, and the stack follows new versions of the template when you refresh it. MyDM's own connection stays open whatever is locked down, and the network troubleshooter relaxes pieces for a while if a device loses MyDM. ` +
    `Titles and checks are MyDM's own and name their CIS and STIG numbers. Not produced, certified or endorsed by CIS or DISA. Expect most things to stop working: start on a test group.`,
  category: "Security",
  platforms: ["windows", "linux", "freebsd", "android"],
  settings,
};

const file = join(out, `${ID}.json`);
const text = JSON.stringify(template, null, 2) + "\n";
if (process.argv.includes("--check")) {
  if (!existsSync(file) || readFileSync(file, "utf8").replace(/\r\n/g, "\n") !== text) {
    console.error(`Out of date (run node schema/templates/untrusted/build.mjs): ${file}`);
    process.exit(1);
  }
} else {
  writeFileSync(file, text);
  console.log(`${ID}: ${settings.length} settings in ${pieces.size} pieces; ${windows.rules.length} Windows, ${linux.rules.length} Linux and ${freebsd.rules.length} FreeBSD checks`);
}
