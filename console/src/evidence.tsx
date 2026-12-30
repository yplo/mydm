// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Signed compliance evidence reports (docs/design/compliance-configuration.md, "Signed evidence
// reports"; contract §30): a zip with each device's latest rule results, signed by the server's
// command key, that auditors check offline with `mydmctl compliance verify-evidence` and the
// tenant's trust root.
import { useState } from "react";
import { Download, FileCheck } from "lucide-react";
import { type Group, postBlob, type SigningKey } from "./api";
import { download } from "./sheet";
import { fail, type Flash, Msg, useLoad } from "./pages";
import { Note, Section } from "./ui";
import { t } from "./i18n";
import { frameworkLabel, type FrameworkSummary } from "./frameworks";
import { KnownPicker } from "./knownPicker";
import { CopyButton } from "./copy";

interface Key extends SigningKey {
  public_key?: string;
}

/** The command line an auditor runs, with the active trust roots. */
export function verifyCommand(keys: Key[]): string {
  const roots = keys.filter((k) => k.role === "trust_root" && k.status === "active" && (k.algorithm ?? "ed25519") === "ed25519" && k.public_key);
  const args = roots.map((k) => `--root ${k.kid}:${k.public_key}`).join(" "); // i18n-ignore
  return `mydmctl compliance verify-evidence <report.zip> ${args || "--root <kid>:<public key>"}`; // i18n-ignore
}

export function Evidence() {
  const [groups] = useLoad<Group[]>("/device-groups");
  const [fw] = useLoad<{ items: FrameworkSummary[] }>("/compliance/frameworks");
  const [keys] = useLoad<Key[]>("/keys");
  const [group, setGroup] = useState("");
  const [profile, setProfile] = useState("");
  const [framework, setFramework] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const groupList = groups ?? [];
  const keyList = keys ?? [];
  const frameworks = [...new Set((fw?.items ?? []).map((f) => f.framework))].sort();

  async function make() {
    setBusy(true);
    setMsg(null);
    try {
      const body: Record<string, string> = {};
      if (group) body.group_id = group;
      if (profile.trim()) body.profile_id = profile.trim();
      if (framework) body.framework = framework;
      const blob = await postBlob("/compliance/evidence", body);
      const stamp = new Date().toISOString().replace(/[-:]/g, "").slice(0, 15); // i18n-ignore
      download(`mydm-compliance-evidence-${stamp}.zip`, blob, "application/zip"); // i18n-ignore
      setMsg(t("Report downloaded."));
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section title={t("Signed evidence report")} icon={FileCheck}>
      <p className="muted">
        {t(
          "A zip for auditors with each device's latest result of every compliance rule (results.csv), signed by this server. Auditors check it on their own computer, without signing in, against your trust root public key, which you give them yourself. A changed, missing or added file fails the check. Every report is recorded in the audit log.",
        )}
      </p>
      <label className="field">
        <span className="label">{t("Device group")}</span>
        <select value={group} onChange={(e) => setGroup(e.target.value)}>
          <option value="">{t("All groups")}</option>
          {groupList.map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
      </label>
      <label className="field">
        <span className="label">{t("Framework")}</span>
        <select value={framework} onChange={(e) => setFramework(e.target.value)}>
          <option value="">{t("All rules")}</option>
          {frameworks.map((f) => (
            <option key={f} value={f}>
              {frameworkLabel(f)}
            </option>
          ))}
        </select>
      </label>
      <label className="field">
        <span className="label">{t("Profile ID (optional)")}</span>
        <KnownPicker source="compliance_profile" none={t("Every profile")} value={profile} onChange={setProfile} />
      </label>
      <div className="row">
        <button className="primary" disabled={busy} onClick={make}>
          <Download size={16} aria-hidden="true" /> {t("Download signed report")}
        </button>
      </div>
      <Msg msg={msg} />
      <Note>
        {t("Auditors check a report with the MyDM command line, offline:")}
        <pre className="mono">{verifyCommand(keyList)}</pre>
        <CopyButton text={verifyCommand(keyList)} />
        {t("Hand over the trust root public key through a channel you trust, not with the report.")}
      </Note>
    </Section>
  );
}
