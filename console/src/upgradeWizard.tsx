// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The upgrade wizard (docs/design/key-setup-and-upgrade-wizards.md, Part 2): after a server upgrade,
// or while a check needs attention, Owners and Admins see a banner on every page. Settings → MyDM
// updates → After the upgrade shows the checks and the upgrade notes between the version that ran
// before and this one (GET /api/v1/upgrade, from docs/UPGRADING.md built into mdm-api). "Done"
// records that the notes were read (POST /api/v1/upgrade/acknowledge); "Later" hides the banner
// until the next sign-in.
import { useEffect, useState } from "react";
import { CircleAlert, CircleCheck, Rocket } from "lucide-react";
import { api } from "./api";
import { hasButton, mayOpenFix } from "./fixSections";
import { t } from "./i18n";
import { inline, NoteList, noteItems } from "./noteText";
import { Note, Section } from "./ui";

export interface Check {
  id: string;
  since: string;
  title: string;
  link: string;
  state: "ok" | "needs_attention" | "not_applicable" | string;
  what?: string;
  /** What its Fix it section works from (fixSections.tsx); which fields depends on the check. */
  fix?: {
    mismatch?: boolean;
    sha256?: string | null;
    intermediates?: { role: string; key_type: string }[];
    old_root?: boolean;
    rsa_root_missing?: boolean;
    hosts?: string[];
    packages?: string[];
    variables?: { env: string; title: string }[];
  };
}
export interface NoteSection {
  title: string;
  items: string[];
}
export interface Upgrade {
  current: { version: string; first_started_at: string };
  previous: { version: string } | null;
  downgrade: boolean;
  acknowledged: boolean;
  show: boolean;
  checks: Check[];
  sections: NoteSection[];
}

const LATER = "mydm-upgrade-later";

/** The banner on every page; hidden for this sign-in after "Later". */
export function UpgradeBanner({ route }: { route: string }) {
  const [u, setU] = useState<Upgrade | null>(null);
  const [later, setLater] = useState(() => sessionStorage.getItem(LATER) === "1");
  useEffect(() => {
    api.get<Upgrade>("/upgrade").then(setU, () => setU(null));
  }, [route]);
  if (!u || !u.show || later || route.startsWith("settings/upgrade")) return null;
  const attention = u.checks.filter((c) => c.state === "needs_attention").length;
  return (
    <Note tone={attention ? "bad" : "info"}>
      {!u.acknowledged
        ? u.previous
          ? t("MyDM was updated from {from} to {to}.", { from: u.previous.version, to: u.current.version })
          : t("MyDM {to} is running.", { to: u.current.version })
        : t("Some settings need attention.")}{" "}
      <a href="#/settings/upgrade">{t("See what to do")}</a>{" "}
      <button
        className="link"
        onClick={() => {
          sessionStorage.setItem(LATER, "1");
          setLater(true);
        }}
      >
        {t("Later")}
      </button>
    </Note>
  );
}

/** The checks and the notes, under Settings. */
export function UpgradeNotes({ canAcknowledge, can = () => true }: { canAcknowledge: boolean; can?: (perm: string) => boolean }) {
  const [u, setU] = useState<Upgrade | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const load = () => api.get<Upgrade>("/upgrade").then(setU, (e) => setErr((e as Error).message));
  useEffect(() => void load(), []);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!u) return <p className="muted">{t("Loading…")}</p>;
  const done = async () => {
    try {
      await api.post("/upgrade/acknowledge");
      sessionStorage.removeItem(LATER);
      await load();
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  const shown = u.checks.filter((c) => c.state !== "not_applicable");
  return (
    <>
      <Section title={t("After the upgrade")} icon={Rocket}>
        <p>
          {u.previous
            ? t("This server runs {to}; before, it ran {from}.", { to: u.current.version, from: u.previous.version })
            : t("This server runs {to}.", { to: u.current.version })}
        </p>
        {u.downgrade && <Note tone="bad">{t("This is an older release than the one that ran before. Check the notes below for what rolling back needs.")}</Note>}
        <ul className="checks">
          {shown.map((c) => (
            <li key={c.id}>
              {c.state === "ok" ? <CircleCheck size={16} aria-hidden="true" /> : <CircleAlert size={16} aria-hidden="true" />} {c.title}
              {c.state === "needs_attention" && (
                <>
                  {": "}
                  {inline(c.what ?? "")}{" "}
                  {mayOpenFix(c.link, can) ? <a href={c.link}>{c.id === "company_admin" ? t("Review and publish") : hasButton(c) ? t("Fix it") : t("What to do")}</a> : <span className="muted">{t("Your role can't do this. Ask an Owner.")}</span>}
                </>
              )}
            </li>
          ))}
        </ul>
        {canAcknowledge && !u.acknowledged && (
          <button className="primary" onClick={done}>
            {t("Done, I've read the notes")}
          </button>
        )}
      </Section>
      {u.sections.map((s) => (
        <Section key={s.title} title={s.title}>
          <NoteList items={noteItems(s.items.join("\n"))} />
        </Section>
      ))}
    </>
  );
}
