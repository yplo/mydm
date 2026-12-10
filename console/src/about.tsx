// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// About MyDM: version, copyright, licence and links to the project. NOTICE's GPL-3.0 section 7(b)
// terms ask legal notices to name MyDM with its link, so a server renamed on the Settings page
// (branding.product_name) still says "Based on MyDM" here and on the sign-in page.
import { useEffect, useState } from "react";
import { Braces, ExternalLink, Info } from "lucide-react";
import { api } from "./api";
import { productName, useBranding } from "./branding";
import { t } from "./i18n";
import { Note, Section } from "./ui";

export const PROJECT_URL = "https://github.com/yplo/mydm";
export const COPYRIGHT = "© 2026 MyDM contributors"; // i18n-ignore
export const LICENCE = "LGPL-3.0-only"; // i18n-ignore

/** The project's links, all on GitHub. */
export function aboutLinks(): [string, string][] {
  return [
    [t("Source code"), PROJECT_URL],
    [t("License"), `${PROJECT_URL}/blob/main/LICENSE`],
    [t("Copyright and attribution notice (NOTICE)"), `${PROJECT_URL}/blob/main/NOTICE`],
    [t("Release notes and downloads"), `${PROJECT_URL}/releases`],
    [t("Report a problem"), `${PROJECT_URL}/issues`],
  ];
}

/** "MyDM", or "<name>, based on MyDM" when the server is branded under another name. */
export function attribution(name: string): string {
  return name === "MyDM" ? "MyDM" : t("{name}, based on MyDM", { name });
}

export function AboutPage() {
  const b = useBranding();
  const [running, setRunning] = useState<string | null>(null);
  const [demo, setDemo] = useState(false);
  useEffect(() => {
    // Every role may read it (setting.view); an older server without the endpoint shows no version.
    api
      .get<{ running?: string }>("/server-update")
      .then((r) => setRunning(r.running ?? null))
      .catch(() => setRunning(null));
    // Demo servers run on DEMO signing keys and a DEMO root CA (README "Trying it out: demo
    // mode"); an older server without the endpoint shows nothing.
    api
      .get<{ demo_keys?: boolean }>("/setup")
      .then((r) => setDemo(r.demo_keys === true))
      .catch(() => setDemo(false));
  }, []);
  return (
    <>
      <Section title={attribution(productName(b))} icon={Info}>
        <p>{t("Self-hosted, offline-first device management for Windows, Linux and Android.")}</p>
        {demo && (
          <Note tone="bad">
            {t("This is a demo server. It runs on demo signing keys and a demo root CA whose private halves are stored on the server: never enroll real devices or expose it to the internet. Start a new installation without MDM_DEMO for real use.")}
          </Note>
        )}
        <dl className="kv">
          {running && (
            <div>
              <dt>{t("Server version")}</dt>
              <dd className="mono">{running}</dd>
            </div>
          )}
          <div>
            <dt>{t("Copyright")}</dt>
            <dd>{COPYRIGHT}</dd>
          </div>
          <div>
            <dt>{t("License")}</dt>
            <dd>
              {LICENCE} {t("with additional attribution terms under GPL-3.0 section 7(b)")}
            </dd>
          </div>
        </dl>
      </Section>
      <Section title={t("For scripts and integrations")} icon={Braces}>
        <p>
          <a href="#/api-docs">{t("API documentation")}</a>
        </p>
      </Section>
      <Section title={t("Links")} icon={ExternalLink}>
        <ul className="about-links">
          {aboutLinks().map(([label, href]) => (
            <li key={href}>
              <a href={href} target="_blank" rel="noreferrer noopener">
                {label}
              </a>{" "}
              <span className="muted small mono">{href.replace("https://", "")}</span>
            </li>
          ))}
        </ul>
        <p className="small muted">{t("The license lets you use, change and share MyDM. Copies and changed versions must keep the copyright notices and NOTICE, and name MyDM with this link in any legal notices they show.")}</p>
      </Section>
    </>
  );
}

/** One line under every sign-in step: what the server runs and where it comes from. */
export function SignInAbout({ name }: { name: string }) {
  return (
    <p className="small muted signin-about">
      <a href={PROJECT_URL} target="_blank" rel="noreferrer noopener">
        {attribution(name)}
      </a>
      {" · "}
      {COPYRIGHT}
      {" · "}
      {LICENCE}
    </p>
  );
}
