// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The certificate field of the CA certificate settings (x-editor "certificate"): import a file or
// paste it. The name is the certificate's own (docs/design/built-in-certificate-authority.md,
// "Certificate names"): shown here from POST /certificates/inspect, filled in at publish.
import { useEffect, useState } from "react";
import type { JsonSchema } from "./api";
import { type Found, fromText, type Picked } from "./certificateFile";
import { CertificateImport } from "./certificateImport";
import { type Inspected, inspect } from "./certificateInspect";
import { fmtDate, t } from "./i18n";
import { Note } from "./ui";

export function CertificateField({
  schema,
  value,
  onChange,
  onImport,
  asRoot,
  required,
}: {
  schema: JsonSchema;
  value: unknown;
  onChange: (v: string | undefined) => void;
  /** An imported certificate, where the setting also says which store it goes to. */
  onImport?: (f: Found) => void;
  /** It goes to the root store and "Trust it anyway" isn't ticked. */
  asRoot?: boolean;
  required?: boolean;
}) {
  const x509 = typeof value === "string" ? value : "";
  const [problem, setProblem] = useState<string | null>(null);
  const [read, setRead] = useState<{ of: string; cert?: Inspected; error?: string } | null>(null);

  useEffect(() => {
    if (!x509) return;
    let gone = false;
    const timer = setTimeout(() => {
      inspect(x509)
        .then((cert) => !gone && setRead({ of: x509, cert }))
        .catch((e: Error) => !gone && setRead({ of: x509, error: e.message }));
    }, 300);
    return () => {
      gone = true;
      clearTimeout(timer);
    };
  }, [x509]);

  const take = (p: Picked) => {
    if ("problem" in p) {
      setProblem(p.problem === "several" ? t("This holds several certificates. Save them as a file and import it.") : t("There is no certificate in this."));
      return;
    }
    setProblem(null);
    onChange(p.x509 || undefined);
  };
  // What was read belongs to the certificate it was read from, never to one chosen since.
  const now = read?.of === x509 ? read : null;

  return (
    <div className="field">
      <span className="label">
        {schema.title}
        {required ? " *" : ""}
        {schema.description && <small className="hint">{schema.description}</small>}
      </span>
      <div className="field-body">
        {now?.cert && (
          <p>
            <strong>{now.cert.name}</strong>
            <br />
            <span className="small-text">
              {t("Valid until")} {fmtDate(now.cert.not_after)} · <span className="mono">{now.cert.sha256.slice(0, 12)}</span>
            </span>
          </p>
        )}
        <textarea
          className="mono"
          rows={4}
          style={{ width: "100%" }}
          spellCheck={false}
          aria-label={schema.title}
          value={x509}
          onChange={(e) => take(fromText(e.target.value))}
        />
        <CertificateImport
          have={[]}
          room={1}
          one
          onAdd={([c]) => {
            setProblem(null);
            if (onImport) onImport(c);
            else onChange(c.x509);
          }}
        />
        {problem && <Note tone="bad">{problem}</Note>}
        {now?.error && <Note tone="bad">{now.error}</Note>}
        {now?.cert && !now.cert.is_ca && <Note tone="bad">{t("This is not a CA certificate. Use the certificate of the CA that issued it.")}</Note>}
        {asRoot && now?.cert?.is_ca && now.cert.self_signed === false && (
          <Note tone="bad">
            {t("This is not a self-signed root. Choose the intermediate store, or tick “Trust it anyway” to trust it as a root on purpose. If this policy already has it, it keeps working.")}
          </Note>
        )}
      </div>
    </div>
  );
}
