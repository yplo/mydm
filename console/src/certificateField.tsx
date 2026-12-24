// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The certificate field of the CA certificate settings (x-editor "certificate"): choose a file or
// paste it. The name is the certificate's own (docs/design/built-in-certificate-authority.md,
// "Certificate names"): shown here from POST /certificates/inspect, filled in at publish.
import { useEffect, useRef, useState } from "react";
import { Upload } from "lucide-react";
import { api, type JsonSchema } from "./api";
import { fromFile, fromText, type Picked } from "./certificateFile";
import { fmtDate, t } from "./i18n";
import { Note } from "./ui";

interface Inspected {
  name: string;
  issuer: string;
  sha256: string;
  not_after: string | null;
  is_ca: boolean;
}

export function CertificateField({
  schema,
  value,
  onChange,
  required,
}: {
  schema: JsonSchema;
  value: unknown;
  onChange: (v: string | undefined) => void;
  required?: boolean;
}) {
  const x509 = typeof value === "string" ? value : "";
  const [problem, setProblem] = useState<string | null>(null);
  const [read, setRead] = useState<{ of: string; cert?: Inspected; error?: string } | null>(null);
  const file = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!x509) return;
    let gone = false;
    const timer = setTimeout(() => {
      api
        .post<Inspected>("/certificates/inspect", { x509 })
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
      setProblem(p.problem === "several" ? t("This holds several certificates. Add them one at a time.") : t("There is no certificate in this."));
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
        <button type="button" onClick={() => file.current?.click()}>
          <Upload size={14} aria-hidden="true" /> {t("Choose a certificate file")}
        </button>
        <input
          ref={file}
          type="file"
          hidden
          accept=".pem,.crt,.cer,.der"
          onChange={async (e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (!f) return;
            // A certificate is a few kB: don't read a large file picked by mistake.
            take(f.size > 1 << 20 ? { problem: "none" } : fromFile(new Uint8Array(await f.arrayBuffer())));
          }}
        />
        {problem && <Note tone="bad">{problem}</Note>}
        {now?.error && <Note tone="bad">{now.error}</Note>}
        {now?.cert && !now.cert.is_ca && <Note tone="bad">{t("This is not a CA certificate. Use the certificate of the CA that issued it.")}</Note>}
      </div>
    </div>
  );
}
