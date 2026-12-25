// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Import from file for CA certificates (docs/design/built-in-certificate-authority.md, "Import from
// file"): PEM, CRT, CER, DER, P12 and PFX files, read in this tab by the ceremony module. It shows
// what the file holds and adds only what the person confirms. Neither a P12 file's password nor its
// private key is kept or sent; the server is asked only about the CA certificates themselves.
import { useRef, useState } from "react";
import { type Inspected, inspect } from "./certificateInspect";
import { type Found, foundIn } from "./certificateFile";
import { readCertificates } from "./caFiles";
import { CaFilePicker } from "./caFormats";
import { fmtDate, t } from "./i18n";
import { Note } from "./ui";

interface Row extends Found {
  cert?: Inspected;
  error?: string;
}

export function CertificateImport({
  have,
  room,
  one,
  onAdd,
}: {
  /** Certificates the setting has already. */
  have: string[];
  /** How many more fit. */
  room: number;
  /** The setting holds a single certificate: the person picks which. */
  one?: boolean;
  onAdd: (certs: Found[]) => void;
}) {
  const [rows, setRows] = useState<Row[] | null>(null);
  const [reading, setReading] = useState(false);
  // An answer about an earlier file must not show under a later one.
  const turn = useRef(0);

  const look = async (found: Found[]) => {
    const mine = ++turn.current;
    setRows(null);
    setReading(true);
    const read = await Promise.all(
      found.map(async (f): Promise<Row> => {
        if (f.skip === "not_ca") return f;
        try {
          return { ...f, cert: await inspect(f.x509) };
        } catch (e) {
          return { ...f, error: (e as Error).message };
        }
      }),
    );
    if (mine !== turn.current) return;
    setReading(false);
    setRows(read);
  };
  const close = () => {
    turn.current++;
    setReading(false);
    setRows(null);
  };
  const take = (certs: Row[]) => {
    onAdd(certs.map(({ x509, sha256, subject, store }) => ({ x509, sha256, subject, store })));
    close();
  };
  const usable = (rows ?? []).filter((r) => !r.skip && r.cert);

  return (
    <div>
      <CaFilePicker label={t("Import from file")} read={(c, file, password) => void look(foundIn(readCertificates(c, file, password), have))} />
      <small className="hint">{t("PEM, CRT, CER, DER, P12 or PFX. The file is read in this browser: its password and private key are never sent or saved.")}</small>
      {reading && <p className="muted">{t("Loading…")}</p>}
      {rows && (
        <div className="list-item">
          <ul>
            {rows.map((r) => (
              <li key={r.sha256}>
                <strong>{r.cert?.name ?? r.subject}</strong>
                <br />
                <span className="small-text">
                  {r.skip === "not_ca" ? t("Left out: not a CA certificate") : r.store === "root" ? t("Root CA") : t("Intermediate CA")}
                  {r.skip === "have" && <> · {t("Left out: already in the list")}</>}
                  {r.cert && (
                    <>
                      {" "}
                      · {t("Valid until")} {fmtDate(r.cert.not_after)}
                    </>
                  )}{" "}
                  · <span className="mono">{r.sha256.slice(0, 12)}</span>
                </span>
                {r.error && <Note tone="bad">{r.error}</Note>}
                {one && usable.length > 1 && usable.includes(r) && (
                  <div className="buttons">
                    <button type="button" onClick={() => take([r])}>
                      {t("Use this certificate")}
                    </button>
                  </div>
                )}
              </li>
            ))}
          </ul>
          {usable.length === 0 && <Note>{t("There is no CA certificate to add in this file.")}</Note>}
          {!one && usable.length > room && <Note tone="bad">{t("Too many certificates: {v1} more fit in this setting.", { v1: room })}</Note>}
          <div className="buttons">
            {(one ? usable.length === 1 : usable.length > 0 && usable.length <= room) && (
              <button type="button" className="primary" onClick={() => take(usable)}>
                {one ? t("Use this certificate") : t("Add to the list")}
              </button>
            )}
            <button type="button" onClick={close}>
              {t("Cancel")}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
