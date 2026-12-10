// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Add a driver by hand on the Driver updates page: choose the .cab, the server checks its signature
// and reads its INF files (POST /drivers/inspect), the admin looks over what was read and adds it
// (POST /drivers/manual). For air-gapped sites, or while catalog lookups can't run.

import { useState } from "react";
import { ExternalLink, Plus, Upload } from "lucide-react";
import { api } from "./api";
import { formatBytes } from "./readable";
import { Note, Section } from "./ui";
import { t, tj, tn } from "./i18n";

/** What the server read from the package. */
export interface Inspected {
  sha256: string;
  size: number;
  signer: string;
  signed_at?: string | null;
  package: {
    title?: string | null;
    class?: string | null;
    provider?: string | null;
    version?: string | null;
    date?: string | null;
    architectures: string[];
    hardware_ids: string[];
    infs: string[];
  };
  hardware_ids_total: number;
  devices: { fitting: number; needing?: number | null };
  existing: { update_id: string; title: string; version?: string | null }[];
}

export interface DriverForm {
  title: string;
  version: string;
  ids: string;
  provider: string;
  cls: string;
}

const MAX_IDS = 2000;

/** The IDs typed or pasted, one per line (commas and semicolons separate too), without repeats. */
export function hardwareIds(text: string): string[] {
  const seen = new Map<string, string>();
  for (const s of text.split(/[\n,;]+/)) {
    const id = s.trim();
    if (id && !seen.has(id.toUpperCase())) seen.set(id.toUpperCase(), id);
  }
  return [...seen.values()];
}

/** What is wrong with each field, with the same rules as the server. */
export function problems(f: DriverForm): Partial<Record<keyof DriverForm, string>> {
  const out: Partial<Record<keyof DriverForm, string>> = {};
  if (!f.title.trim()) out.title = t("Enter a name.");
  if (!/^\d{1,10}(\.\d{1,10}){0,3}$/.test(f.version.trim())) out.version = t("Enter the driver's version: up to four numbers with dots, such as 12.19.2.68.");
  const ids = hardwareIds(f.ids);
  const bad = ids.find((i) => i.length < 3 || i.length > 400 || !i.includes("\\"));
  if (ids.length === 0) out.ids = t("Enter at least one hardware ID.");
  else if (bad) out.ids = t("“{id}” isn't a hardware ID.", { id: bad.slice(0, 60) });
  else if (ids.length > MAX_IDS) out.ids = t("At most {n} hardware IDs.", { n: MAX_IDS });
  return out;
}

const PROCESSORS: Record<string, string> = { AMD64: "x64", ARM64: "Arm64", X86: "x86" }; // i18n-ignore

export function AddDriver({ maxFile, onAdded, onClose }: { maxFile: number; onAdded: (title: string) => void; onClose: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [phase, setPhase] = useState<"idle" | "upload" | "read" | "add">("idle");
  const [read, setRead] = useState<Inspected | null>(null);
  const [f, setF] = useState<DriverForm>({ title: "", version: "", ids: "", provider: "", cls: "" });
  const [tried, setTried] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const wrong = tried ? problems(f) : {};
  const busy = phase !== "idle";

  const pick = async (chosen?: File) => {
    if (!chosen) return;
    setFile(chosen);
    setRead(null);
    setErr(null);
    setTried(false);
    if (!/\.cab$/i.test(chosen.name)) {
      setErr(t("{file} isn't a .cab file. Look the driver up in the Microsoft Update Catalog and download it there.", { file: chosen.name }));
      return;
    }
    if (maxFile > 0 && chosen.size > maxFile) {
      setErr(t("{file} is {size}, larger than the largest driver file allowed ({max}; Settings, Driver updates).", { file: chosen.name, size: formatBytes(chosen.size), max: formatBytes(maxFile) }));
      return;
    }
    try {
      setPhase("upload");
      const blob = await api.upload<{ sha256: string }>("/content", chosen);
      setPhase("read");
      const r = await api.post<Inspected>("/drivers/inspect", { sha256: blob.sha256 });
      const p = r.package;
      setF({ title: p.title ?? "", version: p.version ?? "", ids: p.hardware_ids.join("\n"), provider: p.provider ?? "", cls: p.class ?? "" });
      setRead(r);
    } catch (x) {
      setErr((x as Error).message);
    }
    setPhase("idle");
  };

  const add = async () => {
    setTried(true);
    if (!read || Object.keys(problems(f)).length > 0) return;
    setPhase("add");
    setErr(null);
    const version = f.version.trim();
    try {
      await api.post("/drivers/manual", {
        sha256: read.sha256,
        title: f.title.trim(),
        version,
        // The date belongs to the version the package names.
        version_date: version === read.package.version ? (read.package.date ?? null) : null,
        hardware_ids: hardwareIds(f.ids),
        provider: f.provider.trim() || null,
        driver_class: f.cls.trim() || null,
        architectures: read.package.architectures,
      });
      onAdded(f.title.trim());
    } catch (x) {
      setErr((x as Error).message);
      setPhase("idle");
    }
  };

  const field = (key: keyof DriverForm, label: string, extra?: { placeholder?: string; wide?: boolean; required?: boolean; max?: number }) => (
    <label className={extra?.wide ? "wide" : undefined}>
      <span>{extra?.required ? `${label} *` : label}</span>
      <input
        value={f[key]}
        placeholder={extra?.placeholder}
        maxLength={extra?.max ?? 200}
        className={wrong[key] ? "bad" : undefined}
        aria-invalid={!!wrong[key]}
        onChange={(e) => setF({ ...f, [key]: e.target.value })}
      />
      {wrong[key] && <span className="error small-text">{wrong[key]}</span>}
    </label>
  );
  const unchanged = read !== null && f.version.trim() === (read.package.version ?? "") && f.ids === read.package.hardware_ids.join("\n");
  const count = hardwareIds(f.ids).length;

  return (
    <Section title={t("Add a driver by hand")} icon={Plus}>
      <p className="hint">
        {tj("Choose a driver package (.cab) from the {catalog}. MyDM checks that Microsoft signed it and reads its name, version and hardware IDs. Makers' own downloads (.exe, .zip) can't be used.", {
          catalog: (
            <a href="https://www.catalog.update.microsoft.com/" target="_blank" rel="noreferrer">
              {"Microsoft Update Catalog" /* i18n-ignore */} <ExternalLink size={12} aria-hidden="true" />
            </a>
          ),
        })}
      </p>
      <div className="row">
        <label className={read || busy ? "button" : "button primary"}>
          <Upload size={16} aria-hidden="true" /> {file ? t("Choose another file") : t("Choose a .cab file")}
          <input
            type="file"
            accept=".cab"
            hidden
            disabled={busy}
            onChange={(e) => {
              const chosen = e.target.files?.[0];
              // So the same file can be chosen again after an error.
              e.target.value = "";
              pick(chosen);
            }}
          />
        </label>
        {file && (
          <span className="mono">
            {file.name} ({formatBytes(file.size)})
          </span>
        )}
        {!read && (
          <button disabled={busy} onClick={onClose}>
            {t("Cancel")}
          </button>
        )}
      </div>
      {(phase === "upload" || phase === "read") && (
        <div className="refresh-progress" role="status">
          <progress aria-hidden="true" />
          <span className="muted">{phase === "upload" ? t("Uploading…") : t("Checking the signature and reading the package…")}</span>
        </div>
      )}
      {read && (
        <>
          {read.existing.length > 0 && (
            <Note>{t("This file was added before as {name}. Adding it again makes a second entry.", { name: read.existing.map((e) => [e.title, e.version].filter(Boolean).join(" ")).join(", ") })}</Note>
          )}
          <Note tone="ok">
            {read.signed_at
              ? t("Signed by {signer} on {date}.", { signer: read.signer, date: new Date(read.signed_at).toLocaleDateString() })
              : t("Signed by {signer}.", { signer: read.signer })}{" "}
            {read.package.architectures.length > 0 && t("For {processors} PCs.", { processors: read.package.architectures.map((a) => PROCESSORS[a] ?? a).join(", ") })}{" "}
            {unchanged &&
              read.package.hardware_ids.length > 0 &&
              (read.devices.fitting === 0
                ? t("No device reports this hardware yet.")
                : tn(read.devices.fitting, "{n} device has this hardware; {needing} would get it as an update.", "{n} devices have this hardware; {needing} would get it as an update.", {
                    needing: read.devices.needing ?? 0,
                  }))}
          </Note>
          {read.hardware_ids_total === 0 && <Note>{t("The package doesn't list its hardware IDs: enter them below. Device Manager shows them under Details, Hardware Ids.")}</Note>}
          {read.hardware_ids_total > read.package.hardware_ids.length && (
            <Note>{t("The package lists {total} hardware IDs; the first {n} are used, those your devices report first.", { total: read.hardware_ids_total, n: read.package.hardware_ids.length })}</Note>
          )}
          <div className="form-grid">
            {field("title", t("Name"), { wide: true, required: true, max: 500 })}
            {field("version", t("Version"), { placeholder: "12.19.2.68", required: true })}
            {field("provider", t("Provider"), { placeholder: "Intel" /* i18n-ignore */ })}
            {field("cls", t("Driver class"), { placeholder: "Net" /* i18n-ignore */ })}
            <label className="wide">
              <span>
                {t("Hardware IDs, one per line")} * {count > 0 && <span className="muted">({count})</span>}
              </span>
              <textarea
                className={wrong.ids ? "mono bad" : "mono"}
                rows={Math.min(10, Math.max(3, count + 1))}
                spellCheck={false}
                aria-invalid={!!wrong.ids}
                value={f.ids}
                placeholder={"PCI\\VEN_8086&DEV_15BB" /* i18n-ignore */}
                onChange={(e) => setF({ ...f, ids: e.target.value })}
              />
              {wrong.ids && <span className="error small-text">{wrong.ids}</span>}
              <span className="hint">{t("Only PCs with one of these are offered the driver.")}</span>
            </label>
          </div>
          <div className="row">
            <button className="primary" disabled={busy} onClick={add}>
              <Plus size={16} aria-hidden="true" /> {phase === "add" ? t("Adding…") : t("Add driver")}
            </button>
            <button disabled={busy} onClick={onClose}>
              {t("Cancel")}
            </button>
          </div>
        </>
      )}
      {err && <Note tone="bad">{err}</Note>}
    </Section>
  );
}
