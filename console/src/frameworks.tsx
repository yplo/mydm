// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Compliance by framework and the import of Microsoft's security baselines (PLAN.md, "Compliance
// configuration", Microsoft security baselines): devices passing, failing and not reporting per
// framework release, the controls failing most with an export for review, and a Security
// Compliance Toolkit zip turned into a policy. Devices that report nothing are "not reporting",
// never failing (owner rule: new features never break older agents).
import { Fragment, useState } from "react";
import {
  ClipboardCheck,
  Download,
  FileUp,
  Library,
  ShieldQuestion,
} from "lucide-react";
import { api, type Policy } from "./api";
import { fail, type Flash, Msg, useLoad } from "./pages";
import { Empty, Note, Section, Status } from "./ui";
import { t, tn } from "./i18n";
import { Paged } from "./readable";
import { saveSheets, type Sheet } from "./sheet";
import { withSidNames } from "./sids";

type Go = (route: string) => void;

const RELEASE_EXAMPLE = "Windows 11 25H2"; // i18n-ignore

/** The release a Security Compliance Toolkit zip names in its file name: "Windows 11 v25H2 Security
 * Baseline.zip" is "Windows 11 v25H2". Empty when the name says nothing usable. */
export function releaseFromFile(name: string): string {
  return name
    .replace(/\.zip$/i, "")
    .replace(/[_]+/g, " ")
    .replace(/(?<=\w)-(?=\w)/g, " ")
    .replace(/\b(microsoft|security|baseline|baselines|final|gpo|backup)\b/gi, " ")
    .replace(/\s*[-–]\s*$/, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 100);
}

export interface FrameworkSummary {
  framework: string;
  release: string;
  devices: number;
  passing: number;
  failing: number;
  not_reporting: number;
  controls: number;
  failing_controls: number;
}

export interface ControlRow {
  release: string;
  ref_id: string;
  title: string;
  expected?: string | null;
  failing: number;
  passing: number;
  rule_ids: string[];
}

/** A framework's name as people know it; unknown ones as written. */
export function frameworkLabel(f: string): string {
  const names: Record<string, string> = {
    ms_security_baseline: t("Microsoft security baseline"),
    cis: "CIS", // i18n-ignore
    pci_dss_4: "PCI DSS 4.0", // i18n-ignore
    nist_800_53r5: "NIST SP 800-53 Rev. 5", // i18n-ignore
    nist_800_171r3: "NIST SP 800-171 Rev. 3", // i18n-ignore
    iso_27001_2022: "ISO/IEC 27001:2022", // i18n-ignore
    stig: "DISA STIG", // i18n-ignore
  };
  return names[f] ?? f;
}

/** An expectation (`{"op":"equals","value":1}`) in words. */
export function expectation(e?: string | null): string {
  if (!e) return "—";
  try {
    const x = JSON.parse(e) as Record<string, unknown>;
    const v = (k: string) => JSON.stringify(x[k]);
    switch (x.op) {
      case "equals":
        return t("= {value}", { value: v("value") });
      case "not_equals":
        return t("≠ {value}", { value: v("value") });
      case "at_least":
        return t("≥ {value}", { value: v("value") });
      case "at_most":
        return t("≤ {value}", { value: v("value") });
      case "between":
        return t("{min} to {max}", { min: v("min"), max: v("max") });
      case "absent":
        return t("not set");
      case "exists":
        return t("set");
      case "set_equals": {
        const items = (x.values as string[]) ?? [];
        return items.length ? items.join(", ") : t("no one");
      }
    }
    if ("success" in x || "failure" in x) {
      const s = x.success ? t("success") : null;
      const f = x.failure ? t("failure") : null;
      return [s, f].filter(Boolean).join(" + ") || t("no auditing");
    }
    if ("start" in x) return String(x.start);
    return e;
  } catch {
    return e;
  }
}

/** Rows for the review spreadsheet: one per control of a framework release. */
export function controlSheet(f: FrameworkSummary, rows: ControlRow[]): Sheet {
  return {
    name: frameworkLabel(f.framework).slice(0, 31),
    header: [
      t("Framework"),
      t("Release"),
      t("Control"),
      t("Title"),
      t("Expected"),
      t("Devices failing"),
      t("Devices passing"),
      t("Rules"),
    ],
    rows: rows.map((r) => [
      frameworkLabel(f.framework),
      r.release,
      r.ref_id,
      r.title,
      expectation(r.expected),
      r.failing,
      r.passing,
      r.rule_ids.join(" "),
    ]),
  };
}

function Controls({ f }: { f: FrameworkSummary }) {
  const q = `/compliance/frameworks/${encodeURIComponent(f.framework)}?release=${encodeURIComponent(f.release)}`;
  const [r, err] = useLoad<{ items: ControlRow[] }>(q);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!r) return <p className="muted">{t("Loading…")}</p>;
  if (!r.items.length)
    return <p className="muted">{t("No control fails on any device.")}</p>;
  return (
    <Paged rows={r.items} list="frameworkControls">
      {(page) => (
        <table>
          <thead>
            <tr>
              <th>{t("Control failing")}</th>
              <th>{t("Expected")}</th>
              <th>{t("Devices failing")}</th>
              <th>{t("Devices passing")}</th>
            </tr>
          </thead>
          <tbody>
            {page.map((c) => (
              <tr key={c.release + c.ref_id}>
                <td>
                  <span className="mono">{c.ref_id}</span>
                  {c.title !== c.ref_id && (
                    <div className="muted">{c.title}</div>
                  )}
                </td>
                <td className="mono">{withSidNames(expectation(c.expected))}</td>
                <td>
                  <Status value="non_compliant" label={String(c.failing)} />
                </td>
                <td>{c.passing}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Paged>
  );
}

/** Per framework release: devices passing, failing, not reporting; failing controls; export. */
export function Frameworks() {
  const [r, err] = useLoad<{ items: FrameworkSummary[] }>(
    "/compliance/frameworks",
  );
  const [open, setOpen] = useState<string | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const exportSheets = async (
    format: "xlsx" | "csv",
    only?: FrameworkSummary,
  ) => {
    setMsg(null);
    try {
      const list = only ? [only] : (r?.items ?? []);
      const sheets: Sheet[] = [];
      for (const f of list) {
        const c = await api.get<{ items: ControlRow[] }>(
          `/compliance/frameworks/${encodeURIComponent(f.framework)}?release=${encodeURIComponent(f.release)}&failing=false&limit=5000`,
        );
        sheets.push(controlSheet(f, c.items));
      }
      saveSheets(
        only ? `${only.framework}-${only.release}` : "compliance-by-framework",
        sheets,
        format,
      );
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const notReporting = r?.items.reduce((n, x) => n + x.not_reporting, 0) ?? 0;
  return (
    <Section
      title={t("By framework")}
      icon={Library}
      actions={
        r?.items.length ? (
          <>
            <button onClick={() => exportSheets("xlsx")}>
              <Download size={16} aria-hidden="true" />{" "}
              {t("Export for review (.xlsx)")}
            </button>
            <button onClick={() => exportSheets("csv")}>{t("CSV")}</button>
          </>
        ) : undefined
      }
    >
      {err && <Note tone="bad">{err}</Note>}
      <Msg msg={msg} />
      <p className="muted">
        {t(
          "Rules in compliance profiles name the controls they serve: a Microsoft security baseline setting, a CIS recommendation, a PCI DSS or NIST requirement. A device passes a framework when none of its controls fail there.",
        )}
      </p>
      {notReporting > 0 && (
        <Note>
          <ShieldQuestion size={16} aria-hidden="true" />{" "}
          {t(
            "Devices not reporting are in a group with such a profile but sent no result: the agent is too old to test profiles or hasn't run yet. They are never counted as failing.",
          )}
        </Note>
      )}
      {r && !r.items.length ? (
        <Empty icon={Library}>
          {t(
            "No framework results yet. Start from a Microsoft baseline or CIS template on the Policies page, or import a baseline, and assign the policy to a group.",
          )}
        </Empty>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Framework")}</th>
              <th>{t("Release")}</th>
              <th>{t("Devices passing")}</th>
              <th>{t("Devices failing")}</th>
              <th>{t("Not reporting")}</th>
              <th>{t("Controls failing")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {r?.items.map((f) => {
              const key = `${f.framework}|${f.release}`;
              return (
                <Fragment key={key}>
                  <tr
                    className="click"
                    onClick={() => setOpen(open === key ? null : key)}
                  >
                    <td>{frameworkLabel(f.framework)}</td>
                    <td>{f.release}</td>
                    <td>
                      {f.devices
                        ? t("{n} of {total}", {
                            n: f.passing,
                            total: f.devices,
                          })
                        : "—"}
                    </td>
                    <td>
                      {f.failing ? (
                        <Status
                          value="non_compliant"
                          label={String(f.failing)}
                        />
                      ) : (
                        0
                      )}
                    </td>
                    <td>{f.not_reporting}</td>
                    <td>
                      {t("{n} of {total}", {
                        n: f.failing_controls,
                        total: f.controls,
                      })}
                    </td>
                    <td>
                      <button
                        className="icon"
                        title={t("Export for review (.xlsx)")}
                        aria-label={t("Export for review (.xlsx)")}
                        onClick={(e) => {
                          e.stopPropagation();
                          void exportSheets("xlsx", f);
                        }}
                      >
                        <Download size={16} aria-hidden="true" />
                      </button>
                    </td>
                  </tr>
                  {open === key && (
                    <tr>
                      <td colSpan={7}>
                        <Controls f={f} />
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      )}
    </Section>
  );
}

interface Skipped {
  gpo: string;
  item: string;
  reason: string;
}

interface BaselinePreview {
  available: string[];
  gpos: string[];
  release: string;
  template: {
    id: string;
    name: string;
    description: string;
    settings: unknown[];
  };
  rules: number;
  enforced: number;
  report_only: number;
  enforced_unchecked: number;
  skipped: Skipped[];
  invalid: { setting_id: string; error: string }[];
}

/** A Security Compliance Toolkit zip (or a zipped GPO backup) into a policy, after a preview. */
export function BaselineImport({ go }: { go: Go }) {
  const [file, setFile] = useState<File | null>(null);
  const [release, setRelease] = useState("");
  // The release last filled in from a file name: replaced by the next file, never what was typed.
  const [named, setNamed] = useState("");
  const [chosen, setChosen] = useState<string[] | null>(null);
  const [p, setP] = useState<BaselinePreview | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState(false);
  const convert = async (gpos: string[] | null) => {
    if (!file) return;
    setBusy(true);
    setMsg(null);
    try {
      const q = new URLSearchParams();
      if (gpos) q.set("gpos", gpos.join(","));
      if (release.trim()) q.set("release", release.trim());
      const r = await api.upload<BaselinePreview>(
        `/compliance/baselines/import?${q}`,
        file,
      );
      setP(r);
      setChosen(r.gpos);
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const create = async () => {
    if (!p) return;
    setBusy(true);
    setMsg(null);
    try {
      const pol = await api.post<Policy>("/policies", {
        name: p.template.name,
        description: p.template.description,
      });
      await api.post(`/policies/${pol.id}/versions`, {
        settings: p.template.settings,
      });
      go(`policy/${pol.id}`);
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const toggle = (name: string) =>
    setChosen((c) =>
      c?.includes(name) ? c.filter((x) => x !== name) : [...(c ?? []), name],
    );
  return (
    <Section title={t("Import a Microsoft security baseline")} icon={FileUp}>
      <p className="muted">
        {t(
          "Download the baseline you want from Microsoft's Security Compliance Toolkit and upload its zip (or a zipped GPO backup folder). MyDM turns its GPOs into a policy: Administrative Template values, account policies, user rights, security options and advanced auditing, plus a compliance profile testing every one. What MyDM can't set is checked only, or listed below with the reason. Nothing reaches devices until you assign the new policy to a group.",
        )}
      </p>
      <label className="field">
        <span className="label">{t("Baseline zip")}</span>
        <input
          type="file"
          accept=".zip"
          onChange={(e) => {
            const f = e.target.files?.[0] ?? null;
            setFile(f);
            setP(null);
            setChosen(null);
            if (f && (!release.trim() || release === named)) {
              const r = releaseFromFile(f.name);
              setRelease(r);
              setNamed(r);
            }
          }}
        />
      </label>
      <label className="field">
        <span className="label">{t("Release (optional)")}</span>
        <input
          value={release}
          onChange={(e) => setRelease(e.target.value)}
          placeholder={t("e.g. {example}", { example: RELEASE_EXAMPLE })}
        />
      </label>
      <div className="row">
        <button
          className="primary"
          disabled={!file || busy}
          onClick={() => convert(null)}
        >
          <FileUp size={16} aria-hidden="true" /> {t("Convert")}
        </button>
      </div>
      <Msg msg={msg} />
      {p && (
        <>
          {p.available.length > 1 && (
            <fieldset className="boxed">
              <legend className="label">{t("GPOs to include")}</legend>
              {p.available.map((g) => (
                <label key={g} className="check">
                  <input
                    type="checkbox"
                    checked={chosen?.includes(g) ?? false}
                    onChange={() => toggle(g)}
                  />{" "}
                  {g}
                </label>
              ))}
              <div className="row">
                <button
                  disabled={busy || !chosen?.length}
                  onClick={() => convert(chosen)}
                >
                  {t("Convert again with these GPOs")}
                </button>
              </div>
            </fieldset>
          )}
          <Note tone={p.invalid.length ? "bad" : "ok"}>
            {p.template.name}:{" "}
            {tn(p.rules, "{n} setting tested", "{n} settings tested")},{" "}
            {tn(p.enforced, "{n} enforced", "{n} enforced")},{" "}
            {tn(p.report_only, "{n} report-only", "{n} report-only")}
            {p.enforced_unchecked > 0 && (
              <>
                ,{" "}
                {tn(
                  p.enforced_unchecked,
                  "{n} per-user value enforced without a test",
                  "{n} per-user values enforced without a test",
                )}
              </>
            )}
          </Note>
          {p.invalid.map((i) => (
            <Note key={i.setting_id} tone="bad">
              {i.setting_id}: {i.error}
            </Note>
          ))}
          <div className="row">
            <button
              disabled={busy || !p.rules || p.invalid.length > 0}
              onClick={create}
            >
              <ClipboardCheck size={16} aria-hidden="true" />{" "}
              {t("Create a policy from this baseline")}
            </button>
          </div>
          {p.skipped.length > 0 && (
            <>
              <h4>
                {tn(
                  p.skipped.length,
                  "{n} item not set by MyDM",
                  "{n} items not set by MyDM",
                )}
              </h4>
              <Paged rows={p.skipped} list="baselineSkipped">
                {(page) => (
                  <table>
                    <thead>
                      <tr>
                        <th>{t("GPO")}</th>
                        <th>{t("Setting")}</th>
                        <th>{t("Why")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {page.map((s, i) => (
                        <tr key={i}>
                          <td>{s.gpo}</td>
                          <td className="mono">{s.item}</td>
                          <td>{s.reason}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </Paged>
            </>
          )}
        </>
      )}
    </Section>
  );
}
