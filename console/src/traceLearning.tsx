// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// App versions an allow list learns from install traces (docs/design/app-provenance-tracing.md,
// "Learnt traces in policy"): the rule's fields, and each version with its state, the reason it
// waits, its programs, and Approve and Refuse.

import { GraduationCap } from "lucide-react";
import { api } from "./api";
import { fail, useLoad, type Flash } from "./pages";
import { InnerLink, Empty, Note, Section, Status } from "./ui";
import { fmtDateTime, t, tn } from "./i18n";
import { usePaged } from "./readable";

export interface TraceRule {
  min_devices: number;
  /** Percent of all devices of the platform, instead of a number of devices. */
  platform_percent?: number | null;
  min_percent: number;
  min_days: number;
  /** Quarantine after which a clean malware scan is enough. */
  scan_days?: number | null;
  /** Device group MyDM installs the list's tracked apps on, to learn their files. */
  train_group?: string | null;
  update_policies: boolean;
}

interface Version {
  id: string;
  app_id: string;
  app_name: string;
  version: string;
  state: string;
  reasons: string[];
  programs: { sha256: string; path: string; devices: number; first_seen: string; agreed: boolean }[];
  devices: number;
  decided_by?: string;
  changed_at: string;
}

interface Answer {
  rule: TraceRule | null;
  items: Version[];
  list_waits: boolean;
  policies_waiting: string[];
}

export function reasonText(r: string): string {
  switch (r) {
    case "signer_changed":
      return t("Signed by someone else than before");
    case "signer_unknown":
      return t("The devices don't say who signed it");
    case "unsigned":
      return t("Unsigned, and not installed by MyDM");
    case "nothing_to_compare":
      return t("No earlier version to compare it with");
    case "source_changed":
      return t("Came from somewhere else than before");
    case "remote_access":
      return t("Remote-access tool");
    case "blocked":
      return t("On a block list");
    case "malware":
      return t("A malware scan warned about it");
    case "too_many_files":
      return t("Has more files than devices report, so some would stay blocked");
    default:
      return r;
  }
}

export function stateText(s: string): string {
  switch (s) {
    case "training":
      return t("learning");
    case "held":
      return t("needs your decision");
    case "learnt":
      return t("on the list");
    case "in_policy":
      return t("in policies");
    case "replaced":
      return t("replaced by newer versions");
    case "refused":
      return t("refused");
    default:
      return s;
  }
}

const TONE: Record<string, string> = { training: "pending", held: "failed", learnt: "approved", in_policy: "compliant", replaced: "retired", refused: "retired" };

export function TraceRuleFields({ value, onChange }: { value: TraceRule; onChange: (v: TraceRule) => void }) {
  const [groups] = useLoad<{ id: string; name: string }[]>("/device-groups");
  const num = (key: "min_devices" | "platform_percent" | "min_percent" | "min_days" | "scan_days", label: string, min: number, max: number) => (
    <label>
      {label}
      <input type="number" required min={min} max={max} value={value[key] ?? ""} onChange={(e) => onChange({ ...value, [key]: Number(e.target.value) })} />
    </label>
  );
  return (
    <>
      <label>
        {t("Approve when reached")}
        <select value={value.platform_percent == null ? "number" : "percent"} onChange={(e) => onChange({ ...value, platform_percent: e.target.value === "percent" ? 10 : undefined })}>
          <option value="number">{t("A number of devices")}</option>
          <option value="percent">{t("A percentage of all devices on the platform")}</option>
        </select>
      </label>
      {value.platform_percent == null ? num("min_devices", t("Devices with the same programs"), 2, 1000000) : num("platform_percent", t("Percent of all devices on the platform"), 1, 100)}
      {num("min_percent", t("Percent that agree"), 51, 100)}
      {num("min_days", t("Days since the first report"), 1, 365)}
      <label className="inline">
        <input type="checkbox" checked={value.scan_days != null} onChange={(e) => onChange({ ...value, scan_days: e.target.checked ? 7 : undefined })} /> {t("Also approve after a quarantine, when malware scans find nothing")}
      </label>
      {value.scan_days != null && num("scan_days", t("Quarantine (days)"), 1, 365)}
      <label>
        {t("Training group")}
        <select value={value.train_group ?? ""} onChange={(e) => onChange({ ...value, train_group: e.target.value || undefined })}>
          <option value="">{t("None")}</option>
          {(groups ?? []).map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
      </label>
      {value.train_group && <Note>{t("MyDM installs every tracked app on this list that has an approved version on this group's devices, and learns the files that come with it. Choose test devices, not ones people work on.")}</Note>}
      <label className="inline">
        <input type="checkbox" checked={value.update_policies} onChange={(e) => onChange({ ...value, update_policies: e.target.checked })} /> {t("Update policies by itself")}
      </label>
    </>
  );
}

/** `rules`: how many rules the list has, so that adding one loads this again. */
export function LearntVersions({ listId, rules, onChange }: { listId: string; rules: number; onChange: (m: Flash) => void }) {
  const [data, err, reload] = useLoad<Answer>(`/app-lists/${listId}/learnt`, [rules]);
  const paged = usePaged([...(data?.items ?? [])].sort((a, b) => Number(b.state === "held") - Number(a.state === "held")), "learntVersions");
  if (err) return <Note tone="bad">{err}</Note>;
  if (!data || (!data.rule && data.items.length === 0)) return null;
  const decide = async (v: Version, state: string) => {
    try {
      await api.post(`/app-lists/${listId}/learnt/${v.id}`, { state });
      reload();
      onChange(state === "approved" ? t("Approved {name}.", { name: `${v.app_name} ${v.version}` }) : t("Refused {name}.", { name: `${v.app_name} ${v.version}` }));
    } catch (e) {
      onChange(fail(e));
    }
  };
  return (
    <Section title={t("Versions learned from install traces")} icon={GraduationCap}>
      <p className="hint">{t("When an app approved on this list is updated, MyDM compares the programs your devices report and adds the version once enough of them agree. A version from another publisher or source waits for you.")}</p>
      {data.rule?.platform_percent != null && <p className="hint">{t("{percent} % of all devices on this platform is {n} devices now.", { percent: data.rule.platform_percent, n: data.rule.min_devices })}</p>}
      {data.list_waits && <Note>{t("Learned versions wait because this list has other changes, or was never published. Publish the list to include them.")}</Note>}
      {data.policies_waiting.length > 0 && <Note>{t("These policies use an older version of this list: {names}. Publish them to include it.", { names: data.policies_waiting.join(", ") })}</Note>}
      {data.items.length === 0 ? (
        <Empty icon={GraduationCap}>{t("No device has reported a version yet.")}</Empty>
      ) : (
        <>
          <table>
            <thead>
              <tr>
                <th>{t("App")}</th>
                <th>{t("State")}</th>
                <th>{t("Devices")}</th>
                <th>{t("Programs")}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {paged.page.map((v) => {
                const agreed = v.programs.filter((p) => p.agreed);
                return (
                  <tr key={v.id}>
                    <td>
                      <InnerLink href={`#/app/${v.app_id}`}>
                        <strong>{v.app_name}</strong>
                      </InnerLink>{" "}
                      {v.version}
                    </td>
                    <td>
                      <Status value={TONE[v.state] ?? v.state} label={stateText(v.state)} />
                      {v.reasons.map((r) => (
                        <div key={r} className="small-text">
                          {reasonText(r)}
                        </div>
                      ))}
                      <div className="muted small-text">
                        {fmtDateTime(v.changed_at)}
                        {v.decided_by ? ` · ${v.decided_by}` : ""}
                      </div>
                    </td>
                    <td>{v.devices}</td>
                    <td className="small-text">
                      <details>
                        <summary>{tn(agreed.length || v.programs.length, "{n} program", "{n} programs")}</summary>
                        {v.programs.map((p) => (
                          <div key={p.sha256} className={p.agreed ? undefined : "muted"} style={{ overflowWrap: "anywhere" }}>
                            {p.path} · <code title={p.sha256}>{p.sha256.slice(0, 12)}</code> · {tn(p.devices, "{n} device", "{n} devices")}
                          </div>
                        ))}
                      </details>
                    </td>
                    <td>
                      <div className="row">
                      {(v.state === "held" || (v.state === "refused" && agreed.length > 0)) && <button onClick={() => decide(v, "approved")}>{t("Approve")}</button>}
                      {v.state !== "refused" && v.state !== "replaced" && <button onClick={() => decide(v, "refused")}>{t("Refuse")}</button>}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {paged.pager}
        </>
      )}
    </Section>
  );
}
