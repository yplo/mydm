// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The Effective policy tab of a device and of a device group: every setting the merge keeps, the
// policy and version it comes from, and the values of other policies it overrode
// (docs/design/policy-model.md, "Effective policy"; helpers in effectivePolicy.ts).

import { Fragment, useState } from "react";
import { FileSliders, GitMerge, History, Layers, ListChecks, MonitorSmartphone, Search, SlidersHorizontal } from "lucide-react";
import type { SettingType } from "./api";
import { changedFields, type EffectivePolicy, heldLabel, type Holding, type EffRow, type EffSource, effectiveSheet, fieldHistory, filterRows, foldedVersions, reasonText, sameValue, type SettingHistory, sourceLabel, visibleRows } from "./effectivePolicy";
import { devicesHref } from "./deviceFilters";
import { ExportButtons } from "./exportButtons";
import { InstallPlanSection } from "./installPlanView";
import { DeviceReadinessSection } from "./readinessView";
import { fmtDateTime, t, tn } from "./i18n";
import { Err, useLoad } from "./pages";
import { flatten } from "./policyMerge";
import { saveSheets } from "./sheet";
import { InnerLink, LinkStat, PlatformIcon, platformLabel, Empty, Note, Section, Stat, Status } from "./ui";

const PLATFORMS = ["windows", "linux", "android", "freebsd"];

/** "Baseline v3" linking to the policy, with its priority and a note when it is not the latest. */
function SourceLink({ s }: { s: EffSource }) {
  return (
    <span>
      <InnerLink href={`#/policy/${s.policy_id}`}>{sourceLabel(s)}</InnerLink>
      <span className="muted small-text">
        {" · "}
        {t("priority {n}", { n: s.priority })}
        {s.managed ? ` · ${t("group settings")}` : ""}
        {s.user_group ? ` · ${t("user group {name}", { name: s.user_group.name })}` : ""}
        {s.latest_version && s.latest_version > s.version ? ` · ${t("latest is v{v}", { v: s.latest_version })}` : ""}
        {s.deleted ? ` · ${t("deleted")}` : ""}
      </span>
    </span>
  );
}

/** The fields of a value, a few at a time. */
function ValueFields({ value }: { value: unknown }) {
  const fields = [...flatten(value)];
  if (fields.length === 0) return <span className="muted">{t("(empty)")}</span>;
  const head = fields.slice(0, 4);
  const rest = fields.slice(4);
  const line = ([k, v]: [string, string]) => (
    <div key={k} className="small-text">
      <span className="mono muted">{k || "value"}</span> {v}
    </div>
  );
  return (
    <>
      {head.map(line)}
      {rest.length > 0 && (
        <details>
          <summary className="small-text">{tn(rest.length, "{n} more field", "{n} more fields")}</summary>
          {rest.map(line)}
        </details>
      )}
    </>
  );
}

function Overridden({ row }: { row: EffRow }) {
  if (row.overridden.length === 0) return <span className="muted">{t("No other policy sets this")}</span>;
  return (
    <>
      {row.overridden.map((o, i) => {
        const diff = changedFields(row, o);
        return (
          <div key={i} className="small-text">
            <SourceLink s={o.source} /> <span className="muted">({reasonText(o.reason)})</span>
            {sameValue(row, o) ? (
              <div className="muted">{t("Same value as the one in effect")}</div>
            ) : (
              <details>
                <summary>{tn(diff.length, "{n} field differs", "{n} fields differ")}</summary>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>{t("Field")}</th>
                      <th>{t("In effect")}</th>
                      <th>{t("Overridden")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {diff.map((f) => (
                      <tr key={f.path}>
                        <td className="mono">{f.path.replace(/^value\.?/, "") || "value"}</td>
                        <td>{f.kept ?? t("(not set)")}</td>
                        <td>{f.lost ?? t("(not set)")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </details>
            )}
          </div>
        );
      })}
    </>
  );
}
/** Group view: how many of the group's devices hold the current merged policy, and which hold what. */
function DevicesHolding({ h, group, platform }: { h: Holding; group: string; platform: string }) {
  const href = (policy: string) => devicesHref({ group, platform, policy });
  const total = h.in_sync + h.not_yet_applied + h.not_reported;
  return (
    <Section title={t("Devices")} icon={MonitorSmartphone}>
      {total === 0 ? (
        <Empty icon={MonitorSmartphone}>{t("No devices of this platform in the group.")}</Empty>
      ) : (
        <>
          <div className="stats">
            <LinkStat href={href("in_sync")} icon={MonitorSmartphone} label={t("In sync")} value={h.in_sync} />
            <LinkStat href={href("not_yet_applied")} icon={MonitorSmartphone} label={t("Not yet applied")} value={h.not_yet_applied} tone={h.not_yet_applied > 0 ? "warn" : undefined} />
            <LinkStat href={href("not_reported")} icon={MonitorSmartphone} label={t("Not reported")} value={h.not_reported} />
          </div>
          <p className="hint">{t("Devices not yet in sync pick up the current merged policy at their next sync. A device that never reported a hash is not reported, not out of sync.")}</p>
          <table className="data-table">
            <thead>
              <tr>
                <th>{t("Merged policy")}</th>
                <th>{t("Devices")}</th>
              </tr>
            </thead>
            <tbody>
              {h.held.map((x) => (
                <tr key={x.merged_policy_sha256 ?? "none"}>
                  <td>{x.current ? <Status value="compliant" label={heldLabel(x)} /> : x.merged_policy_sha256 ? <Status value="pending" label={heldLabel(x)} /> : <Status value="unknown" label={heldLabel(x)} />}</td>
                  <td>
                    {tn(x.count, "{n} device", "{n} devices")}
                    {x.devices && x.devices.length > 0 && (
                      <div className="small-text">
                        {x.devices.map((d, i) => (
                          <Fragment key={d.id}>
                            {i > 0 && ", "}
                            <InnerLink title={d.last_report_at ? t("Last report {when}", { when: fmtDateTime(d.last_report_at) }) : undefined} href={`#/device/${d.id}`}>
                              {d.hostname ?? d.id.slice(0, 8)}
                            </InnerLink>
                          </Fragment>
                        ))}
                        {x.count > x.devices.length && <span className="muted"> {t("and {n} more", { n: x.count - x.devices.length })}</span>}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </Section>
  );
}

/**
 * The Effective policy tab. `deviceId` for a device (its group's policies merged for its platform,
 * with what the device reported); otherwise `groupId`, with a platform switch.
 */
export function EffectivePolicyView({ deviceId, groupId, userGroupId, canSetup = false }: { deviceId?: string; groupId?: string; userGroupId?: string; canSetup?: boolean }) {
  const [platform, setPlatform] = useState<string | null>(null);
  const path = deviceId ? `/devices/${deviceId}/effective-policy` : userGroupId ? `/user-groups/${userGroupId}/effective-policy?platform=${platform ?? "windows"}` : `/device-groups/${groupId}/effective-policy${platform ? `?platform=${platform}` : ""}`;
  const [eff, err] = useLoad<EffectivePolicy>(path, [path]);
  const [types] = useLoad<{ items: SettingType[] }>("/setting-types");
  const [query, setQuery] = useState("");
  const [onlyConflicts, setOnlyConflicts] = useState(false);
  const [history, setHistory] = useState<Set<string>>(new Set());
  if (!eff) return <Err msg={err} />;
  const rowKey = (r: EffRow) => `${r.type}#${r.id}#${r.scope ?? ""}`;
  const toggleHistory = (k: string) => {
    const next = new Set(history);
    if (next.has(k)) next.delete(k);
    else next.add(k);
    setHistory(next);
  };
  const schemaFor = (x: string) => types?.items.find((i) => i.type === x)?.schema;
  const title = (x: string) => schemaFor(x)?.title;
  const rows = filterRows(eff.settings, query, onlyConflicts, title);
  const conflicts = eff.settings.filter((r) => r.overridden.length > 0).length;
  const lost = eff.settings.reduce((n, r) => n + r.overridden.length, 0);
  const sync = eff.device?.in_sync;
  const exportName = deviceId ? t("Effective policy") : t("{group} ({platform})", { group: eff.group_name ?? "", platform: platformLabel(eff.platform) });
  return (
    <>
      {!deviceId && (
        <div className="tabs" role="tablist" aria-label={t("Platform")}>
          {PLATFORMS.map((p) => (
            <button key={p} role="tab" aria-selected={eff.platform === p} className={eff.platform === p ? "tab active" : "tab"} onClick={() => setPlatform(p)}>
              <PlatformIcon platform={p} /> {platformLabel(p)}
              {(eff.device_counts?.[p] ?? 0) > 0 && <span className="muted small-text"> {tn(eff.device_counts![p], "{n} device", "{n} devices")}</span>}
            </button>
          ))}
        </div>
      )}
      <p className="hint">
        {t("The settings devices apply after merging every policy assigned to the group: when several policies set the same setting, the highest priority wins, and on equal priority the policy with the lowest ID. Each setting shows the policy and version it comes from and the values it overrode.")}
      </p>
      {(eff.user_groups?.length ?? 0) > 0 &&
        (eff.user_groups_supported === false ? (
          <Note>{t("The device's user is in user groups ({names}), but this agent is older than 26.12.17 and gets only its device group's policies.", { names: eff.user_groups!.map((g) => g.name).join(", ") })}</Note>
        ) : (
          <p className="hint">{t("User groups of the device's user: {names}.", { names: eff.user_groups!.map((g) => g.name).join(", ") })}</p>
        ))}
      {eff.revision === null ? (
        <Empty icon={FileSliders}>{eff.group_id === null ? t("This device is in no group, so no policy applies.") : t("No policies are assigned to this group yet.")}</Empty>
      ) : (
        <>
          <div className="stats">
            <Stat icon={SlidersHorizontal} label={t("Settings in effect")} value={eff.settings.length} />
            <Stat icon={Layers} label={t("Policies")} value={eff.policies.length} />
            <Stat icon={GitMerge} label={t("Set by more than one policy")} value={conflicts} tone={conflicts > 0 ? "warn" : undefined} />
            {deviceId && <Stat icon={MonitorSmartphone} label={t("Device")} value={sync === true ? <Status value="compliant" label={t("In sync")} /> : sync === false ? <Status value="pending" label={t("Not yet applied")} /> : <Status value="unknown" label={t("Not reported")} />} />}
          </div>
          {!deviceId && eff.devices && <DevicesHolding h={eff.devices} group={groupId!} platform={eff.platform} />}
          {deviceId && sync === false && <Note>{t("The device last reported a different merged policy. It picks up the current one at its next sync.")}</Note>}
          <Section title={t("Assigned policies")} icon={Layers}>
            <table>
              <thead>
                <tr>
                  <th>{t("Policy")}</th>
                  <th>{t("Priority")}</th>
                  <th>{t("In effect")}</th>
                  <th>{t("Overridden")}</th>
                  <th>{t("Other platforms")}</th>
                </tr>
              </thead>
              <tbody>
                {eff.policies.map((p) => (
                  <tr key={p.policy_id}>
                    <td>
                      <InnerLink href={`#/policy/${p.policy_id}`}>{sourceLabel(p)}</InnerLink>
                      {p.managed && <span className="muted small-text"> · {t("group settings")}</span>}
                      {p.user_group && <span className="muted small-text"> · {t("user group {name}", { name: p.user_group.name })}</span>}
                      {p.latest_version && p.latest_version > p.version && <div className="muted small-text">{t("latest is v{v}", { v: p.latest_version })}</div>}
                    </td>
                    <td>{p.priority}</td>
                    <td>{p.kept}</td>
                    <td>{p.overridden}</td>
                    <td>{p.other_platforms}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="muted small-text">{t("Group manifest revision {rev} · merged hash {hash}", { rev: eff.revision, hash: eff.sha256?.slice(0, 16) ?? "" })}</p>
          </Section>
          <Section title={t("Effective settings")} icon={ListChecks} actions={<ExportButtons disabled={eff.settings.length === 0} onExport={(f) => saveSheets(exportName, [effectiveSheet(t("Effective policy"), eff, schemaFor)], f)} />}>
            <div className="row">
              <Search size={16} aria-hidden="true" />
              <input className="table-search" placeholder={t("Search settings, policies and values")} aria-label={t("Search settings, policies and values")} value={query} onChange={(e) => setQuery(e.target.value)} />
              <label className="field checkbox">
                <input type="checkbox" checked={onlyConflicts} onChange={(e) => setOnlyConflicts(e.target.checked)} /> {t("Only settings set by more than one policy")}
              </label>
            </div>
            {rows.length === 0 ? (
              <Empty icon={SlidersHorizontal}>{eff.settings.length === 0 ? t("No setting applies to this platform.") : t("No setting matches.")}</Empty>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{t("Setting")}</th>
                    <th>{t("Value in effect")}</th>
                    <th>{t("From")}</th>
                    <th>{t("Overrides ({n})", { n: lost })}</th>
                    {deviceId && <th>{t("State")}</th>}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <Fragment key={rowKey(r)}>
                      <tr>
                        <td>
                          {title(r.type) ?? r.type}
                          <div className="mono muted small-text">
                            {r.type}
                            {r.id !== "default" ? ` · ${r.id}` : ""}
                            {r.scope && r.scope !== "device" ? ` · ${r.scope}` : ""}
                          </div>
                        </td>
                        <td>
                          <ValueFields value={r.value} />
                        </td>
                        <td>
                          <SourceLink s={r.source} />
                          <div>
                            <button className="small" aria-expanded={history.has(rowKey(r))} onClick={() => toggleHistory(rowKey(r))}>
                              <History size={14} aria-hidden="true" /> {history.has(rowKey(r)) ? t("Hide history") : t("History")}
                            </button>
                          </div>
                        </td>
                        <td>
                          <Overridden row={r} />
                        </td>
                        {deviceId && <td>{r.reported ? <Status value={r.reported.state} /> : <span className="muted">{t("Not reported")}</span>}</td>}
                      </tr>
                      {history.has(rowKey(r)) && (
                        <tr className="history-row">
                          <td colSpan={deviceId ? 5 : 4}>
                            <SettingHistoryView row={r} />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            )}
          </Section>
          {eff.other_platforms.length > 0 && (
            <details>
              <summary className="muted">{tn(eff.other_platforms.length, "{n} setting is for other platforms and not merged here", "{n} settings are for other platforms and not merged here")}</summary>
              <ul>
                {eff.other_platforms.map((o, i) => (
                  <li key={i} className="small-text">
                    {title(o.type) ?? o.type} <span className="muted">({(o.platforms ?? []).map(platformLabel).join(", ")})</span> · <SourceLink s={o.source} />
                  </li>
                ))}
              </ul>
            </details>
          )}
        </>
      )}
      {deviceId && <DeviceReadinessSection deviceId={deviceId} canSetup={canSetup} />}
      {deviceId && <InstallPlanSection deviceId={deviceId} />}
    </>
  );
}
/** One setting across the versions of the policy it comes from: each field's value per version,
 * changes marked. Folded: the version in effect and the one before it; unfolded: every version. */
export function SettingHistoryView({ row }: { row: EffRow }) {
  const s = row.source;
  const path = `/policies/${s.policy_id}/setting-history?type=${encodeURIComponent(row.type)}&id=${encodeURIComponent(row.id)}${row.scope ? `&scope=${row.scope}` : ""}`;
  const [h, err] = useLoad<SettingHistory>(path, [path]);
  const [full, setFull] = useState(false);
  const [onlyChanged, setOnlyChanged] = useState(false);
  if (!h) return <Err msg={err} />;
  const shown = full ? h.versions : foldedVersions(h.versions, s.version);
  const rows = visibleRows(fieldHistory(shown), onlyChanged);
  const label = (p: string) => (p === "" ? t("Setting present") : p.replace(/^value\.?/, "") || "value");
  return (
    <div className="setting-history">
      <div className="row">
        <strong>{t("History in {policy}", { policy: s.name ?? s.policy_id.slice(0, 8) })}</strong>
        <span className="muted small-text">{full ? tn(h.versions.length, "all {n} version", "all {n} versions") : t("the version in effect and the one before it")}</span>
        {h.versions.length > shown.length || full ? (
          <button className="small" onClick={() => setFull(!full)}>
            {full ? t("Show only the current and previous version") : tn(h.versions.length, "Show the full history ({n} version)", "Show the full history ({n} versions)")}
          </button>
        ) : null}
        <label className="field checkbox">
          <input type="checkbox" checked={onlyChanged} onChange={(e) => setOnlyChanged(e.target.checked)} /> {t("Only fields that changed")}
        </label>
      </div>
      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th>{t("Field")}</th>
              {shown.map((v) => (
                <th key={v.version}>
                  v{v.version}
                  {v.version === s.version && <span className="tag">{t("in effect")}</span>}
                  {v.version > s.version && <span className="muted small-text"> {t("not assigned")}</span>}
                  <div className="muted small-text">
                    {v.published_at ? new Date(v.published_at).toLocaleDateString() : ""} {v.published_by ?? ""}
                  </div>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td colSpan={shown.length + 1} className="muted">
                  {t("No field changed between these versions.")}
                </td>
              </tr>
            ) : (
              rows.map((r) => (
                <tr key={r.path}>
                  <td className="mono">{label(r.path)}</td>
                  {r.values.map((v, i) => (
                    <td key={shown[i].version} className={r.changed[i] ? "history-changed" : undefined} title={r.changed[i] ? t("Changed in this version") : undefined}>
                      {v ?? <span className="muted">{t("(not set)")}</span>}
                    </td>
                  ))}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}