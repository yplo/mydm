// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Stacked policies on the policy page (docs/design/policy-stacking.md, "In the console"): what a
// policy is built from and what is built from it (the Dependencies section), and Refresh dependent
// policies with a preview first, and the stack editor: layers (templates and other policies) and
// exceptions with their reasons. The stack itself is resolved on the server; nothing here merges.
import { useState } from "react";
import { ArrowDown, ArrowUp, Eye, GitBranch, Layers, Plus, RefreshCw, Save, Trash2 } from "lucide-react";
import { api, type Policy, type PolicyStack, type PolicyTemplateSummary, type Setting, type StackException, type StackLayer } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Empty, InnerLink, Note, ObjLinks, Section } from "./ui";
import { t, tj, tn } from "./i18n";

export type LayerOut = {
  kind: "template" | "policy" | "own" | "unknown";
  template_id?: string;
  policy_id?: string;
  version?: number | null;
  follow_latest?: boolean;
  name?: string | null;
  latest_version?: number | null;
};

export type Dependent = {
  policy_id: string;
  name: string;
  version: number;
  base_version?: number | null;
  follow_latest: boolean;
  base_changed: boolean;
  has_draft: boolean;
  groups: { id: string; name: string }[];
  used_by: Dependent[];
};

export type Dependencies = { built_from: LayerOut[]; exceptions: number; used_by: Dependent[] };

type Refreshed = { policy_id: string; name: string; outcome: string; version?: number | null; changed: string[]; problems: string[] };

/** Every dependent at any level, depth first. */
export function flatDependents(list: Dependent[]): Dependent[] {
  return list.flatMap((d) => [d, ...flatDependents(d.used_by)]);
}

/** A layer in words: the base's name and which version it uses. */
export function layerText(l: LayerOut): string {
  switch (l.kind) {
    case "template":
      return t("Template {name}", { name: l.name ?? l.template_id ?? "" });
    case "policy": {
      const name = l.name ?? t("a deleted policy");
      const v = l.version ? `v${l.version}` : "";
      return l.follow_latest ? t("{name} {version}, follows the latest", { name, version: v }) : t("{name} {version}, pinned", { name, version: v });
    }
    case "own":
      return t("This policy's own settings");
    default:
      return t("Unknown layer");
  }
}

function outcomeText(o: string): string {
  switch (o) {
    case "published":
      return t("Published");
    case "drafted":
      return t("Draft saved");
    case "unchanged":
      return t("Already up to date");
    case "would_change":
      return t("Would change");
    default:
      return t("Skipped");
  }
}

function Tree({ items }: { items: Dependent[] }) {
  return (
    <ul className="dep-tree">
      {items.map((d) => (
        <li key={d.policy_id}>
          <InnerLink href={`#/policy/${d.policy_id}`}>{d.name}</InnerLink>{" "}
          <span className="tag">v{d.version}</span>{" "}
          <span className="tag">{d.follow_latest ? t("follows the latest") : t("pinned to v{version}", { version: String(d.base_version ?? "") })}</span>{" "}
          {d.base_changed && <span className="tag">{t("base changed")}</span>} {d.has_draft && <span className="tag">{t("Draft")}</span>}
          {d.groups.length > 0 && <div className="muted small-text">{tj("Groups: {list}", { list: <ObjLinks kind="group" items={d.groups} /> })}</div>}
          {d.used_by.length > 0 && <Tree items={d.used_by} />}
        </li>
      ))}
    </ul>
  );
}

/** The Dependencies section of a policy (`template` set: of a template). */
export function PolicyDependencies({ policyId, template, canPublish }: { policyId?: string; template?: string; canPublish: boolean }) {
  const base = template ? `/policy-templates/${encodeURIComponent(template)}` : `/policies/${policyId}`;
  const [deps, err, reload] = useLoad<Dependencies>(`${base}/dependencies`);
  const [preview, setPreview] = useState<Refreshed[] | null>(null);
  const [movePins, setMovePins] = useState(false);
  const [publish, setPublish] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  if (err) return null;
  if (!deps || (deps.built_from.length === 0 && deps.used_by.length === 0)) return null;
  const all = flatDependents(deps.used_by);
  const stale = all.filter((d) => d.base_changed).length;
  const run = async (dry: boolean) => {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.post<{ items: Refreshed[] }>(`${base}/refresh-dependents`, { dry_run: dry, move_pins: movePins, publish: publish && canPublish, confirm_warnings: true });
      setPreview(r.items);
      if (!dry) {
        setMsg(t("Dependent policies refreshed."));
        reload();
      }
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div id="policy-dependencies" className="anchor">
      <Section title={t("Dependencies")} icon={GitBranch}>
        {deps.built_from.length > 0 && (
          <>
            <h3>
              <Layers size={16} aria-hidden="true" /> {t("Built from")}
            </h3>
            <ol>
              {deps.built_from.map((l, i) => (
                <li key={i}>
                  {l.kind === "policy" && l.policy_id ? <InnerLink href={`#/policy/${l.policy_id}`}>{layerText(l)}</InnerLink> : layerText(l)}
                  {l.kind === "policy" && l.latest_version && l.version && l.latest_version > l.version && (
                    <span className="tag">{t("v{version} is newer", { version: String(l.latest_version) })}</span>
                  )}
                </li>
              ))}
            </ol>
            {deps.exceptions > 0 && <Note>{tn(deps.exceptions, "One exception relaxes the layers below.", "{n} exceptions relax the layers below.")}</Note>}
          </>
        )}
        {deps.used_by.length > 0 && (
          <>
            <h3>{tn(all.length, "Used by one policy", "Used by {n} policies")}</h3>
            <Tree items={deps.used_by} />
            {stale > 0 && <Note>{tn(stale, "One dependent policy was built on an older version of its base.", "{n} dependent policies were built on an older version of their base.")}</Note>}
            <div className="row">
              <label>
                <input type="checkbox" checked={movePins} onChange={(e) => setMovePins(e.target.checked)} /> {t("Move pinned policies to the latest version too")}
              </label>
              {canPublish && (
                <label>
                  <input type="checkbox" checked={publish} onChange={(e) => setPublish(e.target.checked)} /> {t("Publish them (otherwise leave drafts)")}
                </label>
              )}
            </div>
            <div className="row">
              <button disabled={busy} onClick={() => run(true)}>
                <RefreshCw aria-hidden="true" />
                {t("Preview refresh")}
              </button>
              <button disabled={busy || !preview} onClick={() => run(false)}>
                <RefreshCw aria-hidden="true" />
                {t("Refresh dependent policies")}
              </button>
            </div>
            <Msg msg={msg} />
            {preview && preview.length === 0 && <Empty icon={GitBranch}>{t("Nothing to refresh.")}</Empty>}
            {preview && preview.length > 0 && (
              <table>
                <thead>
                  <tr>
                    <th>{t("Policy")}</th>
                    <th>{t("Result")}</th>
                    <th>{t("Changed settings")}</th>
                  </tr>
                </thead>
                <tbody>
                  {preview.map((r) => (
                    <tr key={r.policy_id}>
                      <td>
                        <InnerLink href={`#/policy/${r.policy_id}`}>{r.name}</InnerLink>
                      </td>
                      <td>
                        {outcomeText(r.outcome)}
                        {r.problems.map((p) => (
                          <div key={p} className="muted small-text">
                            {p}
                          </div>
                        ))}
                      </td>
                      <td>{r.changed.length ? r.changed.join(", ") : "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </>
        )}
      </Section>
    </div>
  );
}

// ---- the stack editor ------------------------------------------------------------------------------

type Preview = {
  settings: Setting[];
  trace: { type: string; id: string; layer: number; exceptions: number[] }[];
  removed: { type: string; id: string }[];
  relaxed_rules: { profile_id: string; rule_id: string; exception: number }[];
  problems: string[];
};

type Op = StackException["op"];

/** An exception in words, for the table. */
export function exceptionText(e: StackException): string {
  switch (e.op) {
    case "remove":
      return t("Left out");
    case "fields":
      return t("Fields changed: {list}", { list: Object.keys(e.patch).join(", ") });
    case "remove_entries":
      return tn(e.keys.length, "One entry taken out of {list}", "{n} entries taken out of {list}", { list: e.list });
    case "add_entries":
      return tn(e.entries.length, "One entry added to {list}", "{n} entries added to {list}", { list: e.list });
    default:
      return t("Unknown change");
  }
}

/** Builds an exception from the form; throws a message the form shows. */
export function buildException(type: string, id: string, op: Op, reason: string, list: string, json: string): StackException {
  if (!reason.trim()) throw new Error(t("Give a reason: it is kept with the policy and shown to whoever reads it."));
  const base = { type, id: id || "default", reason: reason.trim() };
  if (op === "remove") return { ...base, op };
  let parsed: unknown;
  try {
    parsed = JSON.parse(json || (op === "fields" ? "{}" : "[]"));
  } catch {
    throw new Error(t("The details are not valid JSON."));
  }
  if (op === "fields") {
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error(t("Fields to change are a JSON object, such as {example}.", { example: '{"camera": false}' }));
    return { ...base, op, patch: parsed as Record<string, unknown> };
  }
  if (!list.trim()) throw new Error(t("Name the list the entries belong to."));
  if (!Array.isArray(parsed) || parsed.length === 0) throw new Error(t("Entries are a JSON list with at least one item."));
  return op === "remove_entries" ? { ...base, op, list: list.trim(), keys: parsed } : { ...base, op, list: list.trim(), entries: parsed };
}

function stackLayerText(l: StackLayer, policies: Policy[], templates: PolicyTemplateSummary[]): string {
  switch (l.kind) {
    case "template":
      return t("Template {name}", { name: templates.find((x) => x.id === l.template_id)?.name ?? l.template_id });
    case "policy": {
      const name = policies.find((p) => p.id === l.policy_id)?.name ?? t("a deleted policy");
      return l.follow_latest || !l.version ? t("{name}, follows the latest", { name }) : t("{name} v{version}, pinned", { name, version: String(l.version) });
    }
    default:
      return t("This policy's own settings");
  }
}

/** The stack of a policy: its layers, its exceptions and a preview of what devices would get. */
export function StackEditor({
  policyId,
  stack,
  own,
  onChange,
  onSave,
}: {
  policyId: string;
  stack: PolicyStack | null;
  own: Setting[];
  onChange: (s: PolicyStack | null) => void;
  onSave: () => void;
}) {
  const [policies] = useLoad<{ items: Policy[] }>("/policies");
  const [templates] = useLoad<{ items: PolicyTemplateSummary[] }>("/policy-templates?summary=true");
  const [addKind, setAddKind] = useState<"template" | "policy">("template");
  const [addId, setAddId] = useState("");
  const [follow, setFollow] = useState(true);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const [ex, setEx] = useState({ setting: "", op: "remove" as Op, reason: "", list: "", json: "" });
  const pols = (policies?.items ?? []).filter((p) => p.id !== policyId && !p.deleted_at && !p.root_policy && !p.managed_group_id);
  const tpls = templates?.items ?? [];

  if (!stack) {
    return (
      <div id="policy-stack" className="anchor">
        <Section title={t("Stacked policy")} icon={Layers}>
          <Note>
            {t(
              "Build this policy on a template or on other policies, and relax what they set with exceptions, each with a reason. Devices get the result as one ordinary policy; compliance checks of what you relax are turned off by themselves.",
            )}
          </Note>
          <button onClick={() => onChange({ layers: [{ kind: "own" }], exceptions: [] })}>
            <Layers aria-hidden="true" />
            {t("Build on a template or policy")}
          </button>
        </Section>
      </div>
    );
  }

  const set = (next: Partial<PolicyStack>) => {
    setPreview(null);
    onChange({ ...stack, ...next });
  };
  const move = (i: number, by: number) => {
    const layers = [...stack.layers];
    const j = i + by;
    if (j < 0 || j >= layers.length) return;
    [layers[i], layers[j]] = [layers[j], layers[i]];
    set({ layers });
  };
  const addLayer = () => {
    if (!addId) return;
    const layer: StackLayer =
      addKind === "template"
        ? { kind: "template", template_id: addId }
        : { kind: "policy", policy_id: addId, follow_latest: follow, version: follow ? null : (pols.find((p) => p.id === addId)?.latest_version ?? null) };
    // New bases go below the policy's own settings, which stay on top.
    const at = stack.layers.findIndex((l) => l.kind === "own");
    const layers = [...stack.layers];
    layers.splice(at < 0 ? layers.length : at, 0, layer);
    set({ layers });
    setAddId("");
  };
  const runPreview = async () => {
    setMsg(null);
    try {
      setPreview(await api.post<Preview>("/policy-stacks/resolve", { policy_id: policyId, stack: { layers: stack.layers, exceptions: stack.exceptions }, settings: own }));
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const addException = () => {
    const [type, id] = ex.setting.split("#");
    if (!type) {
      setMsg({ error: t("Choose the setting to relax. Preview the stack first to list them.") });
      return;
    }
    try {
      const e = buildException(type, id ?? "default", ex.op, ex.reason, ex.list, ex.json);
      set({ exceptions: [...stack.exceptions, e] });
      setEx({ setting: "", op: "remove", reason: "", list: "", json: "" });
      setMsg(null);
    } catch (e) {
      setMsg({ error: (e as Error).message });
    }
  };
  const settingKeys = (preview?.settings ?? []).map((s) => `${s.type}#${s.id ?? "default"}`);

  return (
    <div id="policy-stack" className="anchor">
      <Section title={t("Stacked policy")} icon={Layers}>
        <h3>{t("Layers, top wins")}</h3>
        <ol className="stack-layers">
          {[...stack.layers]
            .map((l, i) => ({ l, i }))
            .reverse()
            .map(({ l, i }) => (
              <li key={i} className="row">
                <span>{stackLayerText(l, policies?.items ?? [], tpls)}</span>
                <button className="icon" aria-label={t("Move up")} onClick={() => move(i, 1)} disabled={i === stack.layers.length - 1}>
                  <ArrowUp aria-hidden="true" />
                </button>
                <button className="icon" aria-label={t("Move down")} onClick={() => move(i, -1)} disabled={i === 0}>
                  <ArrowDown aria-hidden="true" />
                </button>
                {l.kind !== "own" && (
                  <button className="icon" aria-label={t("Remove layer")} onClick={() => set({ layers: stack.layers.filter((_, k) => k !== i) })}>
                    <Trash2 aria-hidden="true" />
                  </button>
                )}
              </li>
            ))}
        </ol>
        <div className="row">
          <select value={addKind} onChange={(e) => setAddKind(e.target.value as "template" | "policy")} aria-label={t("Kind of layer")}>
            <option value="template">{t("Template")}</option>
            <option value="policy">{t("Policy")}</option>
          </select>
          <select value={addId} onChange={(e) => setAddId(e.target.value)} aria-label={t("Base")}>
            <option value="">{t("Choose…")}</option>
            {addKind === "template"
              ? tpls.map((x) => (
                  <option key={x.id} value={x.id}>
                    {x.name}
                  </option>
                ))
              : pols.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
          </select>
          {addKind === "policy" && (
            <label>
              <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} /> {t("Follow its latest version")}
            </label>
          )}
          <button onClick={addLayer} disabled={!addId}>
            <Plus aria-hidden="true" />
            {t("Add layer")}
          </button>
        </div>

        <h3>{t("Exceptions")}</h3>
        {stack.exceptions.length === 0 ? (
          <p className="muted">{t("No exceptions: the layers apply as they are.")}</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>{t("Setting")}</th>
                <th>{t("Change")}</th>
                <th>{t("Reason")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {stack.exceptions.map((e, i) => (
                <tr key={i}>
                  <td>
                    <code>
                      {e.type} · {e.id ?? "default"}
                    </code>
                  </td>
                  <td>{exceptionText(e)}</td>
                  <td>{e.reason}</td>
                  <td>
                    <button className="icon" aria-label={t("Remove exception")} onClick={() => set({ exceptions: stack.exceptions.filter((_, k) => k !== i) })}>
                      <Trash2 aria-hidden="true" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <fieldset>
          <legend>{t("Relax a setting")}</legend>
          <div className="row">
            <select value={ex.setting} onChange={(e) => setEx({ ...ex, setting: e.target.value })} aria-label={t("Setting")}>
              <option value="">{settingKeys.length ? t("Choose a setting…") : t("Preview first to list the settings")}</option>
              {settingKeys.map((k) => (
                <option key={k} value={k}>
                  {k.replace("#", " · ")}
                </option>
              ))}
            </select>
            <select value={ex.op} onChange={(e) => setEx({ ...ex, op: e.target.value as Op })} aria-label={t("Change")}>
              <option value="remove">{t("Leave the whole setting out")}</option>
              <option value="fields">{t("Change fields")}</option>
              <option value="remove_entries">{t("Take entries out of a list")}</option>
              <option value="add_entries">{t("Add entries to a list")}</option>
            </select>
          </div>
          {(ex.op === "remove_entries" || ex.op === "add_entries") && (
            <input value={ex.list} onChange={(e) => setEx({ ...ex, list: e.target.value })} placeholder={t("List, such as {example}", { example: "restrictions" })} aria-label={t("List")} />
          )}
          {ex.op !== "remove" && (
            <textarea
              rows={3}
              value={ex.json}
              onChange={(e) => setEx({ ...ex, json: e.target.value })}
              aria-label={t("Details (JSON)")}
              placeholder={ex.op === "fields" ? '{"camera": false}' : ex.op === "remove_entries" ? '[{"name": "Spooler"}]' : '[{"name": "Spooler", "startup": "manual"}]'}
            />
          )}
          <input value={ex.reason} onChange={(e) => setEx({ ...ex, reason: e.target.value })} placeholder={t("Why, such as: the warehouse needs to print")} aria-label={t("Reason")} maxLength={500} />
          <button onClick={addException}>
            <Plus aria-hidden="true" />
            {t("Add exception")}
          </button>
        </fieldset>

        <div className="row">
          <button onClick={runPreview}>
            <Eye aria-hidden="true" />
            {t("Preview the result")}
          </button>
          <button onClick={onSave}>
            <Save aria-hidden="true" />
            {t("Save as draft")}
          </button>
          <button
            onClick={() => {
              if (confirm(t("Stop stacking this policy? It keeps only its own settings from now on."))) onChange(null);
            }}
          >
            <Trash2 aria-hidden="true" />
            {t("Stop stacking")}
          </button>
        </div>
        <Msg msg={msg} />
        {preview && (
          <>
            {preview.problems.map((p) => (
              <Note key={p} tone="bad">
                {p}
              </Note>
            ))}
            <p>
              {tn(preview.settings.length, "Devices get one setting.", "Devices get {n} settings.")}{" "}
              {preview.removed.length > 0 && tn(preview.removed.length, "One is left out by an exception.", "{n} are left out by exceptions.")}{" "}
              {preview.relaxed_rules.length > 0 &&
                tn(preview.relaxed_rules.length, "One compliance check is turned off because its fix was relaxed.", "{n} compliance checks are turned off because their fixes were relaxed.")}
            </p>
            <table>
              <thead>
                <tr>
                  <th>{t("Setting")}</th>
                  <th>{t("From")}</th>
                  <th>{t("Changed by exceptions")}</th>
                </tr>
              </thead>
              <tbody>
                {preview.trace.map((r) => (
                  <tr key={`${r.type}#${r.id}`}>
                    <td>
                      <code>
                        {r.type} · {r.id}
                      </code>
                    </td>
                    <td>{stack.layers[r.layer] ? stackLayerText(stack.layers[r.layer], policies?.items ?? [], tpls) : "-"}</td>
                    <td>{r.exceptions.length ? r.exceptions.map((k) => k + 1).join(", ") : "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </Section>
    </div>
  );
}
