// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Device naming (#/naming): templates such as "{initials}-{model}" that name devices by themselves
// (docs/design/device-naming-rules.md). The default rule is changed here; policies with the setting
// Device naming carry the others. The server fills the templates in; the preview here is its
// answer, never worked out in the browser.
import { useEffect, useRef, useState } from "react";
import { Check, Eye, LayoutTemplate, Pencil, Tag } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Note, ObjLink, PlatformIcon, Section } from "./ui";
import { t, tn } from "./i18n";
import { fieldLabel, NamingTemplateField } from "./namingTemplate";

export interface NamingRule {
  id: string;
  device_group_id?: string | null;
  device_group_name?: string | null;
  policy_id?: string | null;
  policy_name?: string | null;
  platforms: string[];
  enabled: boolean;
  template: string;
  change_hostname: boolean;
  restart: boolean;
  named_devices: number;
}

interface Rules {
  items: NamingRule[];
}

export interface Preview {
  items: { device_id: string; platform: string; current?: string | null; name?: string | null; hostname?: string | null; missing: string[] }[];
  total: number;
  named_by_admin: number;
}

export interface Draft {
  enabled: boolean;
  template: string;
  host: boolean;
  restart: boolean;
}

/** The request for the default rule; a restart only goes with a host name change. */
export function ruleBody(d: Draft): Record<string, unknown> {
  return { enabled: d.enabled, template: d.template.trim(), change_hostname: d.host, restart: d.host && d.restart };
}

export function DeviceNamingPage({ canEdit, go }: { canEdit: boolean; go: (to: string) => void }) {
  const [rules, err, reload] = useLoad<Rules>("/naming-rules");
  const [draft, setDraft] = useState<Draft | null>(null);
  const [applying, setApplying] = useState<NamingRule | null>(null);
  const [msg, setMsg] = useState<Flash>(null);

  return (
    <>
      {draft && rules && (
        <Editor
          start={draft}
          onCancel={() => setDraft(null)}
          onSaved={(r) => {
            setDraft(null);
            setMsg(r.enabled ? t("Saved. New devices are named within a minute.") : t("Saved. The default rule is off."));
            setApplying(r.enabled ? r : null);
            reload();
          }}
        />
      )}
      {applying && (
        <Apply
          key={applying.id}
          rule={applying}
          onDone={(m) => {
            setApplying(null);
            if (m) setMsg(m);
            reload();
          }}
        />
      )}
      <Section
        title={t("Naming rules")}
        icon={Tag}
        actions={
          <button onClick={() => go("policies")}>
            <LayoutTemplate aria-hidden="true" />
            {t("Add to a policy")}
          </button>
        }
      >
        <p className="hint">{t("A rule names devices from what MyDM knows about them, such as their user and model. A name you give a device yourself always wins. A device waits for its name until everything the template needs is known.")}</p>
        <p className="hint">{t("For a rule of its own, give a device group a policy with the setting Device naming. The policy templates have ready-made ones.")}</p>
        {err && <Note tone="bad">{err}</Note>}
        <Msg msg={msg} />
        {!!rules?.items.length && (
          <table>
            <thead>
              <tr>
                <th>{t("For")}</th>
                <th>{t("Template")}</th>
                <th>{t("Host name")}</th>
                <th>{t("Devices")}</th>
                {canEdit && <th />}
              </tr>
            </thead>
            <tbody>
              {rules.items.map((r) => (
                <tr key={r.id}>
                  <td>
                    {r.policy_id ? (
                      <>
                        <ObjLink kind="group" id={r.device_group_id}>{r.device_group_name}</ObjLink>
                        {r.platforms.length < 4 && r.platforms.map((p) => <PlatformIcon key={p} platform={p} />)}
                        <div className="muted small-text">
                          <ObjLink kind="policy" id={r.policy_id}>{r.policy_name}</ObjLink>
                        </div>
                      </>
                    ) : (
                      <>
                        <strong>{t("Default")}</strong>
                        <div className="muted small-text">{t("Devices without a rule in their policies")}</div>
                      </>
                    )}
                  </td>
                  <td>{r.enabled ? <code>{r.template}</code> : <span className="muted">{t("Off")}</span>}</td>
                  <td>{r.enabled && r.change_hostname ? t("Changed too") : t("Stays")}</td>
                  <td>{r.named_devices}</td>
                  {canEdit && (
                    <td>
                      <div className="buttons">
                        {r.enabled && (
                          <button onClick={() => setApplying(r)}>
                            <Eye aria-hidden="true" />
                            {t("Preview and apply")}
                          </button>
                        )}
                        {!r.policy_id && (
                          <button
                            onClick={() => {
                              setApplying(null);
                              setMsg(null);
                              setDraft({ enabled: r.enabled, template: r.template, host: r.change_hostname, restart: r.restart });
                            }}
                          >
                            <Pencil aria-hidden="true" />
                            {t("Edit")}
                          </button>
                        )}
                      </div>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
    </>
  );
}

function HostChoice({ host, restart, onHost, onRestart }: { host: boolean; restart: boolean; onHost: (v: boolean) => void; onRestart: (v: boolean) => void }) {
  return (
    <fieldset className="choices">
      <legend>{t("On Windows, Linux and FreeBSD")}</legend>
      <label>
        <input type="checkbox" checked={host} onChange={(e) => onHost(e.target.checked)} /> {t("Also change the computer's own host name")}
      </label>
      {host && (
        <>
          <p className="hint">{t("The name is made to fit: at most 15 letters, digits and hyphens on Windows, with serial numbers kept whole. It is changed once per device. Kubernetes nodes and computers joined to a domain are left as they are.")}</p>
          <label>
            <input type="checkbox" checked={restart} onChange={(e) => onRestart(e.target.checked)} /> {t("Restart Windows PCs as soon as their update schedule allows")}
          </label>
        </>
      )}
    </fieldset>
  );
}

function Editor({ start, onCancel, onSaved }: { start: Draft; onCancel: () => void; onSaved: (r: NamingRule) => void }) {
  const [d, setD] = useState(start);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setBusy(true);
    setErr(null);
    try {
      onSaved(await api.put<NamingRule>("/naming-rules", ruleBody(d)));
    } catch (e) {
      setErr((e as Error).message);
      setBusy(false);
    }
  };
  return (
    <Section title={t("Default naming rule")} icon={Tag}>
      <label>
        <input type="checkbox" checked={d.enabled} onChange={(e) => setD({ ...d, enabled: e.target.checked })} /> {t("Name devices by themselves")}
      </label>
      {d.enabled && (
        <>
      <NamingTemplateField value={d.template} onChange={(template) => setD({ ...d, template })} host={d.host} />
      <HostChoice host={d.host} restart={d.restart} onHost={(host) => setD({ ...d, host })} onRestart={(restart) => setD({ ...d, restart })} />
      <PreviewTable draft={d} />
        </>
      )}
      {err && <Note tone="bad">{err}</Note>}
      <div className="buttons">
        <button className="primary" disabled={busy || !d.template.trim()} onClick={save}>
          <Check aria-hidden="true" />
          {t("Save")}
        </button>
        <button onClick={onCancel}>{t("Cancel")}</button>
      </div>
    </Section>
  );
}

/** What the server would call the devices, asked again a moment after the last change. */
function PreviewTable({ draft, rule, onLoaded }: { draft: Pick<Draft, "template" | "host">; rule?: string; onLoaded?: (p: Preview) => void }) {
  const [p, setP] = useState<Preview | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const body = JSON.stringify({ ...(rule ? { rule_id: rule } : {}), template: draft.template.trim(), change_hostname: draft.host });
  const loaded = useRef(onLoaded);
  loaded.current = onLoaded;
  useEffect(() => {
    let live = true;
    const timer = setTimeout(() => {
      api
        .post<Preview>("/naming-rules/preview", JSON.parse(body))
        .then((r) => {
          if (!live) return;
          setP(r);
          setErr(null);
          loaded.current?.(r);
        })
        .catch((e: Error) => {
          if (!live) return;
          setP(null);
          setErr(e.message);
        });
    }, 400);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [body]);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!p) return null;
  return (
    <>
      <h3>{t("Preview")}</h3>
      {p.total === 0 ? (
        <p className="muted">{t("No devices here yet.")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Now")}</th>
              <th>{t("Name")}</th>
              {draft.host && <th>{t("Host name")}</th>}
            </tr>
          </thead>
          <tbody>
            {p.items.map((r) => (
              <tr key={r.device_id}>
                <td>
                  <PlatformIcon platform={r.platform} /> <ObjLink kind="device" id={r.device_id}>{r.current ?? "—"}</ObjLink>
                </td>
                <td>{r.name ?? <span className="muted">{t("Waits for: {what}", { what: r.missing.map(fieldLabel).join(", ") })}</span>}</td>
                {draft.host && <td>{r.hostname ?? <span className="muted">{t("Stays")}</span>}</td>}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {p.total > p.items.length && <p className="muted">{tn(p.total - p.items.length, "And {n} more device.", "And {n} more devices.")}</p>}
      {p.named_by_admin > 0 && <p className="muted">{tn(p.named_by_admin, "{n} device keeps the name an admin gave it.", "{n} devices keep the names an admin gave them.")}</p>}
    </>
  );
}

function Apply({ rule, onDone }: { rule: NamingRule; onDone: (msg: Flash) => void }) {
  const [host, setHost] = useState(false);
  const [restart, setRestart] = useState(false);
  const [busy, setBusy] = useState(false);
  const [total, setTotal] = useState(0);
  const apply = async () => {
    setBusy(true);
    try {
      const r = await api.post<{ renamed: number }>(`/naming-rules/${rule.id}/apply`, { change_hostname: host, restart: host && restart });
      onDone(tn(r.renamed, "{n} device renamed.", "{n} devices renamed."));
    } catch (e) {
      onDone(fail(e));
    }
  };
  return (
    <Section title={t("Rename the devices already enrolled?")} icon={Eye}>
      <p className="hint">{t("The rule names devices that enroll from now on. Those already enrolled keep their names unless you rename them here.")}</p>
      <HostChoice host={host} restart={restart} onHost={setHost} onRestart={setRestart} />
      <PreviewTable rule={rule.id} draft={{ template: rule.template, host }} onLoaded={(p) => setTotal(p.total)} />
      <div className="buttons">
        <button className="primary" disabled={busy || total === 0} onClick={apply}>
          <Check aria-hidden="true" />
          {t("Rename these devices")}
        </button>
        <button onClick={() => onDone(null)}>{t("Not now")}</button>
      </div>
    </Section>
  );
}
