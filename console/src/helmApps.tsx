// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Helm apps of a device's Kubernetes and their updates (docs/design/helm-and-container-updates.md,
// "Helm apps"): Track watches the publisher's chart for new versions and changes nothing on
// devices; Manage puts the app into a policy on the version it runs, so approved versions reach it
// with its settings kept.
import { useEffect, useState } from "react";
import { Ship, X } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, Note, Section, Status } from "./ui";
import { t } from "./i18n";

export interface ChartSource {
  source_id: string;
  feed_name: string;
  address?: string | null;
  copy?: string | null;
  newest_version?: string | null;
  newest_app_version?: string | null;
  approved_version?: string | null;
  update_available: boolean;
}

export interface HelmApp {
  cluster: string;
  namespace: string;
  name: string;
  chart?: string | null;
  version?: string | null;
  status?: string | null;
  sources: ChartSource[];
  official?: { repository: string; chart: string } | null;
  managed_by?: string | null;
}

/** Labels of pods an update should wait for, by chart: work that a restart would cut off. */
export const waitLabelOf = (chart?: string | null) => (chart === "gitlab-runner" ? "job.runner.gitlab.com/pod" : ""); // i18n-ignore

/** What the update column says about an app. */
export function updateState(a: HelmApp): "available" | "current" | "unknown" | "untracked" {
  const s = a.sources[0];
  if (!s) return "untracked";
  if (!s.newest_version || !a.version) return "unknown";
  return s.update_available ? "available" : "current";
}

function copyText(s: ChartSource): string {
  if (s.copy === "official") return t("Official copy");
  return s.copy === "other" ? t("Not the official copy") : t("Official copy not known");
}

function UpdateCell({ a }: { a: HelmApp }) {
  const s = a.sources[0];
  const state = updateState(a);
  if (state === "untracked") return <span className="muted">{t("Not tracked")}</span>;
  if (state === "unknown") return <span className="muted">{t("Waiting for the first check")}</span>;
  return (
    <>
      {state === "available" ? <Status value="pending" label={t("Update to {version}", { version: s.newest_version ?? "" })} /> : <Status value="ok" label={t("Up to date")} />}
      {state === "available" && s.newest_app_version && <div className="muted">{t("App version {version}", { version: s.newest_app_version })}</div>}
      <div className="muted" title={s.address ?? undefined}>
        {copyText(s)}
      </div>
    </>
  );
}

/** Track the publisher's chart: its repository becomes a feed if it isn't one, the chart a tracked app. */
async function track(o: { repository: string; chart: string }) {
  const trim = (u: string) => u.replace(/\/+$/, "").toLowerCase();
  const feeds = await api.get<{ id: string; kind: string; url: string }[]>("/app-feeds");
  let feed = feeds.find((f) => f.kind === "helm" && trim(f.url) === trim(o.repository))?.id;
  if (!feed) {
    const host = new URL(o.repository).host;
    feed = (await api.post<{ id: string }>("/app-feeds", { name: `Helm: ${host}`, kind: "helm", url: o.repository })).id; // i18n-ignore
  }
  await api.post("/app-updates/sources", { feed_id: feed, package_id: o.chart });
}

function ManageDialog({ deviceId, app, onClose, onDone }: { deviceId: string; app: HelmApp; onClose: () => void; onDone: () => void }) {
  const [policies] = useLoad<{ id: string; name: string; managed_group_id?: string | null }[]>("/policies");
  const [policy, setPolicy] = useState("");
  const [source, setSource] = useState(app.sources[0]?.source_id ?? "");
  const [label, setLabel] = useState(waitLabelOf(app.chart));
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const [done, setDone] = useState(false);
  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose(); // i18n-ignore
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onClose]);
  const add = async () => {
    setBusy(true);
    try {
      const r = await api.post<{ version: number; chart_version: string }>(`/devices/${deviceId}/helm-apps/manage`, {
        cluster: app.cluster,
        namespace: app.namespace,
        name: app.name,
        source_id: source,
        policy_id: policy,
        wait_for_pods: label.trim() || undefined,
      });
      setDone(true);
      setMsg(t("{name} is managed. It stays on {version} until an approved version is rolled out.", { name: app.name, version: r.chart_version }));
      onDone();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const title = t("Manage {name}", { name: app.name });
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={title} onClick={(e) => e.stopPropagation()}>
        <header className="row">
          <h2>{title}</h2>
          <button className="icon-only" aria-label={t("Close")} onClick={onClose}>
            <X size={16} aria-hidden="true" />
          </button>
        </header>
        <p>{t("MyDM then updates this app to the chart versions you approve and keeps the settings it was installed with. When the new version isn't ready in time, the old one comes back.")}</p>
        <Note>{t("The settings stay in the cluster and never appear in MyDM. Check the app's release notes before approving a version: a setting the new chart renamed or removed no longer has an effect. A database's data isn't rolled back with the app.")}</Note>
        <label className="field">
          <span className="label">{t("Policy")}</span>
          <select value={policy} onChange={(e) => setPolicy(e.target.value)} autoFocus>
            <option value="">{t("Choose a policy…")}</option>
            {(policies ?? [])
              .filter((p) => !p.managed_group_id)
              .map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
          </select>
          <p className="hint">{t("It updates this app on every device that has the policy and the app, and never installs it.")}</p>
        </label>
        <label className="field">
          <span className="label">{t("Updates come from")}</span>
          <select value={source} onChange={(e) => setSource(e.target.value)}>
            {app.sources.map((s) => (
              <option key={s.source_id} value={s.source_id}>
                {s.address ?? s.feed_name} ({copyText(s)})
              </option>
            ))}
          </select>
          <p className="hint">{t("Choose the repository the app was installed from.")}</p>
        </label>
        <label className="field">
          <span className="label">{t("Wait while pods with this label run")}</span>
          <input className="mono" value={label} onChange={(e) => setLabel(e.target.value)} />
          <p className="hint">{t("Optional. So an update doesn't cut off running work, such as GitLab jobs. After 24 hours it goes ahead.")}</p>
        </label>
        <Msg msg={msg} />
        <div className="row">
          {done ? (
            <button className="primary" onClick={onClose}>
              {t("Close")}
            </button>
          ) : (
            <button className="primary" disabled={busy || !policy || !source} onClick={() => void add()}>
              {t("Manage")}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

/** The Helm apps of a device with their updates; nothing where the device has none. */
export function DeviceHelmApps({ id }: { id: string }) {
  const [data, , reload] = useLoad<{ can_manage: boolean; items: HelmApp[] }>(`/devices/${id}/helm-apps`);
  const [managing, setManaging] = useState<HelmApp | null>(null);
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  if (!data?.items.length) return null;
  const start = async (a: HelmApp) => {
    if (!a.official) return;
    setBusy(a.name);
    try {
      await track(a.official);
      setMsg(t("{name} is tracked. Its versions appear after the first check, within a few minutes.", { name: a.name }));
      reload();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy("");
    }
  };
  return (
    <Section title={t("Helm apps")} icon={Ship}>
      <Msg msg={msg} />
      {!data.can_manage && <p className="hint">{t("This device's agent shows Helm apps but can't update them yet: update the agent to manage them.")}</p>}
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t("Name")}</th>
              <th>{t("Helm chart")}</th>
              <th>{t("Chart version")}</th>
              <th>{t("Update")}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {data.items.map((a) => (
              <tr key={`${a.cluster}/${a.namespace}/${a.name}`}>
                <td>
                  <strong>{a.name}</strong>
                  <div className="muted">
                    {a.cluster} / {a.namespace}
                  </div>
                </td>
                <td>{a.chart ?? "—"}</td>
                <td>{a.version ?? "—"}</td>
                <td>
                  <UpdateCell a={a} />
                </td>
                <td>
                  {a.managed_by ? (
                    <Status value="ok" label={t("Managed")} />
                  ) : a.sources.length > 0 ? (
                    <button disabled={!data.can_manage} onClick={() => setManaging(a)}>
                      {t("Manage…")}
                    </button>
                  ) : a.official ? (
                    <button disabled={!!busy} onClick={() => void start(a)}>
                      {t("Track")}
                    </button>
                  ) : (
                    <InnerLink href="#/settings/app-feeds">{t("Add its repository")}</InnerLink>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {managing && <ManageDialog deviceId={id} app={managing} onClose={() => setManaging(null)} onDone={reload} />}
    </Section>
  );
}
