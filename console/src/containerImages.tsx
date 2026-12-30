// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Containers on a device and whether their image has an update (docs/design/
// helm-and-container-updates.md, "Finding updates"): the server compares the registry digest the
// device pulled with what the tracked tag or pattern names now. Track watches the image for new
// versions and changes nothing on devices. Manage puts the container into a policy
// (`linux.container_update@1`, "Containers"), so approved versions reach it with its settings kept.
import { useEffect, useState } from "react";
import { Container, X } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, Note, Section, Status } from "./ui";
import { t } from "./i18n";

export interface ImageSource {
  source_id: string;
  app_id: string;
  feed_name: string;
  address?: string | null;
  copy?: string | null;
  follows: string;
  applies: boolean;
  newest_version?: string | null;
  newest_digest?: string | null;
  newest_label?: string | null;
  update_available?: boolean | null;
}

export interface ContainerImage {
  engine: string;
  name: string;
  image?: string | null;
  address?: string | null;
  tag?: string | null;
  track?: { registry: string; repository: string; follow: string } | null;
  state?: string | null;
  digests: string[];
  status: "update_available" | "up_to_date" | "not_reported" | "waiting" | "other_tag" | "not_tracked" | "local" | string;
  sources: ImageSource[];
  managed_by?: string | null;
  manageable?: boolean;
  project?: string | null;
}

/** `sha256:0123456789ab…` as its first twelve hex digits. */
export const shortDigest = (d?: string | null) => (d ? d.replace(/^sha256:/, "").slice(0, 12) : ""); // i18n-ignore

/** What a newer version is called: its tag for a pattern, else the image's own version label or its digest. */
export function newestName(s: ImageSource): string {
  if (s.newest_version && !s.newest_version.includes("+")) return s.newest_version;
  return s.newest_label || shortDigest(s.newest_digest) || "";
}

function StatusCell({ c }: { c: ContainerImage }) {
  const s = c.sources.find((x) => x.applies);
  switch (c.status) {
    case "update_available":
      return <Status value="pending" label={s && newestName(s) ? t("Update to {version}", { version: newestName(s) }) : t("Update available")} />;
    case "up_to_date":
      return <Status value="ok" label={t("Up to date")} />;
    case "not_reported":
      return <span className="muted">{t("Not reported: update the agent")}</span>;
    case "waiting":
      return <span className="muted">{t("Waiting for the first check")}</span>;
    case "other_tag":
      return <span className="muted">{t("Tracked for another tag ({tags})", { tags: c.sources.map((x) => x.follows).join(", ") })}</span>;
    case "local":
      return <span className="muted">{t("Built on the device")}</span>;
    default:
      return <span className="muted">{t("Not tracked")}</span>;
  }
}

/** Track the image: its registry becomes a feed if it isn't one, the image a tracked app following the suggested tag or pattern. */
async function track(h: { registry: string; repository: string; follow: string }) {
  const host = (u: string) => {
    try {
      const n = new URL(u).host.toLowerCase();
      return ["index.docker.io", "registry-1.docker.io", "hub.docker.com", "registry.hub.docker.com"].includes(n) ? "docker.io" : n; // i18n-ignore
    } catch {
      return "";
    }
  };
  const feeds = await api.get<{ id: string; kind: string; url: string }[]>("/app-feeds");
  let feed = feeds.find((f) => f.kind === "oci" && host(f.url) === h.registry)?.id;
  if (!feed) feed = (await api.post<{ id: string }>("/app-feeds", { name: `Registry: ${h.registry}`, kind: "oci", url: `https://${h.registry}` })).id; // i18n-ignore
  await api.post("/app-updates/sources", { feed_id: feed, package_id: h.repository, prefs: { follow: h.follow } });
}

function ManageDialog({ deviceId, c, onClose, onDone }: { deviceId: string; c: ContainerImage; onClose: () => void; onDone: () => void }) {
  const [policies] = useLoad<{ id: string; name: string; managed_group_id?: string | null }[]>("/policies");
  const usable = c.sources.filter((s) => s.applies);
  const [policy, setPolicy] = useState("");
  const [source, setSource] = useState(usable[0]?.source_id ?? "");
  const [editCompose, setEditCompose] = useState(false);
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
      const r = await api.post<{ version: number; platform: string }>(`/devices/${deviceId}/container-images/manage`, {
        engine: c.engine,
        name: c.name,
        source_id: source,
        policy_id: policy,
        edit_compose: editCompose || undefined,
      });
      setDone(true);
      setMsg(t("{name} is managed. Staging now downloads the image for {platform}; approve a version to update the container.", { name: c.name, platform: r.platform }));
      onDone();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const title = t("Manage {name}", { name: c.name });
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={title} onClick={(e) => e.stopPropagation()}>
        <header className="row">
          <h2>{title}</h2>
          <button className="icon-only" aria-label={t("Close")} onClick={onClose}>
            <X size={16} aria-hidden="true" />
          </button>
        </header>
        <p>{t("MyDM then moves this container to the image versions you approve and keeps everything else about it: its name, volumes, networks, ports and restart rule. When the new container isn't healthy within a minute, the old one comes back.")}</p>
        <Note>{t("The container is away for a few seconds while it is replaced. Its environment and data stay on the device and never appear in MyDM. A database's data isn't rolled back with the image.")}</Note>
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
          <p className="hint">{t("It updates this container on every device that has the policy and a container of this name, and never makes one.")}</p>
        </label>
        <label className="field">
          <span className="label">{t("Updates come from")}</span>
          <select value={source} onChange={(e) => setSource(e.target.value)}>
            {usable.map((s) => (
              <option key={s.source_id} value={s.source_id}>
                {s.address ?? s.feed_name} ({s.follows})
              </option>
            ))}
          </select>
        </label>
        {c.project && (
          <>
            <label className="check">
              <input type="checkbox" checked={editCompose} onChange={(e) => setEditCompose(e.target.checked)} />
              <span>{t("Change the tag in the Compose file")}</span>
            </label>
            <p className="hint">{t("Only for a Compose service that names a fixed version: MyDM changes that one line and puts it back when the update fails. A Compose file kept in Git is better changed there.")}</p>
          </>
        )}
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

/** The containers of a device outside Kubernetes with their image updates; nothing where the device has none. */
export function DeviceContainerImages({ id }: { id: string }) {
  const [data, , reload] = useLoad<{ can_manage?: boolean; items: ContainerImage[] }>(`/devices/${id}/container-images`);
  const [managing, setManaging] = useState<ContainerImage | null>(null);
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  if (!data?.items.length) return null;
  const start = async (c: ContainerImage) => {
    if (!c.track) return;
    setBusy(c.name);
    try {
      await track(c.track);
      setMsg(t("{name} is tracked. Its versions appear after the first check, within a few minutes.", { name: c.address ?? c.name }));
      reload();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy("");
    }
  };
  return (
    <Section title={t("Containers")} icon={Container}>
      <Msg msg={msg} />
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t("Name")}</th>
              <th>{t("Image")}</th>
              <th>{t("Update")}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {data.items.map((c) => (
              <tr key={`${c.engine}/${c.name}`}>
                <td>
                  <strong>{c.name}</strong>
                  <div className="muted">
                    {c.engine}
                    {c.state ? ` · ${c.state}` : ""}
                  </div>
                </td>
                <td>
                  {c.image ?? "—"}
                  {c.digests[0] && (
                    <div className="muted" title={c.digests.join("\n")}>
                      {shortDigest(c.digests[0])}
                    </div>
                  )}
                </td>
                <td>
                  <StatusCell c={c} />
                </td>
                <td>
                  {c.sources.length === 0 && c.track && c.status !== "local" ? (
                    <button disabled={!!busy} onClick={() => void start(c)}>
                      {t("Track")}
                    </button>
                  ) : c.sources[0] ? (
                    <div className="row">
                      <InnerLink href={`#/app/${c.sources[0].app_id}`}>{c.sources[0].feed_name}</InnerLink>
                      {c.managed_by ? (
                        <Status value="ok" label={t("Managed")} />
                      ) : (
                        c.manageable &&
                        c.sources.some((s) => s.applies) && (
                          <button disabled={!data.can_manage} title={data.can_manage ? undefined : t("Update the device's agent to manage containers.")} onClick={() => setManaging(c)}>
                            {t("Manage…")}
                          </button>
                        )
                      )}
                    </div>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {managing && <ManageDialog deviceId={id} c={managing} onClose={() => setManaging(null)} onDone={reload} />}
    </Section>
  );
}
