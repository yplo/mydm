// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Sites page (docs/design/network-edge-and-staging-sites.md, phase 1): branch sites, the device
// groups each serves and its edges (content caches). Adding an edge shows its one-time join token
// once; the edge's own reports (cache, WAN, last seen) come back here. API: /api/v1/sites and
// /api/v1/edges (mdm-api/src/sites.rs). Below them, remote staging machines (stagingMachines.tsx).

import { useState } from "react";
import { KeyRound, MapPin, Plus, RefreshCw, Server, Trash2 } from "lucide-react";
import { api, type Group } from "./api";
import { useLoad } from "./pages";
import { formatBytes } from "./readable";
import { Empty, Note, Section, Status } from "./ui";
import { fmtDateTime, t } from "./i18n";
import { StagingMachines } from "./stagingMachines";
import { CopyButton } from "./copy";
import { Copyable } from "./copyField";

interface Edge {
  id: string;
  site_id: string;
  name: string;
  url: string;
  status: string;
  join_expires_at?: string | null;
  last_seen_at?: string | null;
  report: { cache_bytes?: number; items?: number; missing_items?: number; wan_ok?: boolean; version?: string };
  /** What devices reported about the edge in the last 24 hours, per kind. */
  reports_24h?: Record<string, { reports: number; devices: number }>;
}

interface Site {
  id: string;
  name: string;
  group_ids: string[];
  edges: Edge[];
}

const EXAMPLE_URL = "http://edge1.branch.lan:8081"; // i18n-ignore

/** What devices reported about an edge: bad files first (they can revoke it), then the rest. */
function EdgeReports({ r }: { r?: Record<string, { reports: number; devices: number }> }) {
  if (!r || !Object.keys(r).length) return <span className="muted">{t("None")}</span>;
  const line = (kind: string, label: string, tone: string) =>
    r[kind] ? (
      <div>
        <Status value={tone} label={t("{label}: {n} from {d} devices", { label, n: String(r[kind].reports), d: String(r[kind].devices) })} />
      </div>
    ) : null;
  return (
    <>
      {line("hash_mismatch", t("Files that didn't match"), "fail")}
      {line("unreachable", t("Unreachable"), "pending")}
      {line("http_error", t("Errors"), "pending")}
    </>
  );
}

/** A join token, shown once with a copy button. */
function JoinToken({ token, expires }: { token: string; expires?: string | null }) {
  return (
    <Note tone="ok">
      {t("Join token for the edge, shown only now. Put it in the edge's MDM_EDGE_TOKEN_FILE; it works once, until {time}.", {
        time: fmtDateTime(expires ?? null),
      })}
      <div className="row">
        <code className="mono">{token}</code>
        <CopyButton text={token} />
      </div>
    </Note>
  );
}

function SiteCard({ site, groups, canManage, reload }: { site: Site; groups: Group[]; canManage: boolean; reload: () => void }) {
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [token, setToken] = useState<{ token: string; expires?: string | null } | null>(null);
  const [edgeName, setEdgeName] = useState("");
  const [edgeUrl, setEdgeUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    setMsg(null);
    try {
      await f();
      reload();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  const toggleGroup = (gid: string) =>
    run(async () => {
      const ids = site.group_ids.includes(gid) ? site.group_ids.filter((g) => g !== gid) : [...site.group_ids, gid];
      await api.patch(`/sites/${site.id}`, { group_ids: ids });
    });
  const addEdge = () =>
    run(async () => {
      const r = await api.post<{ join_token: string; join_expires_at?: string }>(`/sites/${site.id}/edges`, { name: edgeName.trim(), url: edgeUrl.trim() });
      setToken({ token: r.join_token, expires: r.join_expires_at });
      setEdgeName("");
      setEdgeUrl("");
    });
  const newToken = (e: Edge) =>
    run(async () => {
      if (!window.confirm(t("A new join token for {name}? The edge joins again; its current credential stops working.", { name: e.name }))) return;
      const r = await api.post<{ join_token: string; join_expires_at?: string }>(`/edges/${e.id}/join-token`, {});
      setToken({ token: r.join_token, expires: r.join_expires_at });
    });
  const revoke = (e: Edge) =>
    run(async () => {
      if (!window.confirm(t("Revoke {name}? It stops at once and devices fall back to the server.", { name: e.name }))) return;
      await api.del(`/edges/${e.id}`);
    });
  const remove = () =>
    run(async () => {
      if (!window.confirm(t("Delete site {name}? Its edges are revoked and its groups download from the server again.", { name: site.name }))) return;
      await api.del(`/sites/${site.id}`);
    });
  return (
    <Section
      title={site.name}
      icon={MapPin}
      actions={
        canManage && (
          <button className="secondary" disabled={busy} onClick={remove}>
            <Trash2 size={14} /> {t("Delete site")}
          </button>
        )
      }
    >
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
      {token && <JoinToken token={token.token} expires={token.expires} />}
      <h4>{t("Device groups at this site")}</h4>
      <div className="row wrap">
        {groups.map((g) => (
          <label key={g.id} className="check">
            <input type="checkbox" disabled={!canManage || busy} checked={site.group_ids.includes(g.id)} onChange={() => void toggleGroup(g.id)} /> {g.name}
          </label>
        ))}
      </div>
      <h4>{t("Edges")}</h4>
      {!site.edges.length ? (
        <p className="muted">{t("No edge yet. Devices of these groups download from the server.")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Name")}</th>
              <th>{t("Address")}</th>
              <th>{t("State")}</th>
              <th>{t("Cache")}</th>
              <th>{t("Device reports (24 h)")}</th>
              <th>{t("Last seen")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {site.edges.map((e) => (
              <tr key={e.id}>
                <td>{e.name}</td>
                <td>
                  <code>
                    <Copyable quiet="touch" value={e.url} what={t("Address")} />
                  </code>
                </td>
                <td>
                  <Status value={e.status} label={e.status === "pending" ? t("Waiting to join") : e.status === "active" ? (e.report.wan_ok === false ? t("Server unreachable") : t("Active")) : t("Revoked")} />
                </td>
                <td>
                  {e.report.items !== undefined
                    ? t("{n} files, {size}", { n: String(e.report.items), size: formatBytes(e.report.cache_bytes ?? 0) }) +
                      (e.report.missing_items ? " · " + t("{n} still to fetch", { n: String(e.report.missing_items) }) : "")
                    : "—"}
                </td>
                <td>
                  <EdgeReports r={e.reports_24h} />
                </td>
                <td>{fmtDateTime(e.last_seen_at ?? null)}</td>
                <td>
                  {canManage && e.status !== "revoked" && (
                    <div className="row">
                      <button className="secondary" disabled={busy} onClick={() => newToken(e)}>
                        <KeyRound size={14} /> {t("New join token")}
                      </button>
                      <button className="secondary" disabled={busy} onClick={() => revoke(e)}>
                        {t("Revoke")}
                      </button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {canManage && (
        <div className="row wrap">
          <input aria-label={t("Edge name")} placeholder={t("Edge name")} value={edgeName} onChange={(e) => setEdgeName(e.target.value)} />
          {/* The example address is not text to translate. */}
          <input aria-label={t("Edge address")} placeholder={EXAMPLE_URL} value={edgeUrl} onChange={(e) => setEdgeUrl(e.target.value)} />
          <button className="primary" disabled={busy || !edgeName.trim() || !edgeUrl.trim()} onClick={addEdge}>
            <Server size={14} /> {t("Add edge")}
          </button>
        </div>
      )}
    </Section>
  );
}

export function Sites({ canManage }: { canManage: boolean }) {
  const [data, err, reload] = useLoad<{ items: Site[] }>("/sites");
  const [groups] = useLoad<Group[]>("/device-groups");
  const [name, setName] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const create = async () => {
    setMsg(null);
    try {
      await api.post("/sites", { name: name.trim(), group_ids: [] });
      setName("");
      reload();
    } catch (x) {
      setMsg((x as Error).message);
    }
  };
  return (
    <>
      <p className="hint">
        {t("A site is a branch location. Its edges are content caches on the branch network: devices of the site's groups download apps, updates and agent packages from them first, and from the server when an edge doesn't answer. Every file is still checked against the signed policy.")}{" "}
        {t("Devices report edges that serve files that don't match: once enough different devices do (Settings, Content), the edge is revoked automatically.")}
      </p>
      {err && <Note tone="bad">{err}</Note>}
      {msg && <Note tone="bad">{msg}</Note>}
      {canManage && (
        <div id="sites-form" className="anchor">
          <Section title={t("New site")} icon={Plus} actions={<button className="secondary" onClick={reload}><RefreshCw size={14} /> {t("Refresh")}</button>}>
            <div className="row">
              <input aria-label={t("Site name")} placeholder={t("Site name")} value={name} onChange={(e) => setName(e.target.value)} />
              <button className="primary" disabled={!name.trim()} onClick={create}>
                <Plus size={14} /> {t("Add site")}
              </button>
            </div>
          </Section>
        </div>
      )}
      {data === null ? (
        <p className="muted">{t("Loading…")}</p>
      ) : !data.items.length ? (
        <Empty icon={MapPin}>{t("No site yet. Add one for each branch that should get an edge.")}</Empty>
      ) : (
        data.items.map((s) => <SiteCard key={s.id} site={s} groups={groups ?? []} canManage={canManage} reload={reload} />)
      )}
      <StagingMachines canManage={canManage} />
    </>
  );
}
