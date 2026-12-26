// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// How an app got onto a device (docs/design/app-provenance-tracing.md, "The chain in the console"): feed, catalog
// app, policy version, installer, device and the programs it wrote, on the app's page (per device) and on the
// device's page (per app).
import { useState, type ReactNode } from "react";
import { AppWindow, FileSliders, Globe, HardDriveDownload, MonitorSmartphone, Package, RefreshCw, Rss, Route, type LucideIcon } from "lucide-react";
import { useLoad } from "./pages";
import { InnerLink, Empty, Note, Section, Status } from "./ui";
import { formatBytes } from "./readable";
import { fmtDateTime, t, tn } from "./i18n";
import { factLabel, factValue, fromMydm, installedBy, matchesSearch, programName, signerText, type Chain, type Trace, type UsualOrigin } from "./provenance";

function Step({ icon: I, label, children }: { icon: LucideIcon; label: string; children: ReactNode }) {
  return (
    <li>
      <span className="chain-label">
        <I size={16} aria-hidden="true" /> {label}
      </span>
      {children}
    </li>
  );
}

function Hash({ value }: { value?: string | null }) {
  if (!value) return null;
  return (
    <span className="mono small-text" title={value}>
      SHA-256 {value.slice(0, 12)}…
    </span>
  );
}

/** One app's steps, first to last. A step nobody reported says so instead of being left out. */
export function ChainSteps({ c }: { c: Chain }) {
  const x = c.trace;
  const mdm = fromMydm(x);
  // MyDM's own installer; whatever brought the version of today is an update.
  const installer = x.first ? (x.first.sha256 ? { sha256: x.first.sha256 } as NonNullable<Trace["installer"]> : null) : x.installer;
  const unknown = <span className="muted">{c.traced ? t("Not known") : t("Not reported by this device's agent")}</span>;
  const signer = signerText(x.app_signer);
  return (
    <ol className="chain">
      {mdm ? (
        <>
          <Step icon={Rss} label={t("Feed")}>
            {c.feed ? (
              <>
                <strong>{c.feed.feed_name}</strong>
                <span className="small-text">
                  {c.feed.package_id} {c.feed.version}
                </span>
                {c.feed.approved_at && <span className="small-text">{t("Approved {when} by {who}", { when: fmtDateTime(c.feed.approved_at), who: c.feed.approved_by ?? "—" })}</span>}
              </>
            ) : c.package ? (
              <span className="muted">{t("None: uploaded or added by hand")}</span>
            ) : (
              unknown
            )}
          </Step>
          <Step icon={Package} label={t("Catalog app")}>
            {c.app ? <InnerLink href={`#/app/${c.app.id}`}>{c.app.name}</InnerLink> : unknown}
          </Step>
          <Step icon={FileSliders} label={t("Policy")}>
            {c.policy ? (
              <>
                {c.policy.deleted ? <strong>{c.policy.name}</strong> : <InnerLink href={`#/policy/${c.policy.id}`}>{c.policy.name}</InnerLink>}
                <span className="small-text">{t("Version {version}", { version: c.policy.version })}</span>
                <span className="small-text">{t("Published {when} by {who}", { when: fmtDateTime(c.policy.published_at), who: c.policy.published_by })}</span>
                {c.policy.deleted && <span className="small-text">{t("Deleted since")}</span>}
              </>
            ) : (
              unknown
            )}
          </Step>
        </>
      ) : (
        <Step icon={Globe} label={t("Came from")}>
          <strong>{installedBy(x.channel)}</strong>
          {x.origin && <span className="small-text">{x.origin}</span>}
          {x.by && <span className="small-text">{t("Account: {account}", { account: x.by })}</span>}
        </Step>
      )}
      <Step icon={HardDriveDownload} label={t("Installer")}>
        {installer ? (
          <>
            <strong>{c.package?.filename ?? installer.file ?? t("Package")}</strong>
            {c.package && <span className="small-text">{formatBytes(c.package.size)}</span>}
            {installer.signer && <span className="small-text">{signerText(installer.signer)}</span>}
            <Hash value={installer.sha256} />
          </>
        ) : (
          unknown
        )}
      </Step>
      <Step icon={MonitorSmartphone} label={t("Installed")}>
        <InnerLink href={`#/device/${c.device_id}/app-origins`}>{c.hostname || c.device_id}</InnerLink>
        <span className="small-text">
          {x.name} {x.first ? x.first.version : x.version}
        </span>
        {(x.first ? x.first.at : x.installed_at) && <span className="small-text">{fmtDateTime((x.first ? x.first.at : x.installed_at)!)}</span>}
      </Step>
      {!!x.updates?.length && (
        <Step icon={RefreshCw} label={t("Updated outside MyDM")}>
          {x.updates.map((u) => (
            <div key={u.at + u.to}>
              <strong>{u.from ? t("{from} to {to}", { from: u.from, to: u.to }) : u.to}</strong>
              <span className="small-text"> {fmtDateTime(u.at)}</span>
              {!!u.signers?.length && <div className="small-text">{t("Signed by {signer}", { signer: u.signers.join(", ") })}</div>}
              {u.same_signer === true && <div className="small-text">{t("The same signer as before")}</div>}
              {u.same_signer === false && <Status value="failed" label={t("Not the same signer as before")} />}
            </div>
          ))}
        </Step>
      )}
      <Step icon={AppWindow} label={t("Programs")}>
        {x.programs?.length ? (
          <>
            {x.programs.map((p) => (
              <details key={p.path}>
                <summary>{programName(p.path)}</summary>
                <span className="mono small-text chain-path">{p.path}</span>
                <span className="mono small-text chain-path">{p.sha256 ?? ""}</span>
              </details>
            ))}
            {x.programs_total && <span className="small-text">{tn(x.programs_total, "{n} program in all", "{n} programs in all")}</span>}
            {signer && <span className="small-text">{signer}</span>}
          </>
        ) : (
          unknown
        )}
      </Step>
    </ol>
  );
}

function ChainList({ items, title }: { items: Chain[]; title: (c: Chain) => ReactNode }) {
  return (
    <>
      {items.map((c, i) => (
        <details key={`${c.device_id} ${c.trace.app_key}`} className="chain-item" open={i === 0}>
          <summary>{title(c)}</summary>
          <ChainSteps c={c} />
        </details>
      ))}
    </>
  );
}

/** On an app's page: its way onto each device MyDM installed it on. */
export function AppProvenanceSection({ appId }: { appId: string }) {
  const [limit, setLimit] = useState(20);
  const [d, err] = useLoad<{ items: Chain[]; more: boolean }>(`/apps/${appId}/provenance?limit=${limit}`);
  return (
    <Section title={t("From policy to program")} icon={Route} fold={{ id: "app-provenance", closed: true, summary: d && (d.items.length ? tn(d.items.length, "{n} device", "{n} devices") + (d.more ? "+" : "") : t("Not reported by any device yet")) }}>
      <p className="hint">{t("How this app got onto each device: the feed, the policy that installed it, the installer and the programs it wrote.")}</p>
      {err && <Note tone="bad">{err}</Note>}
      {d && d.items.length === 0 && <p className="muted">{t("Not reported by any device yet")}</p>}
      {d && (
        <ChainList
          items={d.items}
          title={(c) => (
            <>
              <strong>{c.hostname || c.device_id}</strong> {c.trace.version}
            </>
          )}
        />
      )}
      {d?.more && limit < 200 && <button onClick={() => setLimit(200)}>{t("Show more")}</button>}
    </Section>
  );
}

/** On an app's page: what most installs share, and the ones that differ. */
export function UsualOriginSection({ appId }: { appId: string }) {
  const [d, err] = useLoad<UsualOrigin>(`/apps/${appId}/usual-origin`);
  return (
    <Section title={t("Usual origin")} icon={Route} fold={{ id: "app-origin", closed: true, attention: !!d?.enough && d.differing_total > 0, summary: d && (!d.enough ? t("Not enough reports yet") : d.differing_total ? tn(d.differing_total, "{n} install differs", "{n} installs differ") : t("No install differs.")) }}>
      <p className="hint">{t("Where this app comes from on most devices, and the installs that differ. Only for information: nothing is blocked.")}</p>
      {err && <Note tone="bad">{err}</Note>}
      {d && !d.enough && <p className="muted">{t("At least three devices must report where the app came from before anything counts as usual. Reported so far: {n}.", { n: d.installs })}</p>}
      {d?.enough && (
        <>
          {d.usual.length === 0 ? (
            <p className="muted">{t("The devices don't agree on anything, so nothing is usual for this app.")}</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>{t("What")}</th>
                  <th>{t("Usual")}</th>
                  <th>{t("Devices")}</th>
                </tr>
              </thead>
              <tbody>
                {d.usual.map((u) => (
                  <tr key={`${u.kind} ${u.value}`}>
                    <td>{factLabel(u.kind)}</td>
                    <td>{factValue(u.kind, u.value)}</td>
                    <td>{u.installs}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {d.differing_total === 0 ? (
            <p className="muted">{t("No install differs.")}</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>{t("Device")}</th>
                  <th>{t("Version")}</th>
                  <th>{t("Differs in")}</th>
                </tr>
              </thead>
              <tbody>
                {d.differing.map((x, i) => (
                  <tr key={`${x.device_id} ${i}`}>
                    <td>
                      <InnerLink href={`#/device/${x.device_id}/app-origins`}>{x.hostname || x.device_id}</InnerLink>
                      {x.sensitive && (
                        <div>
                          <Status value="failed" label={t("Also changed a sensitive place")} />
                        </div>
                      )}
                    </td>
                    <td>{x.version ?? "—"}</td>
                    <td>
                      {x.differences.map((f) => (
                        <div key={`${f.kind} ${f.found}`}>
                          {factLabel(f.kind)}: <strong>{factValue(f.kind, f.found)}</strong>
                          {f.usual.length > 0 && <span className="small-text muted"> {t("usually {value}", { value: f.usual.map((v) => factValue(f.kind, v)).join(", ") })}</span>}
                        </div>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {d.differing_total > d.differing.length && <p className="hint">{t("{shown} of {total} are shown.", { shown: d.differing.length, total: d.differing_total })}</p>}
          {d.more && <p className="hint">{t("Only the newest {n} reports were compared.", { n: d.installs })}</p>}
        </>
      )}
    </Section>
  );
}

/** On a device's page: each app's way onto it. */
export function DeviceAppProvenance({ deviceId }: { deviceId: string }) {
  const [d, err] = useLoad<{ items: Chain[] }>(`/devices/${deviceId}/app-provenance`);
  const [q, setQ] = useState("");
  const [mine, setMine] = useState(true);
  const [shown, setShown] = useState(50);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!d) return <p className="muted">{t("Loading…")}</p>;
  if (d.items.length === 0) return <Empty icon={Route}>{t("This device hasn't reported where its apps came from. Older agents don't.")}</Empty>;
  const hits = d.items.filter((c) => (!mine || fromMydm(c.trace)) && matchesSearch(c, q));
  return (
    <>
      <div className="row">
        <input type="search" placeholder={t("Search apps and programs")} aria-label={t("Search apps and programs")} value={q} onChange={(e) => setQ(e.target.value)} />
        <label>
          <input type="checkbox" checked={mine} onChange={(e) => setMine(e.target.checked)} /> {t("Only apps MyDM installed")}
        </label>
      </div>
      {hits.length === 0 && <p className="muted">{t("No app matches.")}</p>}
      <ChainList
        items={hits.slice(0, shown)}
        title={(c) => (
          <>
            <strong>{c.trace.name || c.trace.app_key}</strong> {c.trace.version} <span className="muted">{installedBy(c.trace.channel)}</span>
          </>
        )}
      />
      {hits.length > shown && <button onClick={() => setShown(shown + 100)}>{t("Show more")}</button>}
    </>
  );
}
