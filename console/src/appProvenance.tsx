// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// How an app got onto a device (docs/design/app-provenance-tracing.md, "The chain in the console"): feed, catalog
// app, policy version, installer, device and the programs it wrote, on the app's page (one entry for all devices
// with the same way) and on the device's page (per app).
import { useState, type ReactNode } from "react";
import { AppWindow, FileSliders, Globe, HardDriveDownload, MonitorSmartphone, Package, RefreshCw, Rss, Route, type LucideIcon } from "lucide-react";
import { useLoad, useServerPage } from "./pages";
import { Pager } from "./pager";
import { InnerLink, Empty, Note, Section, Status } from "./ui";
import { formatBytes } from "./readable";
import { fmtDateTime, t, tn } from "./i18n";
import { factLabel, factValue, fromMydm, installedBy, matchesSearch, pathDifferences, pathMissing, programName, signerText, type AppPath, type AppPaths, type Chain, type Trace, type UsualOrigin } from "./provenance";
import { Copyable } from "./copyField";
import { useKept, useKeptFlag, useKeptOffset, useKeptText, useLastPage } from "./place";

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
      <Copyable quiet="touch" value={value} what="SHA-256">{/* i18n-ignore */}
        SHA-256 {value.slice(0, 12)}…
      </Copyable>
    </span>
  );
}

/** One app's steps, first to last, for one device or for all that share them. A step nobody reported says so instead of being left out. */
export function ChainSteps({ c }: { c: Chain | AppPath }) {
  const path = "key" in c ? c : null;
  const device = path ? path.only_device : (c as Chain);
  const x = c.trace;
  const mdm = fromMydm(x);
  // MyDM's own installer; whatever brought the version of today is an update.
  const installer = x.first ? (x.first.sha256 ? { sha256: x.first.sha256 } as NonNullable<Trace["installer"]> : null) : x.installer;
  const unknown = <span className="muted">{c.traced ? t("Not known") : path && !device ? t("Not reported by these devices' agents") : t("Not reported by this device's agent")}</span>;
  const signer = signerText(x.app_signer);
  const from = path ? path.first_installed_at : x.first ? x.first.at : x.installed_at;
  const to = path?.last_installed_at;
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
        {device ? <InnerLink href={`#/device/${device.device_id}/app-origins`}>{device.hostname || device.device_id}</InnerLink> : <strong>{tn(path!.devices, "{n} device", "{n} devices")}</strong>}
        <span className="small-text">
          {x.name} {x.first ? x.first.version : x.version}
        </span>
        {from && <span className="small-text">{to && to !== from ? t("Between {from} and {to}", { from: fmtDateTime(from), to: fmtDateTime(to) }) : fmtDateTime(from)}</span>}
      </Step>
      {!!x.updates?.length && (
        <Step icon={RefreshCw} label={t("Updated outside MyDM")}>
          {x.updates.map((u) => (
            <div key={u.at + u.to}>
              <strong>{u.from ? t("{from} to {to}", { from: u.from, to: u.to }) : u.to}</strong>
              {!path && <span className="small-text"> {fmtDateTime(u.at)}</span>}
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

const PATH_DEVICES = 25;

/** The devices of one path, by name; asked for only once somebody opens the list. */
function PathDevices({ appId, p }: { appId: string; p: AppPath }) {
  const list = `path-${short(p.key)}`; // i18n-ignore
  const [q, setQ] = useKeptText(list);
  const [offset, setOffset] = useKeptOffset(list, PATH_DEVICES);
  const query = new URLSearchParams({ limit: String(PATH_DEVICES), offset: String(offset), ...(q.trim() && { q: q.trim() }) });
  const [d, err] = useLoad<{ items: { device_id: string; hostname?: string | null; installed_at?: string | null; updated_at?: string | null }[]; total: number }>(`/apps/${appId}/provenance/paths/${p.key}/devices?${query}`);
  useLastPage(d?.total, offset, PATH_DEVICES, setOffset);
  return (
    <>
      {p.devices > 10 && (
        <input
          type="search"
          placeholder={t("Search devices")}
          aria-label={t("Search devices")}
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setOffset(0);
          }}
        />
      )}
      {err && <Note tone="bad">{err}</Note>}
      {!d && !err && <p className="muted">{t("Loading…")}</p>}
      {d?.total === 0 && <p className="muted">{t("No device matches this search.")}</p>}
      {!!d?.items.length && (
        <table>
          <thead>
            <tr>
              <th>{t("Device")}</th>
              <th>{t("Installed")}</th>
              {p.trace.first && <th>{t("Updated outside MyDM")}</th>}
            </tr>
          </thead>
          <tbody>
            {d.items.map((x) => (
              <tr key={x.device_id}>
                <td>
                  <InnerLink href={`#/device/${x.device_id}/app-origins`}>{x.hostname || x.device_id}</InnerLink>
                </td>
                <td>{x.installed_at ? fmtDateTime(x.installed_at) : "—"}</td>
                {p.trace.first && <td>{x.updated_at ? fmtDateTime(x.updated_at) : "—"}</td>}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {d && <Pager offset={offset} limit={PATH_DEVICES} total={d.total} onOffset={setOffset} />}
    </>
  );
}

const short = (key: string) => key.slice(0, 8);

/** On an app's page: its ways onto the devices MyDM installed it on, one entry for all that share one. */
export function AppProvenanceSection({ appId }: { appId: string }) {
  const { data: d, rows, err, pager } = useServerPage<AppPath, AppPaths>(`/apps/${appId}/provenance/paths`, "appPaths");
  // The most common way is open until somebody opens or closes one.
  const [opened, setOpened] = useKept("appPaths.open", "");
  const [listed, setListed] = useKept("appPaths.devices", "");
  const first = rows?.find((p) => p.most_common) ?? rows?.[0];
  const open = opened ? opened.split(",") : first ? [short(first.key)] : [];
  const lists = listed.split(",");
  const toggled = (all: string[], key: string, on: boolean) => [...all.filter((k) => k && k !== key), ...(on ? [key] : [])].join(",");
  const summary = d && (d.devices ? tn(d.devices, "{n} device", "{n} devices") + (d.total > 1 ? ` · ${tn(d.total, "{n} way", "{n} different ways")}` : "") : t("Not reported by any device yet"));
  return (
    <Section title={t("From policy to program")} icon={Route} fold={{ id: "app-provenance", closed: true, summary }}>
      <p className="hint">{t("How this app got onto devices: the feed, the policy that installed it, the installer and the programs it wrote. Devices that got it the same way share one entry.")}</p>
      {err && <Note tone="bad">{err}</Note>}
      {d?.total === 0 && <p className="muted">{t("Not reported by any device yet")}</p>}
      {rows?.map((p) => {
        const id = short(p.key);
        const differs = pathDifferences(p);
        const missing = pathMissing(p);
        const isOpen = open.includes(id);
        return (
          // Its own element: a summary's click is the only thing that opens or closes it.
          <details key={p.key} className="chain-item" open={isOpen}>
            <summary
              onClick={(e) => {
                e.preventDefault();
                setOpened(toggled(open, id, !isOpen) || "-");
              }}
            >
              <strong>{p.trace.version || t("Version not known")}</strong> {p.only_device ? p.only_device.hostname || p.only_device.device_id : tn(p.devices, "{n} device", "{n} devices")}
              {p.most_common && d!.total > 1 && <span className="muted"> · {t("Most common")}</span>}
              {differs.length > 0 && <span className="chain-differs">{t("Differs: {what}", { what: differs.join(" · ") })}</span>}
              {missing && <span className="chain-differs muted">{missing}</span>}
            </summary>
            {isOpen && (
              <>
                <ChainSteps c={p} />
                {!p.only_device && (
                  <>
                    <button type="button" aria-expanded={lists.includes(id)} onClick={() => setListed(toggled(lists, id, !lists.includes(id)))}>
                      {lists.includes(id) ? t("Hide devices") : tn(p.devices, "Show {n} device", "Show {n} devices")}
                    </button>
                    {lists.includes(id) && <PathDevices appId={appId} p={p} />}
                  </>
                )}
              </>
            )}
          </details>
        );
      })}
      {pager}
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
  const [q, setQ] = useKeptText("deviceProvenance");
  const [mine, setMine] = useKeptFlag("deviceProvenance.mine", true);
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
