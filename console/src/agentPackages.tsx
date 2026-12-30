// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Apps > Agent packages (docs/UPDATES.md): every MyDM agent package the server knows, also those the
// publisher's index lists and nobody has downloaded yet; Update agents, which sends a signed release to a
// group or to every group; and uploads of packages and of releases signed offline.
import { useEffect, useState } from "react";
import { Download, PackageCheck, RefreshCw, Rocket, Upload } from "lucide-react";
import { api } from "./api";
import { AgentUploads, Err, fail, Msg, useLoad, type Flash } from "./pages";
import { usePaged } from "./readable";
import { Empty, Note, Platforms, Section, Status } from "./ui";
import type { Group, Overview, SourcePackage, SupportedOs } from "./updatesPage";
import { t, tn } from "./i18n";
import { AgentVersion } from "./onDevices";
import { CopyButton } from "./copy";
import { Copyable } from "./copyField";
import { useKeptFlag } from "./place";

export interface StoredRelease {
  platform: string;
  flavour: string;
  version: string;
  sha256: string;
  is_current: boolean;
}

export interface PackageRow {
  platform: string;
  flavour: string;
  version: string;
  sha256: string;
  current: boolean;
  /** `cached` (on this server), or the state of a listed package: `available`, `wanted`, `failed`, `superseded`. */
  state: string;
  error?: string | null;
  supports?: SupportedOs[];
}

/** "Windows 10 1809 to 22H2", "Debian 12 and later", or just the name where no limit is known. */
export function systemText(s: SupportedOs): string {
  const min = s.min_name ?? s.min_version;
  const max = s.max_name ?? s.max_version;
  if (min && max) return min === max ? `${s.name} ${min}` : t("{name} {min} to {max}", { name: s.name, min, max });
  if (max) return t("{name} up to {max}", { name: s.name, max });
  return min ? t("{name} {min} and later", { name: s.name, min }) : s.name;
}

/** Compares versions part by part as numbers, as the server does (26.12.10 is after 26.12.2). */
export function compareVersions(a: string, b: string): number {
  const parts = (v: string) => v.split(/[-+]/)[0].split(".").map((x) => Number(x) || 0);
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d;
  }
  return 0;
}

/** The platform a package key is for (`flavour_platform` in mdm-core). */
export function flavourPlatform(flavour: string): string {
  const kind = flavour.split("-")[0];
  return kind === "msi" || kind === "exe" ? "windows" : kind === "pkg" ? "freebsd" : "linux";
}

/** Packages on the server and packages the index only lists, as one list: newest version first. */
export function packageRows(stored: StoredRelease[], listed: SourcePackage[]): PackageRow[] {
  const supports = new Map(listed.map((p) => [p.sha256, p.supports]));
  const rows: PackageRow[] = stored.map((r) => ({ platform: r.platform, flavour: r.flavour, version: r.version, sha256: r.sha256, current: r.is_current, state: "cached", supports: supports.get(r.sha256) }));
  const have = new Set(stored.map((r) => r.sha256));
  for (const p of listed)
    if (!have.has(p.sha256)) rows.push({ platform: flavourPlatform(p.flavour), flavour: p.flavour, version: p.version, sha256: p.sha256, current: false, state: p.state, error: p.error, supports: p.supports });
  return rows.sort((a, b) => compareVersions(b.version, a.version) || a.platform.localeCompare(b.platform) || a.flavour.localeCompare(b.flavour));
}

/** A package the cleanup took away, or never downloaded, because newer versions replaced it. */
export function isReplaced(p: { state: string }): boolean {
  return p.state === "superseded";
}

/** Shows or hides the replaced versions of a package list; nothing when there are none. */
export function ReplacedToggle({ count, shown, onChange }: { count: number; shown: boolean; onChange: (shown: boolean) => void }) {
  if (count === 0) return null;
  return (
    <label className="check">
      <input type="checkbox" checked={shown} onChange={(e) => onChange(e.target.checked)} /> {tn(count, "Show {n} replaced package", "Show {n} replaced packages")}
    </label>
  );
}

/** Signed releases that can be sent to devices, newest first. */
export function usableReleases(ov: Pick<Overview, "releases">): string[] {
  return ov.releases
    .filter((r) => !r.expired && !r.halted_at)
    .map((r) => r.version)
    .sort((a, b) => compareVersions(b, a));
}

/** Devices running an agent older than `version` (an unknown version counts: the server sends to it too). */
export function olderDevices(ov: Pick<Overview, "versions">, version: string): number {
  return ov.versions.filter((v) => !v.agent_version || compareVersions(version, v.agent_version) > 0).reduce((n, v) => n + v.devices, 0);
}

/** The newest version the publisher's index lists that has no signed release yet. */
export function versionToSign(ov: Pick<Overview, "releases" | "packages">): string | null {
  const signed = new Set(ov.releases.map((r) => r.version));
  const newest = ov.packages.map((p) => p.version).sort((a, b) => compareVersions(b, a))[0];
  return newest && !signed.has(newest) ? newest : null;
}

/** `pqKey`: the server pins an ML-DSA publisher key, so the index's second signature is checked too. */
export function signCommand(version: string, tenant?: string | null, pqKey = false): string {
  return `mydmctl keytool release-sign --key release-1.json --tenant ${tenant ?? "<tenant id>"} --version ${version} --from-index agent-index.json --index-keys "<publisher keys>"${pqKey ? ' --index-pq-keys "<ML-DSA publisher keys>"' : ""} --out release.json`;
}

const ALL = "*";

export function AgentPackagesPage({ can }: { can: (perm: string) => boolean }) {
  const [ov, err, reloadOv] = useLoad<Overview>("/agent-updates");
  const [stored, storedErr, reloadStored] = useLoad<StoredRelease[]>("/agent-releases");
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState(false);
  const reload = () => {
    reloadOv();
    reloadStored();
  };
  const run = async (f: () => Promise<unknown>, done: string) => {
    setBusy(true);
    setMsg(null);
    try {
      await f();
      setMsg(done);
      reload();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  // A download takes a moment: look again until none is running.
  const downloading = !!ov?.packages.some((p) => p.state === "wanted");
  useEffect(() => {
    if (!downloading) return;
    const timer = setInterval(reload, 5000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [downloading]);
  return (
    <>
      <Err msg={err ?? storedErr} />
      <Msg msg={msg} />
      {ov && <UpdateAgents ov={ov} busy={busy} run={run} can={can} />}
      {ov && stored && <Packages ov={ov} stored={stored} busy={busy} run={run} canManage={can("agent_update.manage")} />}
      {can("agent_release.upload") && <AgentUploads after={reload} />}
    </>
  );
}

type Run = (f: () => Promise<unknown>, done: string) => Promise<void>;

function UpdateAgents({ ov, busy, run, can }: { ov: Overview; busy: boolean; run: Run; can: (perm: string) => boolean }) {
  const [groups] = useLoad<Group[]>(can("group.view") ? "/device-groups" : null);
  const releases = usableReleases(ov);
  const [chosen, setChosen] = useState("");
  const [group, setGroup] = useState("");
  const version = releases.includes(chosen) ? chosen : (releases[0] ?? "");
  const older = version ? olderDevices(ov, version) : 0;
  const toSign = versionToSign(ov);
  const send = () => {
    const ids = group === ALL ? (groups ?? []).map((g) => g.id) : [group];
    if (group === ALL && !window.confirm(t("Send {version} to every group now, skipping the trial, A/B test and stages?", { version }))) return;
    void run(() => api.post("/agent-updates/now", { version, group_ids: ids }), t("Sent. Devices with an older agent update in their next round."));
  };
  return (
    <Section title={t("Update agents")} icon={Rocket}>
      {ov.versions.length > 0 && (
        <p className="small-text">
          {t("In use:")}{" "}
          {ov.versions.map((v) => (
            <AgentVersion key={`${v.platform}-${v.agent_version}`} v={v} />
          ))}
        </p>
      )}
      {version ? (
        <>
          <p>{tn(older, "{n} Windows, Linux or FreeBSD device runs an agent older than {version}.", "{n} Windows, Linux and FreeBSD devices run an agent older than {version}.", { version })}</p>
          {can("agent_update.manage") && (
            <div className="row">
              <select value={version} onChange={(e) => setChosen(e.target.value)} aria-label={t("Version")}>
                {releases.map((v) => (
                  <option key={v}>{v}</option>
                ))}
              </select>
              <select value={group} onChange={(e) => setGroup(e.target.value)} aria-label={t("Group")}>
                <option value="">{t("Choose a group…")}</option>
                {!!groups?.length && <option value={ALL}>{t("Every group")}</option>}
                {groups?.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
              <button disabled={busy || !group} onClick={send}>
                <Download aria-hidden="true" />
                {t("Update now")}
              </button>
            </div>
          )}
        </>
      ) : (
        <Note>{t("Devices can't be updated yet: they install only a release signed with your own offline release key, and there is none.")}</Note>
      )}
      {toSign && can("agent_release.upload") && <SignRelease version={toSign} canKeys={can("key.view")} pqKey={!!ov.settings.source_pq_keys_set} />}
      <div className="buttons">
        {can("agent_release.upload") && (
          <label className="button">
            <Upload aria-hidden="true" />
            {t("Add a signed release")}
            <input
              type="file"
              accept=".json"
              hidden
              disabled={busy}
              onChange={(e) => {
                const f = e.target.files?.[0];
                e.target.value = "";
                if (f) void run(async () => api.post("/agent-releases/signed", { envelope: JSON.parse(await f.text()) }), t("Release added. It rolls out by the rules under Rollout rules."));
              }}
            />
          </label>
        )}
        <a className="button" href="#/settings/agent-server-updates">
          {t("Rollout rules")}
        </a>
      </div>
    </Section>
  );
}

/** How to sign the newest listed version; first the release key, when there is none. */
function SignRelease({ version, canKeys, pqKey }: { version: string; canKeys: boolean; pqKey: boolean }) {
  const [keys] = useLoad<{ role: string; status: string }[]>(canKeys ? "/keys" : null);
  const [draft] = useLoad<{ tenant_id: string }>(canKeys ? "/key-manifests/draft" : null);
  const command = signCommand(version, draft?.tenant_id, pqKey);
  const noKey = !!keys && !keys.some((k) => k.role === "release" && k.status === "active");
  return (
    <details open={noKey || undefined}>
      <summary>{t("Sign {version} for your devices", { version })}</summary>
      <ol>
        {noKey && (
          <li>
            {t("Make a release key on an offline machine, then register its public half, publish a key manifest that lists it and activate it.")} <a href="#/settings/signing-keys">{t("Signing keys")}</a>
            <pre className="mono">mydmctl keytool release-key-new --version 1 --out release-1.json</pre> {/* i18n-ignore */}
          </li>
        )}
        <li>
          {t("Download agent-index.json and agent-index.json.sig from the publisher's release page.")}
          {pqKey && <> {t("Take agent-index.json.pq.sig as well: this server also requires the ML-DSA signature.")}</>}
        </li>
        <li>
          {t("Sign the version on the offline machine. The publisher keys are under Settings, Agent packages.")}
          <pre className="mono">{command}</pre>
          <CopyButton text={command} />
        </li>
        <li>{t("Add release.json here. The server checks it and downloads the packages it names.")}</li>
      </ol>
    </details>
  );
}

function Packages({ ov, stored, busy, run, canManage }: { ov: Overview; stored: StoredRelease[]; busy: boolean; run: Run; canManage: boolean }) {
  const [showReplaced, setShowReplaced] = useKeptFlag("agentReleases.replaced");
  const all = packageRows(stored, ov.packages);
  const rows = showReplaced ? all : all.filter((r) => !isReplaced(r));
  const { page, pager } = usePaged(rows, "agentReleases");
  const configured = !!ov.settings.source_url || ov.source?.url === "bundle";
  return (
    <Section
      title={t("Agent packages")}
      icon={PackageCheck}
      actions={
        configured &&
        canManage && (
          <button className="small" disabled={busy} onClick={() => run(() => api.post("/agent-source/refresh"), t("Asked for a check of the agent index."))}>
            <RefreshCw size={14} /> {t("Check now")}
          </button>
        )
      }
    >
      <p className="muted">{t("Packages on this server and those the publisher's signed index lists. A listed package is downloaded when a device, an install script or a signed release first needs it, or with Fetch.")}</p>
      {ov.source?.error && <Note tone="bad">{ov.source.error}</Note>}
      <ReplacedToggle count={all.filter(isReplaced).length} shown={showReplaced} onChange={setShowReplaced} />
      {rows.length === 0 ? (
        <Empty icon={PackageCheck}>
          {configured ? t("No agent packages yet. The agent index hasn't been read, or lists none.") : t("No agent index is configured. Set Settings, Agent packages, Agent index, or run the -agents image, which brings every package with it.")}
        </Empty>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Platform")}</th>
              <th>{t("Package")}</th>
              <th>{t("Version")}</th>
              <th>SHA-256</th>
              <th>{t("State")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {page.map((r) => (
              <tr key={r.platform + r.flavour + r.version + r.sha256}>
                <td>
                  <Platforms list={[r.platform]} />
                </td>
                <td>
                  {r.flavour}
                  {!!r.supports?.length && <div className="muted small-text">{r.supports.map(systemText).join(", ")}</div>}
                </td>
                <td>{r.version}</td>
                <td className="mono small-text">
                  <Copyable quiet="touch" value={r.sha256} what="SHA-256">{/* i18n-ignore */}
                    {r.sha256.slice(0, 16)}
                  </Copyable>
                </td>
                <td>
                  {r.current ? (
                    <Status value="current" label={r.platform === "android" ? t("Current (used by QR codes)") : t("Current (in the install scripts)")} />
                  ) : (
                    <Status
                      value={r.state === "cached" ? "ready" : r.state === "failed" ? "failed" : r.state === "wanted" ? "pending" : "available"}
                      label={r.state === "cached" ? t("Stored") : r.state === "failed" ? t("Download failed") : r.state === "wanted" ? t("Downloading") : isReplaced(r) ? t("Replaced") : t("Listed")}
                    />
                  )}
                  {r.error && <div className="muted small-text">{r.error}</div>}
                </td>
                <td>
                  {canManage && (r.state === "available" || r.state === "failed" || isReplaced(r)) && (
                    <button className="small" disabled={busy} onClick={() => run(() => api.post(`/agent-source/packages/${r.sha256}/fetch`), t("Download started."))}>
                      <Download size={14} /> {t("Fetch")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {pager}
    </Section>
  );
}
