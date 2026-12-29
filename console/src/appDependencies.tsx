// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What a tracked app needs (docs/design/app-dependencies.md): the "What it needs" section of the
// app's page, the line in its version list, and the apps that miss something.
import { useState } from "react";
import { Boxes, CircleAlert, Plus, RefreshCw, Send } from "lucide-react";
import { api } from "./api";
import { fail, useLoad, type Flash } from "./pages";
import { formatBytes } from "./readable";
import { InnerLink, Note, ObjLinks, Section, Status } from "./ui";
import { t, tj, tn } from "./i18n";

export interface Need {
  package_id: string;
  /** The range as the feed wrote it, e.g. `[1.0,2.0)`. */
  range?: string;
  name: string;
  state: "ready" | "waiting" | "untracked" | "blocked" | "not_needed";
  /** Compared with the version before. */
  change: "same" | "added" | "raised";
  source_id?: string;
  app_id?: string;
  version?: string;
  pending_version?: string;
  pending_status?: string;
  error?: string;
  /** Automatic approval waits for this one. */
  holds: boolean;
}

export interface VersionNeeds {
  version: string;
  /** False: nobody recorded what it needs, which doesn't mean it needs nothing. */
  recorded: boolean;
  needs: Need[];
  removed: string[];
}

/** What an apt, dnf or Alpine version brings along. */
export interface VersionPackages {
  version: string;
  /** False: not worked out, so devices use their own repositories. */
  recorded: boolean;
  requested: boolean;
  sets: {
    release: string;
    packages: { name: string; version: string; size: number }[];
    size: number;
    missing: string[];
    problems: string[];
  }[];
}

export interface Dependencies {
  supported: boolean;
  track_dependencies: boolean;
  ignored: string[];
  current?: string | null;
  versions: VersionNeeds[];
  needed_by: { source_id: string; app_id: string; name: string }[];
  packages?: VersionPackages[];
  /** Tracked apps that need the same package in a version this app can't use. */
  conflicts?: { source_id: string; app_id: string; name: string; package_id: string; range?: string | null; other_range?: string | null }[];
  groups_without: { group_id: string; group_name: string }[];
}

const isMissing = (n: Need) => n.state === "waiting" || n.state === "untracked" || n.state === "blocked";

/** What the summary says about a version. */
export function summary(v: VersionNeeds | undefined): "unknown" | "nothing" | "ready" | "missing" {
  if (!v || !v.recorded) return "unknown";
  if (v.needs.length === 0) return "nothing";
  return v.needs.some(isMissing) ? "missing" : "ready";
}

/** Needs that only wait for a decision, so one click can approve them with the app. */
export function approvable(v: VersionNeeds | undefined): Need[] {
  return (v?.needs ?? []).filter((n) => n.state === "waiting" && (n.pending_status === "ready" || n.pending_status === "quarantined"));
}

/** A range in words: `[1.0,2.0)` is "1.0 or later, before 2.0". */
export function rangeWords(range: string | null | undefined): string {
  if (!range) return "";
  const m = /^([[(])\s*([^,\])]*)\s*(,?)\s*([^,\])]*)\s*([\])])$/.exec(range.trim());
  if (!m) return t("{version} or later", { version: range });
  const [, from, min, comma, max, to] = m;
  if (!comma) return t("exactly {version}", { version: min });
  const low = min && (from === "[" ? t("{version} or later", { version: min }) : t("later than {version}", { version: min }));
  const high = max && (to === "]" ? t("up to {version}", { version: max }) : t("before {version}", { version: max }));
  return [low, high].filter(Boolean).join(", ");
}

function NeedState({ n }: { n: Need }) {
  switch (n.state) {
    case "ready":
      return <Status value="approved" label={t("Ready: {version}", { version: n.version })} />;
    case "waiting":
      if (n.pending_status === "quarantined") return <Status value="pending" label={t("{version} in quarantine", { version: n.pending_version })} />;
      if (n.pending_status === "ready") return <Status value="pending" label={t("{version} waits for your approval", { version: n.pending_version })} />;
      if (n.pending_status === "needs_review") return <Status value="unsupported" label={t("{version} needs review", { version: n.pending_version })} />;
      return <Status value="pending" label={t("Tracked, no fitting version yet")} />;
    case "untracked":
      return <Status value="unsupported" label={t("Not tracked")} />;
    case "blocked":
      return <Status value="failed" label={t("On the blocklist")} />;
    case "not_needed":
      return <Status value="inactive" label={t("Not needed")} />;
  }
}

function Name({ n }: { n: Need }) {
  return n.app_id ? <InnerLink href={`#/app/${n.app_id}`}>{n.name}</InnerLink> : <>{n.name}</>;
}

const CODENAMES: Record<string, string> = {
  resolute: "Ubuntu 26.04", noble: "Ubuntu 24.04", jammy: "Ubuntu 22.04", focal: "Ubuntu 20.04", // i18n-ignore
  trixie: "Debian 13", bookworm: "Debian 12", bullseye: "Debian 11", // i18n-ignore
};
/** A release as people know it: `noble` is "Ubuntu 24.04 (noble)", `el9` is "Enterprise Linux 9", `alpine3.23` is "Alpine 3.23". */
export function releaseName(r: string): string {
  if (CODENAMES[r]) return `${CODENAMES[r]} (${r})`;
  const m = /^(el|f)(\d+)$/.exec(r);
  if (m) return `${m[1] === "el" ? "Enterprise Linux" : "Fedora"} ${m[2]}`; // i18n-ignore
  const alpine = /^alpine-?(edge|\d+\.\d+)$/.exec(r);
  if (alpine) return `Alpine ${alpine[1]}`; // i18n-ignore
  return r.charAt(0).toUpperCase() + r.slice(1);
}

function PackageList({ v }: { v: VersionPackages }) {
  if (!v.recorded) return <p className="muted">{t("Version {version} comes without its packages, so devices get them from their own repositories. Add them so it installs without any repository.", { version: v.version })}</p>;
  if (v.sets.length === 0)
    return <p className="muted">{t("This feed is for any distribution release, and none of your Linux devices told MyDM which one it runs. Once one did, choose Work out again.")}</p>;
  return (
    <>
      {v.sets.map((s) => (
        <div key={s.release}>
          <details hidden={!s.release}>
            <summary>
              <strong>{releaseName(s.release)}</strong>: {s.packages.length === 0 ? t("needs no other package") : tn(s.packages.length, "{n} package, {size}", "{n} packages, {size}", { size: formatBytes(s.size) })}
            </summary>
            <ul className="small-text">
              {s.packages.map((p) => (
                <li key={p.name}>
                  {p.name} {p.version} <span className="muted">{formatBytes(p.size)}</span>
                </li>
              ))}
            </ul>
          </details>
          {s.missing.length > 0 && (
            <div className="small-text bad-text">{t("Not in any feed for this release: {packages}. Devices that lack them need their own repositories, or add a feed that has them.", { packages: s.missing.join(", ") })}</div>
          )}
          {s.problems.map((p) => (
            <div key={p} className="small-text bad-text">
              {p}
            </div>
          ))}
        </div>
      ))}
    </>
  );
}

/** On the page of an apt, dnf or Alpine app: the packages that come with each version. */
function PackagesSection({ id, list, onDone }: { id: string; list: VersionPackages[]; onDone: (m: Flash) => void }) {
  const [busy, setBusy] = useState(false);
  const [pick, setPick] = useState<string | null>(null);
  const v = list.find((x) => x.version === pick) ?? list[0];
  const bad = new Set(v.sets.flatMap((s) => s.missing)).size;
  const again = async () => {
    setBusy(true);
    try {
      await api.post(`/app-updates/sources/${id}/versions/${encodeURIComponent(v.version)}/packages`);
      onDone(t("MyDM works out the packages of {version} now. Groups that have it follow by their update rules.", { version: v.version }));
    } catch (e) {
      onDone(fail(e));
    }
    setBusy(false);
  };
  return (
    <Section
      title={t("What it needs")}
      icon={Boxes}
      fold={{ id: "app-needs", closed: true, attention: bad > 0, summary: bad > 0 ? tn(bad, "{n} is missing", "{n} are missing") : v.recorded ? t("Comes with its packages") : t("From the devices' own repositories") }}
      actions={
        <button disabled={busy || v.requested} onClick={() => void again()}>
          <RefreshCw size={16} aria-hidden="true" /> {v.requested ? t("Working it out…") : v.recorded ? t("Work out again") : t("Add its packages")}
        </button>
      }
    >
      <p className="muted">{t("Devices install the app together with the packages they lack, without any repository. Approving a version approves its packages too.")}</p>
      {list.length > 1 && (
        <label className="field">
          {t("Version")}
          <select value={v.version} onChange={(e) => setPick(e.target.value)}>
            {list.map((x) => (
              <option key={x.version} value={x.version}>
                {x.version}
              </option>
            ))}
          </select>
        </label>
      )}
      <PackageList v={v} />
    </Section>
  );
}

/** On an app's page: what its newest version needs, and one button for what is missing. */
export function NeedsSection({ id, name, d, onDone }: { id: string; name: string; d: Dependencies; onDone: (m: Flash) => void }) {
  const [busy, setBusy] = useState(false);
  if (d.packages?.length) return <PackagesSection id={id} list={d.packages} onDone={onDone} />;
  if (!d.supported) return null;
  const now = d.versions.find((v) => v.version === d.current);
  const missing = now?.needs.filter(isMissing) ?? [];
  const untracked = missing.filter((n) => n.state === "untracked");
  const act = async (f: () => Promise<string>) => {
    setBusy(true);
    try {
      onDone(await f());
    } catch (e) {
      onDone(fail(e));
    }
    setBusy(false);
  };
  const track = (package_ids?: string[]) =>
    act(async () => {
      const r = await api.post<{ tracked: { package_id: string }[]; skipped: { package_id: string; reason: string }[] }>(`/app-updates/sources/${id}/dependencies/track`, { package_ids });
      return [
        tn(r.tracked.length, "{n} app is tracked now. Its newest version appears after the next feed check.", "{n} apps are tracked now. Their newest versions appear after the next feed check."),
        ...r.skipped.map((s) => `${s.package_id}: ${s.reason}`),
      ].join(" ");
    });
  const ignore = (n: Need, on: boolean) =>
    act(async () => {
      const same = (x: string) => x.toLowerCase() === n.package_id.toLowerCase();
      await api.patch(`/app-updates/sources/${id}`, { ignored_dependencies: on ? [...d.ignored, n.package_id] : d.ignored.filter((x) => !same(x)) });
      return t("Saved.");
    });
  const addNow = () =>
    act(async () => {
      const r = await api.post<{ moved: unknown[] }>(`/app-updates/sources/${id}/rollout`, { group_ids: d.groups_without.map((g) => g.group_id), components_only: true });
      return tn(r.moved.length, "{n} group gets what the app needs.", "{n} groups get what the app needs.");
    });
  const state = summary(now);
  const earlier = d.versions.filter((v) => v !== now && v.recorded && (v.needs.length > 0 || v.removed.length > 0));
  return (
    <Section
      title={t("What it needs")}
      icon={Boxes}
      fold={{
        id: "app-needs",
        closed: true,
        attention: missing.length > 0 || d.groups_without.length > 0 || !!d.conflicts?.length,
        summary: missing.length > 0 ? tn(missing.length, "{n} is missing", "{n} are missing") : d.groups_without.length > 0 || d.conflicts?.length ? t("Needs attention") : state === "ready" ? t("Everything is approved") : state === "nothing" ? t("No other app") : t("Not recorded"),
      }}
      actions={
        untracked.length > 0 ? (
          <button className="primary" disabled={busy} onClick={() => void track()}>
            <Plus size={16} aria-hidden="true" /> {tn(untracked.length, "Track what's missing ({n})", "Track what's missing ({n})")}
          </button>
        ) : undefined
      }
    >
      {state === "nothing" && <p>{t("Version {version} needs no other app.", { version: d.current })}</p>}
      {state === "unknown" && (
        <p className="muted">
          {d.current
            ? t("MyDM did not record what version {version} needs, so check its release notes. New versions show it here.", { version: d.current })
            : t("Shown once staging has read the first version.")}
        </p>
      )}
      {state === "ready" && <p>{t("Everything version {version} needs is approved. Devices install what they lack before the app.", { version: d.current })}</p>}
      {state === "missing" && (
        <Note>
          {missing.some((n) => n.holds)
            ? t("Version {version} needs something new that isn't approved yet. Automatic approval waits for it; devices keep the version they have.", { version: d.current })
            : t("Version {version} needs something that isn't approved. Devices that lack it may not be able to run the app.", { version: d.current })}
        </Note>
      )}
      <Conflicts name={name} list={d.conflicts} />
      {now?.needs.map((n) => (
        <div key={n.package_id} className="row need-row">
          <div className="grow">
            <strong>
              <Name n={n} />
            </strong>{" "}
            <span className="muted small-text">{rangeWords(n.range)}</span>{" "}
            {n.change === "added" && <span className="tag">{t("New in {version}", { version: now.version })}</span>}
            {n.change === "raised" && <span className="tag">{t("Newer one needed since {version}", { version: now.version })}</span>}
            {n.error && <div className="small-text bad-text">{n.error}</div>}
          </div>
          <NeedState n={n} />
          {n.state === "untracked" && (
            <button disabled={busy} onClick={() => void track([n.package_id])}>
              {t("Track")}
            </button>
          )}
          {isMissing(n) && (
            <button disabled={busy} title={t("Devices have it another way, for example in their image")} onClick={() => void ignore(n, true)}>
              {t("Not needed")}
            </button>
          )}
          {n.state === "not_needed" && (
            <button disabled={busy} onClick={() => void ignore(n, false)}>
              {t("Needed after all")}
            </button>
          )}
        </div>
      ))}
      {now && now.removed.length > 0 && <p className="small-text muted">{t("No longer needed since {version}: {packages}", { version: now.version, packages: now.removed.join(", ") })}</p>}
      {d.groups_without.length > 0 && (
        <Note>
          {tj("These groups have the app without what it needs: {groups}. They get it with the next version, or now.", {
            groups: <ObjLinks kind="group" items={d.groups_without.map((g) => ({ id: g.group_id, name: g.group_name }))} />,
          })}{" "}
          <button disabled={busy} onClick={() => void addNow()}>
            <Send size={16} aria-hidden="true" /> {t("Add it now")}
          </button>
        </Note>
      )}
      <label className="check">
        <input
          type="checkbox"
          checked={d.track_dependencies}
          disabled={busy}
          onChange={(e) =>
            void act(async () => {
              await api.patch(`/app-updates/sources/${id}`, { track_dependencies: e.target.checked });
              return t("Saved.");
            })
          }
        />{" "}
        <span>{t("Track what new versions need by itself, with this app's approval rule and quarantine")}</span>
      </label>
      {d.needed_by.length > 0 && (
        <p className="small-text">
          {tj("Needed by {apps}", {
            apps: (
              <>
                {d.needed_by.map((a, i) => (
                  <span key={a.source_id}>
                    {i > 0 && ", "}
                    <InnerLink href={`#/app/${a.app_id}`}>{a.name}</InnerLink>
                  </span>
                ))}
              </>
            ),
          })}
        </p>
      )}
      {earlier.length > 0 && (
        <details>
          <summary>{t("Other versions")}</summary>
          <ul className="small-text">
            {earlier.map((v) => (
              <li key={v.version}>
                <strong>{v.version}</strong>: {v.needs.length ? v.needs.map((n) => [n.name, rangeWords(n.range)].filter(Boolean).join(" ")).join("; ") : t("nothing")}
              </li>
            ))}
          </ul>
        </details>
      )}
    </Section>
  );
}

/** Apps that don't go together with this one on a device. */
export function Conflicts({ name, list }: { name: string; list?: Dependencies["conflicts"] }) {
  if (!list?.length) return null;
  return (
    <Note>
      {t("These apps need another version of the same thing. Devices keep the newer one, so one of the two apps may not work. Avoid putting both on the same devices.")}
      <ul className="small-text">
        {list.map((c) => (
          <li key={`${c.source_id} ${c.package_id}`}>
            <strong>{c.package_id}</strong>: {name} ({rangeWords(c.range)}), <InnerLink href={`#/app/${c.app_id}`}>{c.name}</InnerLink> ({rangeWords(c.other_range)})
          </li>
        ))}
      </ul>
    </Note>
  );
}

/** The same, where an app is about to go into a policy. */
export function ConflictsOf({ id, name }: { id: string; name: string }) {
  const [d] = useDependencies(id);
  return <Conflicts name={name} list={d?.conflicts} />;
}

/** Under a version that waits for a decision: what it lacks. */
export function MissingLine({ v }: { v?: VersionNeeds }) {
  const missing = v?.needs.filter(isMissing) ?? [];
  if (missing.length === 0) return null;
  return <div className="small-text bad-text">{t("Still needs: {apps}", { apps: missing.map((n) => n.name).join(", ") })}</div>;
}

/** Apps > Updates: the tracked apps that miss something they need. */
export function AppsMissingNeeds({ sources }: { sources: { id: string; app_id: string; name: string; dependencies_missing?: number }[] | null }) {
  const list = sources?.filter((s) => s.dependencies_missing) ?? [];
  if (list.length === 0) return null;
  return (
    <Note>
      <CircleAlert size={16} aria-hidden="true" />{" "}
      {tj("Waiting for something they need: {apps}", {
        apps: (
          <>
            {list.map((s, i) => (
              <span key={s.id}>
                {i > 0 && ", "}
                <InnerLink href={`#/app/${s.app_id}`}>{s.name}</InnerLink> ({s.dependencies_missing})
              </span>
            ))}
          </>
        ),
      })}
    </Note>
  );
}

/** The app's dependencies; `null` from an older server. */
export function useDependencies(id: string): [Dependencies | null, () => void] {
  const [d, , reload] = useLoad<Dependencies>(`/app-updates/sources/${id}/dependencies`);
  return [d, reload];
}
