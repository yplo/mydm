// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Tracking one app on several platforms and untracking it (docs/design/app-lifecycle-and-internal-app-store.md,
// "Untracking" and "One app, several platforms"): the dialogs, and the app page's "On other platforms".
import { useEffect, useState, type ReactNode } from "react";
import { CircleSlash, Layers, Plus, X } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, PlatformIcon, platformLabel, Note, Section, Status } from "./ui";
import { t, tn } from "./i18n";
import { PackageName, PortableTag } from "./feedPackage";
import { allPlatforms, byPlatform, instead, open, type PackageMatch } from "./appFamilies";
import { pickKey } from "./packagePicks";
import type { CatalogApp } from "./apps";
import { AppGroupPicker } from "./appGroupPicker";

/** A dialog over the page; `wide` for one with a table. */
export function Dialog({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose(); // i18n-ignore
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onClose]);
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className={wide ? "modal modal-wide" : "modal"} role="dialog" aria-modal="true" aria-label={title} onClick={(e) => e.stopPropagation()}>
        <header className="row">
          <h2>{title}</h2>
          <button className="icon-only" aria-label={t("Close")} onClick={onClose}>
            <X size={16} aria-hidden="true" />
          </button>
        </header>
        {children}
      </div>
    </div>
  );
}

/** Choose on which platforms, and from which feeds, to track an app. */
export function TrackDialog({ name, matches, onTrack, onClose }: { name: string; matches: PackageMatch[]; onTrack: (list: PackageMatch[]) => Promise<void>; onClose: () => void }) {
  const better = instead(matches);
  const [ticked, setTicked] = useState<Set<string>>(() => new Set((better ? [better] : matches.filter((m) => m.match === "asked" && open(m))).map(pickKey)));
  const [busy, setBusy] = useState(false);
  const all = allPlatforms(matches);
  const allOn = all.length > 0 && all.every((m) => ticked.has(pickKey(m)));
  const set = (list: PackageMatch[], on: boolean) => {
    const next = new Set(ticked);
    for (const m of list) if (on) next.add(pickKey(m));
      else next.delete(pickKey(m));
    setTicked(next);
  };
  const chosen = matches.filter((m) => ticked.has(pickKey(m)));
  const unsure = chosen.filter((m) => m.match === "name").length;
  return (
    <Dialog title={t("Track {name}", { name })} onClose={onClose}>
      <p className="hint">{t("Your other feeds have this app too. Track it on every platform or only where you need it; the catalog shows it as one app, and each feed keeps its own versions and approvals.")}</p>
      <label className="check">
        <input type="checkbox" disabled={all.length === 0} checked={allOn} onChange={(e) => set(all, e.target.checked)} /> <strong>{t("All platforms")}</strong>
      </label>
      {better && <Note>{t("{feed} has this app too and comes first in your order of feeds, so its package is ticked. Tick the other one instead if you want that.", { feed: better.feed_name })}</Note>}
      {byPlatform(matches).map(([platform, list]) => (
        <fieldset key={platform}>
          <legend>
            <PlatformIcon platform={platform} size={14} /> {platformLabel(platform)}
          </legend>
          {list.map((m) => (
            <label key={pickKey(m)} className="check">
              <input type="checkbox" disabled={!open(m)} checked={ticked.has(pickKey(m))} onChange={(e) => set([m], e.target.checked)} />{" "}
              <span>
                {m.feed_name} · <span className="mono">{m.package_id}</span> <span className="muted">{m.version}</span> {m.portable && <PortableTag />}{" "}
                {m.source_id && <Status value="active" label={t("In the catalog")} />}
                {m.blocked && <Status value="failed" label={t("Blocked: {pattern}", { pattern: m.blocked })} />}
                {m.match === "likely" && <div className="muted small-text">{t("Probably the same app: the name and version are the same, but the feed names another maker.")} {m.publisher}</div>}
                {m.match === "name" && <div className="muted small-text">{t("Same name only: check that it is the same app.")} {m.publisher}</div>}
              </span>
            </label>
          ))}
        </fieldset>
      ))}
      {unsure > 0 && <Note>{tn(unsure, "{n} ticked package only has the same name. Check that it is the same app before you track it.", "{n} ticked packages only have the same name. Check that they are the same app before you track them.")}</Note>}
      <div className="row">
        <button
          className="primary"
          disabled={busy || chosen.length === 0}
          onClick={async () => {
            setBusy(true);
            await onTrack(chosen);
            setBusy(false);
          }}
        >
          <Plus size={16} aria-hidden="true" /> {tn(chosen.length, "Track {n} package", "Track {n} packages")}
        </button>
        <button onClick={onClose}>{t("Cancel")}</button>
      </div>
    </Dialog>
  );
}

/** Add to policy on a package that a feed going first has too: which of the two to add. */
export function PolicyFeedDialog({ name, better, asked, onChoose, onClose }: { name: string; better: PackageMatch; asked: PackageMatch; onChoose: (m: PackageMatch) => void; onClose: () => void }) {
  const [chosen, setChosen] = useState(better);
  return (
    <Dialog title={t("Add {name} to a policy", { name })} onClose={onClose}>
      <p className="hint">{t("{feed} has this app too and comes first in your order of feeds, so its package is chosen. You can take the package you clicked instead.", { feed: better.feed_name })}</p>
      {[better, asked].map((m) => (
        <label key={pickKey(m)} className="check">
          <input type="radio" name="policy-feed" checked={chosen === m} onChange={() => setChosen(m)} />{" "}
          <span>
            {m.feed_name} · <span className="mono">{m.package_id}</span> <span className="muted">{m.version}</span> {m.portable && <PortableTag />}{" "}
            {m.source_id && <Status value="active" label={t("In the catalog")} />}
          </span>
        </label>
      ))}
      <div className="row">
        <button className="primary" onClick={() => onChoose(chosen)}>
          {t("Continue")}
        </button>
        <button onClick={onClose}>{t("Cancel")}</button>
      </div>
    </Dialog>
  );
}

/** Add to policy on an app the catalog has from several feeds: which package goes in. */
export function PackageChoiceDialog({ name, apps, onChoose, onClose }: { name: string; apps: CatalogApp[]; onChoose: (a: CatalogApp) => void; onClose: () => void }) {
  // One with an approved version goes in at once; the others wait for theirs.
  const [chosen, setChosen] = useState(apps.find((a) => a.sources?.some((s) => s.approved_version)) ?? apps[0]);
  return (
    <Dialog title={t("Add {name} to a policy", { name })} onClose={onClose}>
      <p className="hint">{t("The catalog has this app from several places. Choose the package that goes into the policy.")}</p>
      {apps.map((a) => (
        <label key={a.id} className="check">
          <input type="radio" name="policy-package" checked={chosen.id === a.id} onChange={() => setChosen(a)} />{" "}
          <span>
            <PlatformIcon platform={a.platform} size={14} /> {platformLabel(a.platform)} · <PackageName app={a} />
            <div className="muted small-text">
              <VersionState app={a} />
            </div>
          </span>
        </label>
      ))}
      <div className="row">
        <button className="primary" onClick={() => onChoose(chosen)}>
          {t("Continue")}
        </button>
        <button onClick={onClose}>{t("Cancel")}</button>
      </div>
    </Dialog>
  );
}

/** Which version of a tracked package devices get, and how many wait for approval. */
export function VersionState({ app }: { app: CatalogApp }) {
  const s = app.sources?.[0];
  if (!s) return null;
  return (
    <>
      {s.approved_version ? t("Approved version: {version}", { version: s.approved_version }) : t("No approved version yet")}
      {s.pending > 0 && <> · {tn(s.pending, "{n} version waiting", "{n} versions waiting")}</>}
    </>
  );
}

interface Untracked {
  policies: { id: string; name: string }[];
}

/** Stop tracking an app, on some or all of the platforms it is tracked for. */
export function UntrackDialog({ name, apps, ticked: first, onClose, onDone }: { name: string; apps: CatalogApp[]; ticked: string[]; onClose: () => void; onDone: (m: Flash) => void }) {
  const tracked = apps.filter((a) => a.sources?.length);
  const [ticked, setTicked] = useState<string[]>(first.filter((id) => tracked.some((a) => a.id === id)));
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const chosen = tracked.filter((a) => ticked.includes(a.id));
  const policies = [...new Map(chosen.flatMap((a) => a.policies ?? []).map((p) => [p.id, p.name])).values()];
  const run = async () => {
    setBusy(true);
    try {
      for (const a of chosen) for (const s of a.sources ?? []) await api.del<Untracked>(`/app-updates/sources/${s.id}`);
      // On some platforms only: say which.
      const which = chosen.length < tracked.length ? chosen.map((a) => `${a.name} (${a.sources?.[0]?.feed_name ?? platformLabel(a.platform)})`).join(", ") : name;
      onDone(`${t("No longer tracked")}: ${which}`);
    } catch (e) {
      setMsg(fail(e));
      setBusy(false);
    }
  };
  return (
    <Dialog title={t("Untrack {name}", { name })} onClose={onClose}>
      {tracked.length > 1 &&
        tracked.map((a) => (
          <div key={a.id}>
            <label className="check">
              <input type="checkbox" checked={ticked.includes(a.id)} onChange={(e) => setTicked(e.target.checked ? [...ticked, a.id] : ticked.filter((x) => x !== a.id))} />{" "}
              <span>
                <PlatformIcon platform={a.platform} size={14} /> {platformLabel(a.platform)} · <PackageName app={a} />
              </span>
            </label>
          </div>
        ))}
      <ul>
        <li>{t("New versions are no longer fetched, approved or rolled out.")}</li>
        <li>{t("Devices keep the app. Nothing is uninstalled.")}</li>
        <li>{t("App control stays as it is: what is allowed stays allowed and what is blocked stays blocked.")}</li>
        <li>{t("You can track it again later from its feed.")}</li>
      </ul>
      {policies.length > 0 && <Note>{t("Still in {policies}: these keep installing the version they have now. To take the app off devices, remove it from the policy.", { policies: policies.join(", ") })}</Note>}
      <div className="row">
        <button className="danger" disabled={busy || chosen.length === 0} onClick={() => void run()}>
          <CircleSlash size={16} aria-hidden="true" /> {t("Untrack")}
        </button>
        <button onClick={onClose}>{t("Cancel")}</button>
      </div>
      <Msg msg={msg} />
    </Dialog>
  );
}

/** On an app's page: the same app on other platforms and feeds, and which group it belongs to. */
export function OtherPlatforms({ app, onChanged }: { app: CatalogApp; go?: (r: string) => void; onChanged: () => void }) {
  const [apps, , reload] = useLoad<CatalogApp[]>("/apps");
  const [msg, setMsg] = useState<Flash>(null);
  const [untrack, setUntrack] = useState(false);
  const me = apps?.find((a) => a.id === app.id);
  // An older server, or an app the catalog no longer lists.
  if (!apps || !me?.family) return null;
  const others = apps.filter((a) => a.id !== app.id && a.family?.key === me.family!.key);
  // Same name, but nothing says the same maker: the admin decides. Only ones the list still shows.
  const similar = (me.family.similar ?? []).flatMap((s) => {
    const a = apps.find((x) => x.id === s.app_id);
    return a && !others.includes(a) ? [{ app: a, likely: s.likely }] : [];
  });
  const group = async (body: { with_app?: string; separate?: boolean }) => {
    try {
      await api.put(`/apps/${app.id}/family`, body);
      setMsg(t("Saved."));
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section
      title={t("On other platforms")}
      icon={Layers}
      fold={{
        id: "app-platforms",
        closed: true,
        attention: similar.length > 0,
        summary: similar.length > 0 ? tn(similar.length, "{n} may be the same app: check it", "{n} may be the same app: check them") : others.length ? [...new Set(others.map((a) => platformLabel(a.platform)))].join(", ") : t("Only here"),
      }}
      actions={
        me.sources?.length ? (
          <button onClick={() => setUntrack(true)}>
            <CircleSlash size={16} aria-hidden="true" /> {t("Untrack")}
          </button>
        ) : undefined
      }
    >
      {others.length === 0 && <p className="muted">{t("The catalog has this app only here.")}</p>}
      {others.map((a) => (
        <p key={a.id}>
          <PlatformIcon platform={a.platform} size={14} /> {platformLabel(a.platform)} ·{" "}
          <InnerLink href={`#/app/${a.id}`}>
            {a.name}
          </InnerLink>{" "}
          · <PackageName app={a} />
        </p>
      ))}
      {similar.map(({ app: a, likely }) => (
        <div key={a.id} className="row">
          <span>
            <PlatformIcon platform={a.platform} size={14} /> <InnerLink href={`#/app/${a.id}`}>{a.name}</InnerLink> · <PackageName app={a} />
            <div className="muted small-text">
              {likely ? t("Probably the same app: the name and version are the same, but the feed names another maker.") : t("Same name only: check that it is the same app.")} {a.publisher}
            </div>
          </span>
          <button onClick={() => void group({ with_app: a.id })}>{t("It is the same app")}</button>
        </div>
      ))}
      <div className="row">
        <div className="group-pick-field">
          <span className="label">{t("Show as one app with")}</span>
          <AppGroupPicker id="group-with" me={me} apps={apps} onPick={(id) => void group({ with_app: id })} />
        </div>
        {others.length + similar.length > 0 && <button onClick={() => void group({ separate: true })}>{t("Show separately")}</button>}
        {me.family.custom && <button onClick={() => void group({})}>{t("Group automatically")}</button>}
      </div>
      <p className="hint">{t("Grouping only changes how the catalog shows the app. Versions, approvals and policies stay per platform.")}</p>
      <Msg msg={msg} />
      {untrack && (
        <UntrackDialog
          name={app.name}
          apps={[me, ...others]}
          ticked={[app.id]}
          onClose={() => setUntrack(false)}
          onDone={(m) => {
            setUntrack(false);
            setMsg(m);
            reload();
            onChanged();
          }}
        />
      )}
    </Section>
  );
}
