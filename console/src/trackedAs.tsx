// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What an installed app is in the catalog, and the buttons to track it or link it to a feed package:
// the column "In the catalog" of the fleet's installed apps and of a device's software list
// (docs/design/app-lifecycle-and-internal-app-store.md).
import { useEffect, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Link2, X } from "lucide-react";
import { api } from "./api";
import { fail, LinkPanel, useLoad, type Flash } from "./pages";
import { t, tj } from "./i18n";

/** What names an installed app. */
export interface AppRef {
  platform: string;
  app_key: string;
}

export interface AppLink {
  platform: string;
  app_key: string;
  source_id: string;
  tracked_name: string;
  package_id: string;
  feed_name: string;
  newest_approved?: string;
  devices: number;
  behind?: number | null;
  /** The tracked app's catalog category (free text), if it has one. */
  category?: string | null;
}

/** What `POST /installed-apps/matches` says an installed app is: a feed package, a catalog app, or neither. */
export interface InstalledMatch {
  platform: string;
  app_key: string;
  package: { feed_id: string; feed_name: string; package_id: string; name: string; version?: string | null; score: number; certainty?: "sure" | "likely" | "name"; source_id?: string | null; blocked?: string | null } | null;
  catalog: { app_id: string; name: string } | null;
}

export const appRef = (a: AppRef) => `${a.platform}/${a.app_key}`;

/** The matches of the rows on screen, asked for 100 at a time; `null` until they are there. */
function useMatches(rows: AppRef[], enabled: boolean): [Map<string, InstalledMatch> | null, () => void] {
  const [found, setFound] = useState<Map<string, InstalledMatch> | null>(null);
  const [round, setRound] = useState(0);
  const keys = enabled ? rows.map(appRef).join("\n") : "";
  useEffect(() => {
    if (!keys) return;
    let live = true;
    const apps = rows.map((a) => ({ platform: a.platform, app_key: a.app_key }));
    const parts = Array.from({ length: Math.ceil(apps.length / 100) }, (_, i) => apps.slice(i * 100, i * 100 + 100));
    Promise.all(parts.map((p) => api.post<InstalledMatch[]>("/installed-apps/matches", { apps: p })))
      .then((r) => live && setFound(new Map(r.flat().map((m) => [appRef(m), m]))))
      // Without matches the list still works: **Link to package** searches the feeds.
      .catch(() => live && setFound(new Map()));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [keys, round]);
  return [found, () => setRound((n) => n + 1)];
}

/** Whether an installed app can be linked to a feed package. */
export const linkable = (a: AppRef) => a.platform === "windows" || a.platform === "linux";

/** Installed apps linked to tracked apps; `null` for callers who may not see apps. */
export function useAppLinks(): [AppLink[] | null, () => void] {
  const [links, , reload] = useLoad<AppLink[]>("/installed-apps/links");
  return [links, reload];
}

export interface Tracking {
  links: AppLink[] | null;
  matches: Map<string, InstalledMatch> | null;
  busy: string;
  msg: Flash;
  /** Run a call for one app: its buttons wait, and the answer or the error is `msg`. */
  work: (a: AppRef, call: () => Promise<Flash>) => Promise<void>;
  track: (a: AppRef, body: Record<string, unknown>) => Promise<void>;
  reload: () => void;
}

/** The links and matches of the installed apps on screen, and the call that tracks one. */
export function useTracking(rows: AppRef[], links: AppLink[] | null, reloadLinks: () => void): Tracking {
  const [matches, reloadMatches] = useMatches(rows, !!links);
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  const reload = () => {
    reloadLinks();
    reloadMatches();
  };
  const work = async (a: AppRef, call: () => Promise<Flash>) => {
    setBusy(appRef(a));
    try {
      setMsg(await call());
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy("");
    }
  };
  const track = (a: AppRef, body: Record<string, unknown>) =>
    work(a, async () => {
      const r = await api.post<{ source: { name: string }; tracked_now: boolean }>("/installed-apps/links", { platform: a.platform, app_key: a.app_key, ...body });
      reload();
      return r.tracked_now ? t("Now tracking {name}: new versions wait out the quarantine, then follow its approval setting.", { name: r.source.name }) : t("Linked to {name}.", { name: r.source.name });
    });
  return { links, matches, busy, msg, work, track, reload };
}

/** One app's cell: the tracked app it is linked to, else what it looks like, with **Track** and
 * **Link to package** where the row has no buttons of its own (`onLink`). `approved` says how the
 * approved version compares. */
export function TrackedAs({ app: a, tracking, onLink, approved }: { app: AppRef; tracking: Tracking; onLink?: () => void; approved: (l: AppLink) => ReactNode }) {
  const l = tracking.links?.find((x) => appRef(x) === appRef(a));
  if (l)
    return (
      <>
        <a href={`#/app-update/${l.source_id}`}>{l.tracked_name}</a>
        <div className="small-text muted">
          {l.package_id} · {l.feed_name}
        </div>
        {approved(l)}
      </>
    );
  const m = tracking.matches?.get(appRef(a));
  const pkg = m?.package;
  const inCatalog = m?.catalog && <div className="small-text">{tj("In the catalog as {name}", { name: <a href={`#/app/${m.catalog.app_id}`}>{m.catalog.name}</a> })}</div>;
  if (!linkable(a)) return inCatalog || <span className="muted">—</span>;
  return (
    <>
      {pkg ? (
        <div className="small-text">
          {pkg.source_id ? tj("Same as the tracked app {name}", { name: <strong>{pkg.name}</strong> }) : tj("Looks like {name}", { name: <strong>{pkg.name}</strong> })}
          <div className="muted">
            {pkg.package_id} · {pkg.feed_name}
            {pkg.version ? ` · ${pkg.version}` : ""}
          </div>
          {pkg.certainty === "likely" && <div className="muted">{t("Probably the same app: the name and version are the same, but the feed names another maker.")}</div>}
        </div>
      ) : (
        inCatalog
      )}
      {pkg?.blocked && (
        <span className="muted" title={t("Blocklist: {blocked}", { blocked: pkg.blocked })}>
          {t("Blocked")}
        </span>
      )}
      {!onLink && !pkg && !inCatalog && <span className="muted">—</span>}
      {onLink && (
        <div className="row">
          {pkg && !pkg.blocked && (
            <button className="primary" disabled={tracking.busy === appRef(a)} onClick={() => void tracking.track(a, pkg.source_id ? { source_id: pkg.source_id } : { feed_id: pkg.feed_id, package_id: pkg.package_id })}>
              {pkg.source_id ? t("Link") : t("Track")}
            </button>
          )}
          <button onClick={onLink}>
            <Link2 size={16} aria-hidden="true" /> {pkg ? t("Other package") : t("Link to package")}
          </button>
        </div>
      )}
    </>
  );
}

/** The search for a feed package in a dialog, for lists whose rows can't open a panel below. */
export function LinkDialog({ app, onClose, onDone }: { app: AppRef & { name: string }; onClose: () => void; onDone: () => void }) {
  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose(); // i18n-ignore
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onClose]);
  const title = t("Link {name} to a package", { name: app.name });
  return createPortal(
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={title} onClick={(e) => e.stopPropagation()}>
        <header className="row">
          <h2>{title}</h2>
          <button className="icon-only" aria-label={t("Close")} onClick={onClose}>
            <X size={16} aria-hidden="true" />
          </button>
        </header>
        <LinkPanel app={app} onDone={onDone} />
      </div>
    </div>,
    document.body,
  );
}
