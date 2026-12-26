// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// An app's icon from the catalog (GET /api/v1/apps/{id}/icon, from its feed or its package; for an app
// with neither, the one for its category in the style of its platform, as the App Stores show it).
// Fetched with the session's token (an <img src> can't send it) and shown from a blob URL.

import { useEffect, useState } from "react";
import { AppWindow } from "lucide-react";
import { authHeaders, fetchBlob } from "./api";

const cache = new Map<string, Promise<string | null>>();

/** The pixels to ask an icon of `size` for on a screen with `ratio` pixels per point. The server keeps
 * icons in several sizes, small ones drawn to be read small, and answers the next larger one. */
export function iconSize(size: number, ratio: number): number {
  const need = size * ratio;
  return [32, 48, 64, 128, 256].find((px) => px >= need) ?? 512;
}

function load(appId: string, sha: string | null | undefined, size: number): Promise<string | null> {
  const px = iconSize(size, window.devicePixelRatio || 1);
  return picture(`${appId}:${sha ?? ""}:${px}`, `/api/v1/apps/${appId}/icon?px=${px}`); // i18n-ignore
}

function picture(key: string, address: string): Promise<string | null> {
  let p = cache.get(key);
  if (!p) {
    p = fetch(address, { headers: authHeaders() })
      .then((r) => (r.ok ? r.blob() : null))
      .then((b) => (b && b.type.startsWith("image/") ? URL.createObjectURL(b) : null))
      .catch(() => null);
    cache.set(key, p);
  }
  return p;
}

/** The app's icon, or its category's when it has none (`sha` = `icon_sha256`). */
export function AppIcon({ appId, sha, size = 20 }: { appId: string; sha?: string | null; size?: number }) {
  const [url, setUrl] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    setUrl(null);
    load(appId, sha, size).then((u) => live && setUrl(u));
    return () => {
      live = false;
    };
  }, [appId, sha, size]);
  return url ? (
    <img className="app-icon" src={url} width={size} height={size} alt="" />
  ) : (
    <AppWindow size={size} aria-hidden="true" />
  );
}

/** The platform an installed app's key belongs to (`win:…`, `deb:…`, an Android package name). */
export function keyPlatform(appKey: string): string {
  const kind = /^(win|deb|rpm|ipk|pkg):/.exec(appKey)?.[1];
  return !kind ? "android" : kind === "win" ? "windows" : kind === "pkg" ? "freebsd" : "linux";
}

/** Where the icon of an installed app is: what devices reported (`icon`), else MyDM's drawing for its name. */
export function installedIconAddress(a: { platform: string; name: string; icon?: string | null }): string {
  const q = new URLSearchParams({ platform: a.platform, name: a.name.slice(0, 200) });
  if (a.icon) q.set("icon", a.icon);
  return `/api/v1/installed-apps/icon?${q}`;
}

/** The icon of an app in a list of installed apps. Only for such lists: devices send these pictures,
 * so they never stand for an app of the catalog. */
export function InstalledIcon({ platform, name, icon, size = 24 }: { platform: string; name: string; icon?: string | null; size?: number }) {
  const [url, setUrl] = useState<string | null>(null);
  const address = installedIconAddress({ platform, name, icon });
  useEffect(() => {
    let live = true;
    setUrl(null);
    picture(address, address).then((u) => live && setUrl(u));
    return () => {
      live = false;
    };
  }, [address]);
  return url ? <img className="app-icon" src={url} width={size} height={size} alt="" /> : <AppWindow size={size} aria-hidden="true" />;
}

/** The icon found in a package that was just uploaded, which has no catalog entry to ask for it. */
export function PackageIcon({ sha, size = 20 }: { sha: string; size?: number }) {
  const [url, setUrl] = useState<string | null>(null);
  useEffect(() => {
    let gone = false;
    let made: string | undefined;
    fetchBlob(`/content/images/${sha}`)
      .then((b) => {
        if (gone) return;
        made = URL.createObjectURL(b);
        setUrl(made);
      })
      .catch(() => setUrl(null));
    return () => {
      gone = true;
      if (made) URL.revokeObjectURL(made);
    };
  }, [sha]);
  return url ? <img className="app-icon" src={url} width={size} height={size} alt="" /> : null;
}
