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

function load(appId: string, sha?: string | null): Promise<string | null> {
  const key = `${appId}:${sha ?? ""}`;
  let p = cache.get(key);
  if (!p) {
    p = fetch(`/api/v1/apps/${appId}/icon`, { headers: authHeaders() }) // i18n-ignore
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
    load(appId, sha).then((u) => live && setUrl(u));
    return () => {
      live = false;
    };
  }, [appId, sha]);
  return url ? (
    <img className="app-icon" src={url} width={size} height={size} alt="" />
  ) : (
    <AppWindow size={size} aria-hidden="true" />
  );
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
