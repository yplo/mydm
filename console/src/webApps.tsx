// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Web apps (docs/contracts/v1.md §28; PLAN.md "Web apps as installable apps"): web sites that
// devices install as apps with their own name, icon and window. The catalogue lives here; a
// policy installs one through a desktop.web_app@1 or android.web_app@1 setting, whose web app is
// picked with WebAppPicker (x-editor "web_app"). The icon comes from the site (staging looks for it
// when a web app is added) or from an upload; the server makes every size from it.
import { useEffect, useState } from "react";
import { Globe, ImageUp, Plus, Save, SearchCheck, Trash2 } from "lucide-react";
import { api, fetchBlob } from "./api";
import { fail, Msg, useServerPage, type Flash } from "./pages";
import { Empty, Note, Section } from "./ui";
import { t } from "./i18n";
import { formChanges } from "./changes";
import { SaveBar } from "./saveBar";
import { Copyable } from "./copyField";

export interface IconRef {
  sha256: string;
  size: number;
  px: number;
  format: "png" | "ico" | "svg";
  purpose: "any" | "maskable";
}

export interface WebApp {
  id: string;
  version: number;
  name: string;
  short_name?: string | null;
  description?: string | null;
  publisher?: string | null;
  category?: string | null;
  start_url: string;
  scope: string;
  display: string;
  theme_color?: string | null;
  background_color?: string | null;
  icon_source_sha256?: string | null;
  /** Older servers don't send it. */
  icon_origin?: "drawn" | "detected" | "uploaded";
  icon_publish?: boolean;
  icon_lookup?: { status: "queued" | "fetching" | "found" | "applied" | "failed"; found_url?: string | null; error?: string | null; updated_at: string } | null;
  icons: IconRef[];
  deleted_at?: string | null;
}

export type Draft = {
  name: string;
  start_url: string;
  short_name: string;
  description: string;
  publisher: string;
  category: string;
  scope: string;
  display: string;
  theme_color: string;
  background_color: string;
};

const EMPTY: Draft = { name: "", start_url: "https://", short_name: "", description: "", publisher: "", category: "", scope: "", display: "standalone", theme_color: "", background_color: "" };

function draftOf(w: WebApp): Draft {
  return {
    name: w.name,
    start_url: w.start_url,
    short_name: w.short_name ?? "",
    description: w.description ?? "",
    publisher: w.publisher ?? "",
    category: w.category ?? "",
    scope: w.scope,
    display: w.display,
    theme_color: w.theme_color ?? "",
    background_color: w.background_color ?? "",
  };
}

/** The request body: empty optional fields become null (cleared), the rest as typed. */
export function bodyOf(d: Draft): Record<string, string | null> {
  const out: Record<string, string | null> = {};
  for (const [k, v] of Object.entries(d)) {
    const s = v.trim();
    out[k] = s === "" && k !== "name" && k !== "start_url" ? null : s;
  }
  return out;
}

/** The PNG closest to `px` (purpose any), for previews. */
export function iconFor(icons: IconRef[] | undefined, px: number): IconRef | undefined {
  const pngs = (icons ?? []).filter((i) => i.format === "png" && i.purpose === "any");
  return pngs.sort((a, b) => Math.abs(a.px - px) - Math.abs(b.px - px))[0];
}

export function WebAppIcon({ icons, px = 32 }: { icons?: IconRef[]; px?: number }) {
  const [url, setUrl] = useState<string>();
  const sha = iconFor(icons, px)?.sha256;
  useEffect(() => {
    if (!sha) return;
    let gone = false;
    let made: string | undefined;
    fetchBlob(`/content/images/${sha}`)
      .then((b) => {
        if (gone) return;
        made = URL.createObjectURL(b);
        setUrl(made);
      })
      .catch(() => setUrl(undefined));
    return () => {
      gone = true;
      if (made) URL.revokeObjectURL(made);
    };
  }, [sha]);
  return url ? <img src={url} width={px} height={px} alt="" className="web-app-icon" /> : <Globe size={px} aria-hidden="true" />;
}

/** A colour as #rrggbb, or empty. */
export function validColor(v: string): boolean {
  return v === "" || /^#[0-9a-fA-F]{6}$/.test(v);
}

/** A start address or scope a web app can have: an absolute http(s) address (the server decides
 * whether plain http is allowed for the host). Empty is allowed for optional fields. */
export function validWebUrl(v: string, optional = false): boolean {
  const s = v.trim();
  if (!s) return optional;
  try {
    const u = new URL(s);
    return (u.protocol === "https:" || u.protocol === "http:") && !!u.hostname;
  } catch {
    return false;
  }
}

/** Whether a draft can be saved: a name and a valid start address, valid optional fields. */
export function draftValid(d: Draft): boolean {
  return !!d.name.trim() && validWebUrl(d.start_url) && validWebUrl(d.scope, true) && validColor(d.theme_color) && validColor(d.background_color) && d.short_name.length <= 30;
}

/** Whether the server is still looking for the icon on the site. */
export function lookingForIcon(w: WebApp): boolean {
  return ["queued", "fetching", "found"].includes(w.icon_lookup?.status ?? "");
}

/** What the icon is and where it comes from, in a sentence. */
export function iconState(w: WebApp): string {
  const l = w.icon_lookup;
  if (lookingForIcon(w)) {
    return l?.error ? t("The site didn't answer ({error}). It is tried again in a few minutes.", { error: l.error }) : t("Looking for the icon on the site. Staging does this, so the server needs internet access.");
  }
  const now =
    w.icon_origin === "detected"
      ? t("From the site: {url}", { url: l?.found_url ?? w.start_url })
      : w.icon_source_sha256
        ? t("From your uploaded icon.")
        : t("A drawn icon in the theme color. Upload a square PNG of at least 512 pixels or an SVG to use your own.");
  return l?.status === "failed" ? `${t("No icon found on the site ({error}).", { error: l.error ?? "" })} ${now}` : now;
}

/** The web app form in the console's standard layout: label (and its help) on the left, the input
 * on the right, one field per line. */
function Fields({ d, set }: { d: Draft; set: (d: Draft) => void }) {
  const f = (k: keyof Draft, label: string, hint?: string, type = "text", bad?: string | false) => (
    <label className="field">
      <span className="label">
        {label}
        {hint && <small className="hint">{hint}</small>}
      </span>
      <span className="field-input">
        <input type={type} value={d[k]} aria-invalid={!!bad} onChange={(e) => set({ ...d, [k]: e.target.value })} />
        {bad && <small className="bad-text">{bad}</small>}
      </span>
    </label>
  );
  const color = (k: "theme_color" | "background_color", label: string) => (
    <label className="field">
      <span className="label">{label}</span>
      <span className="color-input">
        <input type="color" aria-label={label} value={validColor(d[k]) && d[k] ? d[k] : "#ffffff"} onChange={(e) => set({ ...d, [k]: e.target.value })} />
        <input value={d[k]} placeholder={"#rrggbb" /* i18n-ignore */} aria-invalid={!validColor(d[k])} onChange={(e) => set({ ...d, [k]: e.target.value.trim() })} />
        {d[k] && (
          <button type="button" className="link" onClick={() => set({ ...d, [k]: "" })}>
            {t("Clear")}
          </button>
        )}
      </span>
    </label>
  );
  return (
    <div className="form">
      {f("name", t("Name"))}
      {f("start_url", t("Start address"), t("https:// only, unless the host is listed under Settings, Web apps."), "url", d.start_url.trim() !== "" && d.start_url.trim() !== "https://" && !validWebUrl(d.start_url) && t("Not a web address."))}
      {f("short_name", t("Short name"), t("Under the icon; at most 30 characters. Empty: the name."), "text", d.short_name.length > 30 && t("At most 30 characters."))}
      {f("publisher", t("Publisher"))}
      {f("category", t("Category"))}
      {f("scope", t("Scope"), t("Addresses under this prefix stay in the app window; others open in the browser. Empty: the start address's folder."), "url", !validWebUrl(d.scope, true) && t("Not a web address."))}
      <label className="field">
        <span className="label">{t("Window")}</span>
        <select value={d.display} onChange={(e) => set({ ...d, display: e.target.value })}>
          <option value="standalone">{t("Its own window")}</option>
          <option value="minimal-ui">{t("Own window with back and reload buttons")}</option>
          <option value="browser">{t("Normal browser window")}</option>
        </select>
      </label>
      {color("theme_color", t("Theme color"))}
      {color("background_color", t("Background color"))}
      <label className="field">
        <span className="label">{t("Description")}</span>
        <textarea value={d.description} maxLength={500} onChange={(e) => set({ ...d, description: e.target.value })} />
      </label>
    </div>
  );
}

function Editor({ w, onDone, onIcon }: { w: WebApp; onDone: (msg: Flash) => void; onIcon: () => void }) {
  const [d, setD] = useState<Draft>(draftOf(w));
  const [cur, setCur] = useState(w);
  const [msg, setMsg] = useState<Flash>(null);
  useEffect(() => {
    setD(draftOf(w));
    setCur(w);
  }, [w]);
  // Show the icon once the server has found it (an edit in progress stays as typed).
  const looking = lookingForIcon(cur) || !!cur.icon_publish;
  useEffect(() => {
    if (!looking) return;
    const h = setInterval(() => {
      api
        .get<WebApp>(`/web-apps/${cur.id}`)
        .then((n) => {
          setCur(n);
          if (!lookingForIcon(n)) onIcon();
        })
        .catch(() => undefined);
    }, 3000);
    return () => clearInterval(h);
  }, [looking, cur.id]);
  const detect = async () => {
    if (cur.icon_origin === "uploaded" && !confirm(t("Replace your uploaded icon with the one on the site?"))) return;
    try {
      setCur(await api.post<WebApp>(`/web-apps/${cur.id}/icon/detect`, {}));
      setMsg(null);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const save = async () => {
    try {
      const out = await api.patch<WebApp>(`/web-apps/${cur.id}`, bodyOf(d));
      setCur(out);
      setD(draftOf(out));
      setMsg(t("Saved. Devices get the change with the next version of each policy that uses it."));
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const icon = async (file: File) => {
    try {
      const out = await api.upload<WebApp>(`/web-apps/${cur.id}/icon`, file);
      setCur(out);
      setMsg(out.icon_publish ? t("Icon saved. Devices that have this web app get it at their next sync.") : t("Icon saved. Devices get it with the next version of each policy that uses it."));
      onIcon();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const remove = async () => {
    if (!confirm(t("Delete the web app {name}? Only a web app no current policy uses can be deleted.", { name: cur.name }))) return;
    try {
      await api.del(`/web-apps/${cur.id}`);
      onDone(t("Web app {name} deleted.", { name: cur.name }));
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const changes = formChanges(draftOf(cur), d, {
    name: t("Name"),
    start_url: t("Start address"),
    short_name: t("Short name"),
    publisher: t("Publisher"),
    category: t("Category"),
    scope: t("Scope"),
    display: { label: t("Window"), text: (v) => ({ standalone: t("Its own window"), "minimal-ui": t("Own window with back and reload buttons"), browser: t("Normal browser window") })[String(v)] ?? String(v) },
    theme_color: t("Theme color"),
    background_color: t("Background color"),
    description: t("Description"),
  });
  return (
    <Section
      title={cur.name}
      icon={Globe}
      actions={
        <button className="danger" onClick={remove}>
          <Trash2 aria-hidden="true" />
          {t("Delete web app")}
        </button>
      }
    >
      <div className="web-app-icons">
        {[16, 32, 48, 128].map((px) => (
          <WebAppIcon key={px} icons={cur.icons} px={px} />
        ))}
        <label className="button">
          <ImageUp aria-hidden="true" />
          {cur.icon_source_sha256 ? t("Replace icon") : t("Upload icon")}
          <input
            type="file"
            accept="image/png,image/svg+xml,.svg"
            hidden
            onChange={(e) => {
              const f = e.target.files?.[0];
              // The same file can be picked again after a refusal.
              e.target.value = "";
              if (f) icon(f);
            }}
          />
        </label>
        <button disabled={lookingForIcon(cur) || !cur.start_url.startsWith("https://")} onClick={detect}>
          <SearchCheck aria-hidden="true" />
          {t("Find icon on the site")}
        </button>
      </div>
      <p className="hint wrap-anywhere" role="status">
        {iconState(cur)}
      </p>
      <p className="mono small-text"><Copyable value={cur.id} what={t("ID")}>
          {t("Web app ID: {id}", { id: cur.id })}
        </Copyable>{" "}
        · v{cur.version}</p>
      <Fields d={d} set={setD} />
      <SaveBar title={cur.name} open={changes.length > 0} changes={changes} onDiscard={() => setD(draftOf(cur))} msg={msg} onCloseMsg={() => setMsg(null)}>
        <button className="primary" disabled={!draftValid(d)} onClick={save}>
          <Save aria-hidden="true" />
          {t("Save")}
        </button>
      </SaveBar>
    </Section>
  );
}

export function WebAppsPage() {
  const paged = useServerPage<WebApp>("/web-apps", "webApps");
  const { rows, err, reload } = paged;
  const [sel, setSel] = useState<WebApp | null>(null);
  const [d, setD] = useState<Draft>(EMPTY);
  const [msg, setMsg] = useState<Flash>(null);
  const create = async () => {
    try {
      const w = await api.post<WebApp>("/web-apps", bodyOf(d));
      setD(EMPTY);
      setSel(w);
      setMsg(null);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <>
      <Section title={t("Web apps")} icon={Globe}>
        <Note>{t("A web app is a web site that devices install like an app: its own name, icon and window, a Start menu, app grid or home screen entry. Add it here, then add a Web app setting to a policy. Using it needs the site to be reachable from the device.")}</Note>
        {err && <Note tone="bad">{err}</Note>}
        {rows && rows.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>{t("Web app")}</th>
                <th>{t("Start address")}</th>
                <th>{t("Category")}</th>
                <th>{t("Version")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((w) => (
                <tr key={w.id} className={`click${sel?.id === w.id ? " selected" : ""}`} onClick={() => setSel(w)}>
                  <td>
                    <div className="device-cell">
                      <WebAppIcon icons={w.icons} px={24} />
                      <strong>{w.name}</strong>
                    </div>
                  </td>
                  <td className="mono small-text">{w.start_url}</td>
                  <td>{w.category ?? "—"}</td>
                  <td>
                    <span className="tag">v{w.version}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {paged.pager}
        {rows?.length === 0 && <Empty icon={Globe}>{t("No web apps yet. Add one below.")}</Empty>}
      </Section>
      {sel && (
        <Editor
          w={sel}
          onIcon={reload}
          onDone={(m) => {
            setSel(null);
            setMsg(m);
            reload();
          }}
        />
      )}
      <Section title={t("Add a web app")} icon={Plus}>
        <Fields d={d} set={setD} />
        <div className="row">
          <button className="primary" disabled={!draftValid(d)} onClick={create}>
            <Plus aria-hidden="true" />
            {t("Add web app")}
          </button>
        </div>
        <Msg msg={msg} />
      </Section>
    </>
  );
}

/** x-editor "web_app": pick the catalogue entry a web app setting installs (its `mdm.app_id`). */
export function WebAppPicker({ value, onChange }: { value: unknown; onChange: (v: string) => void }) {
  const [q, setQ] = useState("");
  const [items, setItems] = useState<WebApp[] | null>(null);
  useEffect(() => {
    const h = setTimeout(() => {
      api
        .get<{ items: WebApp[] }>(`/web-apps?limit=50${q.trim() ? `&q=${encodeURIComponent(q.trim())}` : ""}`)
        .then((p) => setItems(p.items))
        .catch(() => setItems([]));
    }, 250);
    return () => clearTimeout(h);
  }, [q]);
  const current = typeof value === "string" ? value : "";
  return (
    <fieldset>
      <legend>{t("Web app")}</legend>
      <input className="search" placeholder={t("Search web apps")} value={q} onChange={(e) => setQ(e.target.value)} />
      {items?.length === 0 && <p className="hint">{t("No web apps match. Add them on the Web apps page.")}</p>}
      <div className="web-app-pick">
        {(items ?? []).map((w) => (
          <label key={w.id} className="check">
            <input type="radio" name="web-app" checked={current === w.id} onChange={() => onChange(w.id)} />
            <WebAppIcon icons={w.icons} px={20} /> {w.name} <span className="muted small-text mono">{w.start_url}</span>
          </label>
        ))}
      </div>
      {current && !items?.some((w) => w.id === current) && <p className="hint mono">{t("Web app ID: {id}", { id: current })}</p>}
    </fieldset>
  );
}
