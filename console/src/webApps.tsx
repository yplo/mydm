// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Web apps (docs/contracts/v1.md §28; PLAN.md "Web apps as installable apps"): web sites that
// devices install as apps with their own name, icon and window. The catalogue lives here; a
// policy installs one through a desktop.web_app@1 or android.web_app@1 setting, whose web app is
// picked with WebAppPicker (x-editor "web_app"). The server makes every icon size from one upload.
import { useEffect, useState } from "react";
import { Globe, ImageUp, Plus, Save, Trash2 } from "lucide-react";
import { api, fetchBlob } from "./api";
import { fail, Msg, useCursorPage, type Flash } from "./pages";
import { Empty, Note, Section } from "./ui";
import { t } from "./i18n";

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
  icons: IconRef[];
  deleted_at?: string | null;
}

type Draft = {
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

function Fields({ d, set }: { d: Draft; set: (d: Draft) => void }) {
  const f = (k: keyof Draft, label: string, hint?: string, type = "text") => (
    <label className="field">
      <span className="label">
        {label}
        {hint && <small className="hint">{hint}</small>}
      </span>
      <input type={type} value={d[k]} onChange={(e) => set({ ...d, [k]: e.target.value })} />
    </label>
  );
  return (
    <div className="form-grid">
      {f("name", t("Name"))}
      {f("start_url", t("Start address"), t("https:// only, unless the host is listed under Settings, Web apps."), "url")}
      {f("short_name", t("Short name"), t("Under the icon; at most 30 characters. Empty: the name."))}
      {f("publisher", t("Publisher"))}
      {f("category", t("Category"))}
      {f("scope", t("Scope"), t("Addresses under this prefix stay in the app window; others open in the browser. Empty: the start address's folder."), "url")}
      <label className="field">
        <span className="label">{t("Window")}</span>
        <select value={d.display} onChange={(e) => set({ ...d, display: e.target.value })}>
          <option value="standalone">{t("Its own window")}</option>
          <option value="minimal-ui">{t("Own window with back and reload buttons")}</option>
          <option value="browser">{t("Normal browser window")}</option>
        </select>
      </label>
      {f("theme_color", t("Theme color"), "#rrggbb")}
      {f("background_color", t("Background color"), "#rrggbb")}
      <label className="field wide">
        <span className="label">{t("Description")}</span>
        <textarea value={d.description} maxLength={500} onChange={(e) => set({ ...d, description: e.target.value })} />
      </label>
    </div>
  );
}

function Editor({ w, onDone }: { w: WebApp; onDone: (msg: Flash) => void }) {
  const [d, setD] = useState<Draft>(draftOf(w));
  const [cur, setCur] = useState(w);
  const [msg, setMsg] = useState<Flash>(null);
  useEffect(() => {
    setD(draftOf(w));
    setCur(w);
  }, [w]);
  const save = async () => {
    try {
      const out = await api.patch<WebApp>(`/web-apps/${cur.id}`, bodyOf(d));
      setCur(out);
      setMsg(t("Saved. Devices get the change with the next version of each policy that uses it."));
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const icon = async (file: File) => {
    try {
      setCur(await api.upload<WebApp>(`/web-apps/${cur.id}/icon`, file));
      setMsg(t("Icon saved: every size was made from it."));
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
          {t("Upload icon")}
          <input type="file" accept="image/png,image/svg+xml,.svg" hidden onChange={(e) => e.target.files?.[0] && icon(e.target.files[0])} />
        </label>
      </div>
      <p className="hint">{cur.icon_source_sha256 ? t("From your uploaded icon.") : t("A drawn icon in the theme color. Upload a square PNG of at least 512 pixels or an SVG to use your own.")}</p>
      <p className="mono small-text">{t("Web app ID: {id}", { id: cur.id })} · v{cur.version}</p>
      <Fields d={d} set={setD} />
      <div className="row">
        <button onClick={save}>
          <Save aria-hidden="true" />
          {t("Save")}
        </button>
      </div>
      <Msg msg={msg} />
    </Section>
  );
}

export function WebAppsPage() {
  const paged = useCursorPage<WebApp>("/web-apps", "webApps");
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
          <button disabled={!d.name.trim() || d.start_url.trim().length < 9} onClick={create}>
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
