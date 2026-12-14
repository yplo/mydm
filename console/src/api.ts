// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { t } from "./i18n";
// Thin client for the public admin API (/api/v1). The console uses nothing else (AGENTS.md §3).
// Auth: an OIDC session (mdmses_), an API token or the bootstrap token, kept in sessionStorage for
// this tab. A new tab of the console (a link opened in a new tab or window) has an empty
// sessionStorage, so it asks the console's other open tabs for the person's session over a
// same-origin BroadcastChannel before it shows the sign-in page (shareSession). The token never goes
// to localStorage or a cookie: closing the last console tab still signs the browser out.

import { isServerDown, notifyServerDown } from "./systemStatus";

const TOKEN_KEY = "mydm.token";
/** The person's own session while they are signed in as another account. */
const OWN_KEY = "mydm.ownToken";

export function getToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function setToken(t: string | null) {
  if (t) sessionStorage.setItem(TOKEN_KEY, t);
  else {
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(OWN_KEY);
  }
}

/** Use the console with a session that has another account's rights, keeping the own one to return to. */
export function actWith(token: string) {
  const own = getToken();
  if (own) sessionStorage.setItem(OWN_KEY, own);
  sessionStorage.setItem(TOKEN_KEY, token);
}

/** Go back to the person's own session; false when they are using it already. */
export function backToOwn(): boolean {
  const own = sessionStorage.getItem(OWN_KEY);
  if (!own) return false;
  sessionStorage.setItem(TOKEN_KEY, own);
  sessionStorage.removeItem(OWN_KEY);
  return true;
}

// Sharing the session with the console's other tabs. Only the person's own session is handed over:
// a session as another account stays in the tab that started it, and a new tab opens as the person.
type SessionMessage =
  | { type: "ask"; id: string }
  | { type: "give"; id: string; token: string }
  | { type: "signout"; token: string };

const CHANNEL = "mydm.session";
let channel: BroadcastChannel | null = null;

function ownToken(): string | null {
  return sessionStorage.getItem(OWN_KEY) ?? getToken();
}

function openChannel(): BroadcastChannel | null {
  if (channel || typeof BroadcastChannel === "undefined") return channel;
  channel = new BroadcastChannel(CHANNEL);
  channel.addEventListener("message", (e: MessageEvent<SessionMessage>) => {
    const m = e.data;
    if (m?.type === "ask" && typeof m.id === "string") {
      const token = ownToken();
      if (token) channel?.postMessage({ type: "give", id: m.id, token } satisfies SessionMessage);
    } else if (m?.type === "signout" && typeof m.token === "string") {
      // Signed out in another tab: this tab's session (or the own one behind a session as another
      // account) has ended on the server too.
      if (m.token === getToken() || m.token === sessionStorage.getItem(OWN_KEY)) {
        setToken(null);
        window.location.reload();
      }
    }
  });
  return channel;
}

/** Start answering the console's other tabs, and, when this tab has no session yet, ask them for
 * theirs: true once this tab has one. Waits at most `waitMs` for an answer (none when no other
 * console tab is signed in). */
export function shareSession(waitMs = 300): Promise<boolean> {
  const ch = openChannel();
  if (getToken()) return Promise.resolve(true);
  if (!ch) return Promise.resolve(false);
  const id = Math.random().toString(36).slice(2) + Date.now().toString(36);
  return new Promise((resolve) => {
    const done = (ok: boolean) => {
      clearTimeout(timer);
      ch.removeEventListener("message", on);
      resolve(ok);
    };
    const on = (e: MessageEvent<SessionMessage>) => {
      const m = e.data;
      if (m?.type !== "give" || m.id !== id || typeof m.token !== "string" || !m.token) return;
      // Signed in here meanwhile (the OIDC callback or the sign-in form): keep that one.
      if (!getToken()) setToken(m.token);
      done(true);
    };
    const timer = setTimeout(() => done(!!getToken()), waitMs);
    ch.addEventListener("message", on);
    ch.postMessage({ type: "ask", id } satisfies SessionMessage);
  });
}

/** Sign out: forget this tab's sessions and tell the console's other tabs that use the same one. */
export function signOut() {
  const token = ownToken();
  setToken(null);
  if (token) openChannel()?.postMessage({ type: "signout", token } satisfies SessionMessage);
}

/** The server refused `token`. A session as another account falls back to the person's own; the
 * answers of calls sent before that switch change nothing any more. */
function refused(token: string | null) {
  if (token !== getToken()) return;
  if (backToOwn()) window.location.reload();
  else setToken(null);
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

async function request<T>(method: string, path: string, body?: unknown, raw?: Blob, headers: Record<string, string> = {}): Promise<T> {
  const h: Record<string, string> = { Accept: "application/json", ...headers };
  const token = getToken();
  if (token) h.Authorization = `Bearer ${token}`; // i18n-ignore
  let payload: BodyInit | undefined;
  if (raw) {
    payload = raw;
  } else if (body !== undefined) {
    h["Content-Type"] = "application/json"; // i18n-ignore
    payload = JSON.stringify(body);
  }
  let resp: Response;
  try {
    resp = await fetch(`/api/v1${path}`, { method, headers: h, body: payload });
  } catch (e) {
    // The server or the network is gone: show the status overlay, then fail this call as usual.
    notifyServerDown();
    throw new ApiError(0, "unreachable", t("Can't reach the server."));
  }
  const text = await resp.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!resp.ok) {
    if (isServerDown(resp.status, data?.error?.code ?? "")) notifyServerDown();
    if (resp.status === 401) refused(token);
    throw new ApiError(resp.status, data?.error?.code ?? "error", data?.error?.message ?? resp.statusText);
  }
  return data as T;
}

export const api = {
  get: <T>(p: string) => request<T>("GET", p),
  post: <T>(p: string, b?: unknown) => request<T>("POST", p, b ?? {}),
  put: <T>(p: string, b: unknown) => request<T>("PUT", p, b),
  /** PUT with extra headers (`If-Match`). */
  putWith: <T>(p: string, b: unknown, headers: Record<string, string>) => request<T>("PUT", p, b, undefined, headers),
  /** PUT raw bytes (one part of a multipart upload), with extra headers. */
  putRaw: <T>(p: string, data: Blob, extra: Record<string, string> = {}) =>
    request<T>("PUT", p, undefined, data, { "Content-Type": "application/octet-stream", ...extra }),
  patch: <T>(p: string, b: unknown) => request<T>("PATCH", p, b),
  del: <T>(p: string, b?: unknown) => request<T>("DELETE", p, b),
  upload: <T>(p: string, file: File, extra: Record<string, string> = {}) =>
    request<T>("POST", p, undefined, file, { "Content-Type": file.type || "application/octet-stream", "X-Filename": file.name, ...extra }),
};

/** GET a binary answer (an image for a preview) with the session's token. */
export async function fetchBlob(path: string): Promise<Blob> {
  const token = getToken();
  const resp = await fetch(`/api/v1${path}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} }); // i18n-ignore
  if (!resp.ok) throw new ApiError(resp.status, "error", resp.statusText);
  return resp.blob();
}

/** POST a JSON body and take a binary answer (a zip), with the API's error handling. */
export async function postBlob(path: string, body: unknown): Promise<Blob> {
  const token = getToken();
  const h: Record<string, string> = { "Content-Type": "application/json" }; // i18n-ignore
  if (token) h.Authorization = `Bearer ${token}`; // i18n-ignore
  const resp = await fetch(`/api/v1${path}`, { method: "POST", headers: h, body: JSON.stringify(body) });
  if (!resp.ok) {
    let e: { error?: { code?: string; message?: string } } | null = null;
    try {
      e = await resp.json();
    } catch {
      e = null;
    }
    throw new ApiError(resp.status, e?.error?.code ?? "error", e?.error?.message ?? resp.statusText);
  }
  return resp.blob();
}

// ---- wire types (subset of the server's responses) ----

export interface Device {
  id: string;
  platform: string;
  status: string;
  hostname?: string;
  serial?: string;
  os_version?: string;
  agent_version?: string;
  device_group_id?: string;
  enrolled_at: string;
  last_seen?: string;
  management_mode?: string;
  merged_policy_sha256?: string;
  compliance?: string;
  last_report_at?: string;
  asset_tag?: string;
  asset_tag_source?: "admin" | "device";
  imeis?: string[];
  /** The device user it is assigned to (PLAN.md, Device users). */
  primary_user_id?: string;
  primary_user_name?: string;
  /** On `GET /devices/{id}`: reports that arrived while the server was busy and wait to be applied. */
  waiting_reports?: number;
}

/** A device user: a person who uses devices, not a console account. */
export interface EndUser {
  id: string;
  username: string;
  display_name: string;
  email?: string;
  department?: string;
  employee_id?: string;
  notes?: string;
  source: string;
  disabled_at?: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  device_count: number;
  /** Groups the identity provider gave at the person's last sign-in through it (older servers leave it out). */
  idp_groups?: string[];
  groups_synced_at?: string | null;
}

export interface Group {
  id: string;
  name: string;
}

/** `GET /devices?counts=true`: how many devices the whole filter matches. */
export interface DeviceCounts {
  total: number;
  compliant: number;
  non_compliant: number;
  not_seen_day: number;
}

export interface Policy {
  id: string;
  name: string;
  description?: string;
  latest_version?: number;
  /** Kept by the Settings page for this device group: read-only here. */
  managed_group_id?: string | null;
  /** Set when the policy was deleted (archived); its versions stay readable. */
  deleted_at?: string | null;
  /** The unpublished draft, when there is one (added 6 Dec 2026; missing from older servers). */
  draft?: { updated_by: string; updated_at: string; base_version: number | null } | null;
}

/** A policy's unpublished draft (`GET/PUT /policies/{id}/draft`). */
export interface PolicyDraft {
  policy_id: string;
  settings: Setting[];
  base_version: number | null;
  latest_version: number | null;
  outdated: boolean;
  etag: string;
  created_by: string;
  updated_by: string;
  updated_at: string;
  problems: string[];
  warnings: string[];
}

export interface Setting {
  type: string;
  id?: string;
  scope?: string;
  platforms?: string[];
  value: unknown;
}

/** A ready-made policy from GET /api/v1/policy-templates (schema/templates). */
export interface PolicyTemplate {
  id: string;
  name: string;
  description?: string;
  category?: string;
  platforms?: string[];
  settings: Setting[];
}

/** A template card from GET /api/v1/policy-templates?summary=true (no settings). */
export interface PolicyTemplateSummary {
  id: string;
  name: string;
  description?: string;
  category?: string;
  platforms?: string[];
  setting_count: number;
  /** Rules of the template's compliance profile (CIS templates), 0 without one. */
  rule_count: number;
  benchmark?: { title: string; version?: string; profile?: string };
}

export interface SettingType {
  type: string;
  schema: JsonSchema;
}

/** `order`: `higher`, `lower`, `on`, `off`, `union` (both lists together), `checks` (the compliance rules
 * of both sides decide), `user_rights`, `audit`, `ask` (always the person's choice), or the values from
 * weakest to strictest (one list, or several that can't be compared with each other). `weakest` and
 * `strictest` name values outside the order, such as 0 for "never". */
export interface Stricter {
  order: string | string[] | string[][];
  weakest?: (number | string)[];
  strictest?: (number | string)[];
}

export interface JsonSchema {
  type?: string | string[];
  title?: string;
  description?: string;
  /** Console annotations (AGENTS.md: setting schemas). */
  "x-category"?: string;
  "x-platforms"?: string[];
  "x-impact"?: string;
  /** A dedicated editor instead of the generated form (`admx`, `image`, `app_lists`). */
  "x-editor"?: string;
  maxLength?: number;
  /** `app_lists`: the platforms whose app lists the setting may use. */
  "x-list-platforms"?: string[];
  /** Filled in by the server; not edited in forms. */
  readOnly?: boolean;
  /** Filled in at publish from the catalog app the setting names in `mdm.app_id` (its details and
   * package fields): shown read-only while the setting names one. */
  "x-from-app"?: boolean;
  "x-enum-descriptions"?: Record<string, string>;
  /** On a setting type: two settings of this type can be merged value by value when they reach the same
   * platforms and agree on these fields (policyStrict.ts). */
  "x-merge"?: string[];
  /** On a list: the fields that tell its entries apart. */
  "x-key"?: string[];
  /** Which of two values is stricter (docs/design/policy-model.md "Stricter wins"). */
  "x-stricter"?: Stricter;
  /** Unit a duration is stored in (seconds, minutes, hours, days…): the form offers a unit picker. */
  "x-unit"?: string;
  /** Image fields (`x-editor: "image"`): what the image is for, its size and the formats devices take. */
  "x-file"?: { accept?: string; max_bytes?: number };
  "x-image"?: { kind?: "wallpaper" | "logo"; width?: number; height?: number; formats?: ("png" | "jpeg" | "bmp")[] };
  additionalProperties?: JsonSchema | boolean;
  properties?: Record<string, JsonSchema>;
  required?: string[];
  enum?: unknown[];
  const?: unknown;
  default?: unknown;
  items?: JsonSchema;
  minimum?: number;
  maximum?: number;
  pattern?: string;
  "x-amapi"?: { field?: unknown };
}

export interface Command {
  id: string;
  type: string;
  status: string;
  issued_at: string;
  expires_at: string;
  result_detail?: string;
}

export interface Report {
  id: number;
  observed_at: string;
  merged_policy_sha256?: string;
  settings: { type: string; id: string; scope?: string; state: string; detail?: string }[];
  events: { type: string; at: string; data?: unknown }[];
}

export interface SigningKey {
  kid: string;
  role: string;
  version: number;
  status: string;
  valid_until: string;
  /** `ed25519`, `x25519` (vault) or `ml-dsa-65` (dual signing, contract §29). */
  algorithm?: string;
}
