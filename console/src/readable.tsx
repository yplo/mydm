// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Readable views of JSON the API returns: device inventory, audit details, setting values.
//
// Objects become key-value lists, lists of objects become tables (searched and paged when long),
// sizes, dates and yes/no values are formatted, and every view can switch to the raw JSON.

import { useEffect, useState, type ReactNode } from "react";
import { Braces, Cpu, Table2 } from "lucide-react";
import { InstalledIcon, keyPlatform } from "./appIcon";
import { CopyButton } from "./copy";
import { fmtDateTime, fmtNumber, locale, t, tn } from "./i18n";
import { PAGE_SIZES, Pager } from "./pager";
import { Empty, Status, nice } from "./ui";
import { RemoveAppButton } from "./removeApp";
import { LinkDialog, TrackedAs, useAppLinks, useTracking } from "./trackedAs";
import { Msg } from "./pages";
import { machineLabel } from "./virtualMachines";
import { Copyable } from "./copyField";
import { useKeptOffset, useKeptText } from "./place";

type Obj = Record<string, unknown>;

export function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** A list of objects shows as a table. */
export function isRows(v: unknown): v is Obj[] {
  return Array.isArray(v) && v.length > 0 && v.every(isObj);
}

const UNITS = ["byte", "kilobyte", "megabyte", "gigabyte", "terabyte", "petabyte"];

/** 17179869184 -> "16 GB" (binary steps, the unit names of the console's language). */
export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return String(n);
  let i = 0;
  let v = n;
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024;
    i++;
  }
  return new Intl.NumberFormat(locale(), { style: "unit", unit: UNITS[i], unitDisplay: "short", maximumFractionDigits: v < 10 && i > 0 ? 1 : 0 }).format(v);
}

/** Labels for the field names agents and the server send; anything else falls back to nice(). */
function labels(): Record<string, string> {
  return {
    manufacturer: t("Manufacturer"),
    model: t("Model"),
    brand: t("Brand"),
    device: t("Device code name"),
    serial: t("Serial number"),
    serial_source: t("Serial number taken from"),
    product_name: t("Hardware name"),
    asset_tag: t("Asset tag"),
    cpu: t("Processor"),
    cpu_count: t("Logical processors"),
    cpu_abis: t("Processor ABIs"),
    arch: t("Architecture"),
    memory_bytes: t("Memory"),
    storage_bytes: t("Storage"),
    imeis: t("IMEI"),
    disks: t("Disks"),
    mount: t("Mount point"),
    fs: t("File system"),
    total_bytes: t("Size"),
    free_bytes: t("Free"),
    removable: t("Removable"),
    platform: t("Platform"),
    hostname: t("Host name"),
    name: t("Name"),
    version: t("Version"),
    os_version: t("OS version"),
    kernel: t("Kernel"),
    distribution: t("Distribution"),
    boot_time: t("Last boot"),
    sdk: t("API level"),
    security_patch: t("Security patch"),
    build_id: t("Build"),
    fingerprint: t("Build fingerprint"),
    interfaces: t("Interfaces"),
    mac: t("MAC address"),
    addresses: t("Addresses"),
    agent_version: t("Agent version"),
    agent: t("Agent"),
    agent_flavor: t("Agent flavour"),
    management_mode: t("Management mode"),
    backend: t("Backend"),
    device_owner: t("Device owner"),
    profile_owner: t("Profile owner"),
    encryption: t("Encryption"),
    keyguard_secure: t("Screen lock set"),
    adb_enabled: t("USB debugging"),
    developer_options: t("Developer options"),
    tpm_present: t("TPM present"),
    selinux: t("SELinux"),
    secure_boot: t("Secure Boot"),
    system_encrypted: t("System disk encrypted"),
    volumes: t("Volumes"),
    encrypted: t("Encrypted"),
    method: t("Method"),
    app_key: t("Identifier"),
    publisher: t("Publisher"),
    source: t("Source"),
    version_code: t("Version code"),
    tpm_ready: t("TPM ready"),
    percent: t("Encrypted %"),
    protection_on: t("Protection on"),
    os_volume: t("System volume"),
  };
}

export function labelFor(key: string): string {
  return labels()[key] ?? nice(key);
}

/** Where an installed app came from (inventory `source`). */
function sourceLabels(): Record<string, string> {
  return { os: t("System"), user: t("User"), catalog: t("Catalog") };
}

/** How an installed app got onto the device (inventory `origin`); apps MyDM installed link to the catalog. */
function originCell(v: unknown): ReactNode {
  if (!isObj(v)) return <span className="muted">—</span>;
  const label = { mdm: "MyDM", store: "Google Play", repository: t("Package repository"), other: t("Something else") }[String(v.channel)]; // i18n-ignore
  if (v.channel === "mdm" && typeof v.app_id === "string") return <a href={`#/app/${encodeURIComponent(v.app_id)}`}>{label}</a>;
  return label ?? <span className="muted">—</span>;
}

/** Wire values shown as words ("file_based" -> "File based") for these fields. */
const ENUM_KEYS = new Set(["management_mode", "encryption", "selinux", "source", "backend", "agent", "agent_flavor", "method", "platform", "state", "status", "result", "kind"]);
const MONO_KEYS = /(^|_)(id|ids|key|kid|mac|serial|sha256|hash|fingerprint|build_id|app_key|product_code|package|path|addresses|imeis)$/;
/** Fields people need elsewhere, which get a copy button: the identifiers above, names of people and machines. */
const COPY_KEYS = /(^|_)(hostname|username|user_name|email|upn|domain|gateway|dns)$/;
const DATE_KEYS = /(_at|_time|_date|^at|^date|^since|^until|^expires)$/;

/** Where a serial number comes from when the firmware has no system serial number; "" otherwise. */
export function serialSourceText(source: string | undefined): string {
  if (!source) return "";
  return { baseboard: t("Mainboard serial number"), system_uuid: t("System UUID") }[source] ?? nice(source);
}

/** Texts makers leave in firmware fields they never filled in (as `mdm_core::firmware`). */
const PLACEHOLDERS =
  /^(default( string)?|\$\(default_string\)|to be filled by o\.e\.m\.?|tbd by oem|o\.e\.m\.|oem|system (product name|manufacturer|version|serial number)|(base board |board |chassis )?serial number|serial|(no |chassis )?asset tag|no asset information|asset-1234567890|all series|not (applicable|available|specified)|n\/a|none|null|empty|invalid|undefined|unknown)$/i;

/** Whether a firmware text says nothing: empty, a maker's placeholder or one character repeated. */
export function isPlaceholder(v: unknown): boolean {
  if (v === null || v === undefined) return true;
  if (typeof v !== "string") return false;
  const s = v.trim();
  return PLACEHOLDERS.test(s) || /^(\S)?(\s|\1)*$/.test(s);
}

/** A `hardware` section without the fields that say nothing; older agents still send placeholders. */
export function withoutPlaceholders(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(withoutPlaceholders);
  if (!isObj(v)) return v;
  return Object.fromEntries(
    Object.entries(v)
      .filter(([, x]) => !isPlaceholder(x))
      .map(([k, x]) => [k, withoutPlaceholders(x)]),
  );
}

/** Maker and hardware name from the `hardware` inventory section, the maker once. */
export function hardwareName(hw: unknown): string {
  if (!isObj(hw)) return "";
  const s = (v: unknown) => (typeof v === "string" && !isPlaceholder(v) ? v.trim() : "");
  const maker = s(hw.manufacturer);
  const name = s(hw.product_name) || s(hw.model);
  return name.toLowerCase().startsWith(maker.toLowerCase()) ? name : [maker, name].filter(Boolean).join(" ");
}

/** The text one scalar field shows: sizes, dates and yes/no formatted by the field's name. */
export function scalarText(key: string, v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (typeof v === "boolean") return v ? t("Yes") : t("No");
  if (typeof v === "number") {
    if (/_bytes$/.test(key)) return formatBytes(v);
    // Codes and levels read as identifiers, not quantities: no digit grouping.
    if (/(_code|_id|^sdk|^id|^version)$/.test(key)) return String(v);
    // Unix seconds (boot_time) or milliseconds.
    if (DATE_KEYS.test(key) && v > 1e8) return fmtDateTime(v < 1e11 ? v * 1000 : v);
    return fmtNumber(v);
  }
  if (typeof v === "string") {
    if (DATE_KEYS.test(key) && /^\d{4}-\d{2}-\d{2}T/.test(v)) return fmtDateTime(v);
    if (key === "source" && v in sourceLabels()) return sourceLabels()[v];
    if (key === "serial_source") return serialSourceText(v);
    if (ENUM_KEYS.has(key) && /^[a-z0-9_]+$/.test(v)) return nice(v);
    return v;
  }
  if (Array.isArray(v) && v.every((x) => !isObj(x) && !Array.isArray(x))) return v.length ? v.map((x) => scalarText(key, x)).join(", ") : "—";
  return JSON.stringify(v);
}

function Scalar({ k, v, quiet }: { k: string; v: unknown; quiet?: boolean | "touch" }) {
  const mono = MONO_KEYS.test(k) && typeof v !== "boolean";
  const copy = mono || COPY_KEYS.test(k);
  const text = (x: string) => (copy ? <Copyable value={x} what={labelFor(k)} quiet={quiet} /> : x);
  if (Array.isArray(v) && v.length > 1 && v.every((x) => typeof x === "string")) {
    return (
      <span className={mono ? "mono" : ""}>
        {v.map((x, i) => (
          <div key={i}>{text(x as string)}</div>
        ))}
      </span>
    );
  }
  // Numbers that stand for something (an ID) are shown as they are; lists of one like their only value.
  const only = Array.isArray(v) && v.length === 1 ? v[0] : v;
  return <span className={mono ? "mono" : ""}>{typeof only === "string" && only ? text(scalarText(k, only)) : scalarText(k, v)}</span>;
}

/** One value of any shape, readable. */
export function Readable({ value, name = "", pageKey }: { value: unknown; name?: string; pageKey?: string }): ReactNode {
  if (isRows(value)) return <DataTable rows={value} pageKey={pageKey ?? name} />;
  if (isObj(value)) return <KeyValues value={value} pageKey={pageKey} />;
  if (Array.isArray(value) && value.some((x) => Array.isArray(x))) return <pre>{JSON.stringify(value, null, 2)}</pre>;
  return <Scalar k={name} v={value} />;
}

/** An object as a key-value list; nested objects and lists nest inside it. */
export function KeyValues({ value, skip = [], pageKey }: { value: Obj; skip?: string[]; pageKey?: string }) {
  const entries = Object.entries(value).filter(([k]) => !skip.includes(k));
  if (entries.length === 0) return <span className="muted">—</span>;
  return (
    <dl className="kv">
      {entries.map(([k, v]) => (
        <div key={k} className={isRows(v) || (isObj(v) && Object.keys(v).length > 0) ? "kv-wide" : "kv-row"}>
          <dt>{labelFor(k)}</dt>
          <dd>
            <Readable value={v} name={k} pageKey={pageKey ? `${pageKey}.${k}` : k} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

/** Columns of a table: every key of every row, in the order they first appear. */
export function columnsOf(rows: Obj[]): string[] {
  const cols: string[] = [];
  for (const r of rows) for (const k of Object.keys(r)) if (!cols.includes(k)) cols.push(k);
  return cols;
}

/** Rows whose text contains every word of the query, case-insensitive. */
export function filterRows<T extends Obj>(rows: T[], q: string): T[] {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return rows;
  return rows.filter((r) => {
    const text = Object.values(r)
      .map((v) => (typeof v === "string" ? v : JSON.stringify(v ?? "")))
      .join(" ")
      .toLowerCase();
    return words.every((w) => text.includes(w));
  });
}

/** The page size for one list, remembered in this browser (same keys as the other paged lists). */
export function usePageSize(list: string, fallback = 25): [number, (n: number) => void] {
  const storeKey = `mydm.pageSize.${list}`;
  const saved = Number(localStorage.getItem(storeKey));
  const [n, setN] = useState(PAGE_SIZES.includes(saved) ? saved : fallback);
  return [
    n,
    (v: number) => {
      localStorage.setItem(storeKey, String(v));
      setN(v);
    },
  ];
}

/**
 * Page a list in the browser: the rows of the current page and the pager to show under the table
 * (nothing while the list fits on the smallest page). The page size is remembered per `list`.
 */
export function usePaged<T>(rows: readonly T[] | null | undefined, list: string): { page: T[]; pager: ReactNode } {
  const [limit, setLimit] = usePageSize(list);
  const [offset, setOffset] = useKeptOffset(list, limit);
  const all = rows ?? [];
  // A shorter list (after a search or a delete) starts again on a page that exists.
  const start = offset < all.length ? offset : Math.max(0, Math.floor((all.length - 1) / limit) * limit);
  return {
    page: all.slice(start, start + limit),
    pager: <Pager offset={start} limit={limit} total={all.length} onOffset={setOffset} onLimit={setLimit} />,
  };
}

/** `usePaged` as a wrapper, for tables inside conditions: `<Paged rows={x} list="k">{(page) => <table>…</table>}</Paged>`. */
export function Paged<T>({ rows, list, children }: { rows: readonly T[]; list: string; children: (page: T[]) => ReactNode }) {
  const { page, pager } = usePaged(rows, list);
  return (
    <>
      {children(page)}
      {pager}
    </>
  );
}

export interface Column {
  key: string;
  label?: string;
  render?: (row: Obj) => ReactNode;
}

/** A list of objects as a table, with a search box and pages once it is long. */
export function DataTable({ rows, columns, pageKey = "table", searchable, onPage }: { rows: Obj[]; columns?: Column[]; pageKey?: string; searchable?: boolean; onPage?: (rows: Obj[]) => void }) {
  const [q, setQ] = useKeptText(pageKey);
  const [limit, setLimit] = usePageSize(pageKey);
  const [wanted, setOffset] = useKeptOffset(pageKey, limit);
  const cols: Column[] = columns ?? columnsOf(rows).map((key) => ({ key }));
  const shown = filterRows(rows, q);
  const search = searchable ?? rows.length > PAGE_SIZES[0];
  // A page the list no longer has: its last one.
  const offset = wanted < shown.length ? wanted : Math.max(0, Math.floor((shown.length - 1) / limit) * limit);
  const page = shown.slice(offset, offset + limit);
  // The rows on screen, for columns that ask the server about them.
  useEffect(() => {
    onPage?.(page);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, q, offset, limit]);
  return (
    <div className="data-table">
      {search && (
        <input
          type="search"
          className="table-search"
          placeholder={t("Search")}
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setOffset(0);
          }}
        />
      )}
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              {cols.map((c) => (
                <th key={c.key}>{c.label ?? labelFor(c.key)}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {page.map((r, i) => (
              <tr key={offset + i}>
                {cols.map((c) => (
                  <td key={c.key}>{c.render ? c.render(r) : <Cell k={c.key} v={r[c.key]} />}</td>
                ))}
              </tr>
            ))}
            {page.length === 0 && (
              <tr>
                <td colSpan={cols.length} className="muted">
                  {t("Nothing matches the search.")}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <Pager offset={offset} limit={limit} total={shown.length} onOffset={setOffset} onLimit={setLimit} />
    </div>
  );
}

function Cell({ k, v }: { k: string; v: unknown }) {
  if (isObj(v) || isRows(v)) {
    return (
      <details className="cell-details">
        <summary>{isRows(v) ? tn(v.length, "{n} item", "{n} items") : tn(Object.keys(v).length, "{n} field", "{n} fields")}</summary>
        <Readable value={v} name={k} />
      </details>
    );
  }
  return <Scalar k={k} v={v} quiet="touch" />;
}

/** The switch between the readable view and the raw JSON. */
export function JsonSwitch({ json, onChange }: { json: boolean; onChange: (json: boolean) => void }) {
  return (
    <button type="button" className="small" aria-pressed={json} onClick={() => onChange(!json)}>
      {json ? <Table2 aria-hidden="true" /> : <Braces aria-hidden="true" />}
      {json ? t("View as table") : t("View as JSON")}
    </button>
  );
}

/** A readable view with a "View as JSON" switch (and Copy in the JSON view). */
export function JsonToggle({ value, children, name, pageKey }: { value: unknown; children?: ReactNode; name?: string; pageKey?: string }) {
  const [json, setJson] = useState(false);
  const text = JSON.stringify(value, null, 2);
  return (
    <div className="json-toggle">
      <div className="row json-toggle-bar">
        <JsonSwitch json={json} onChange={setJson} />
        {json && <CopyButton text={text} label={t("Copy JSON")} />}
      </div>
      {json ? <pre>{text}</pre> : (children ?? <Readable value={value} name={name} pageKey={pageKey} />)}
    </div>
  );
}

// ---- device inventory ----

interface SectionRow {
  data?: unknown;
  observed_at?: string;
}

/** Sections in the order they are shown; others follow in alphabetical order. */
const SECTION_ORDER = ["hardware", "virtualization", "os", "image", "network", "apps", "games", "containers", "security", "users", "local_accounts", "directory_accounts", "mdm"];

function sectionTitle(name: string): string {
  const titles: Record<string, string> = {
    hardware: t("Hardware"),
    virtualization: t("Virtual machine"),
    os: t("Operating system"),
    network: t("Network"),
    apps: t("Software"),
    games: t("Games"),
    security: t("Security"),
    users: t("Users"),
    local_accounts: t("Local accounts"),
    directory_accounts: t("Directory accounts"),
    mdm: t("Management agent"),
    security_tools: t("Security tools"),
    containers: t("Containers"),
    image: t("Device image"),
    services: t("Windows services"),
    systemd_units: t("Linux services"),
    agent_protection: t("MyDM agent protection"),
    driver_store: t("Driver packages"),
  };
  return titles[name] ?? nice(name);
}

/** Share of a disk in use, as a percentage, or null when the agent didn't send both sizes. */
export function usedPercent(d: Obj): number | null {
  const total = d.total_bytes;
  const free = d.free_bytes;
  if (typeof total !== "number" || typeof free !== "number" || total <= 0) return null;
  return Math.round(((total - free) / total) * 100);
}

function Usage({ d }: { d: Obj }) {
  const p = usedPercent(d);
  if (p === null) return <span className="muted">—</span>;
  return (
    <span className="usage" title={t("{p}% used", { p })}>
      <span className="usage-bar">
        <span className={p >= 90 ? "usage-fill bad" : p >= 75 ? "usage-fill warn" : "usage-fill"} style={{ width: `${p}%` }} />
      </span>
      {t("{p}% used", { p })}
    </span>
  );
}

function Hardware({ data }: { data: Obj }) {
  const disks = isRows(data.disks) ? data.disks : null;
  return (
    <>
      <KeyValues value={data} skip={disks ? ["disks"] : []} />
      {disks && (
        <>
          <h4>{t("Disks")}</h4>
          <DataTable
            rows={disks}
            pageKey="inventoryDisks"
            columns={[
              { key: "mount", render: (d) => <span className="mono">{String(d.mount ?? "—")}</span> },
              { key: "fs" },
              { key: "total_bytes" },
              { key: "free_bytes" },
              { key: "used", label: t("Used"), render: (d) => <Usage d={d} /> },
              { key: "removable" },
              ...columnsOf(disks)
                .filter((k) => !["mount", "fs", "total_bytes", "free_bytes", "removable"].includes(k))
                .map((key) => ({ key })),
            ]}
          />
        </>
      )}
    </>
  );
}

function Network({ data }: { data: Obj }) {
  const ifs = isRows(data.interfaces) ? data.interfaces : null;
  return (
    <>
      {Object.keys(data).some((k) => k !== "interfaces") && <KeyValues value={data} skip={["interfaces"]} />}
      {ifs ? (
        <DataTable
          rows={ifs}
          pageKey="inventoryInterfaces"
          columns={[{ key: "name" }, { key: "mac" }, { key: "addresses" }, ...columnsOf(ifs).filter((k) => !["name", "mac", "addresses"].includes(k)).map((key) => ({ key }))]}
        />
      ) : (
        Array.isArray(data.interfaces) && <span className="muted">{t("No network interfaces reported.")}</span>
      )}
    </>
  );
}

/** Whom a Windows app is installed for (contract §70); nothing said means everyone or not reported. */
function scopeLabel(scope: unknown): string {
  if (scope === "user") return t("Only the person who installed it");
  if (scope === "system") return t("Only the system account: nobody can open it");
  return "";
}

function Software({ data }: { data: unknown }) {
  return isRows(data) ? <SoftwareTable data={data} /> : <Readable value={data} name="apps" />;
}

const softwareRef = (a: Obj) => ({ platform: keyPlatform(String(a.app_key ?? "")), app_key: String(a.app_key ?? ""), name: String(a.name ?? a.app_key ?? "") });

function SoftwareTable({ data }: { data: Obj[] }) {
  const [page, setPage] = useState<Obj[]>([]);
  const [links, reloadLinks] = useAppLinks();
  const tracking = useTracking(page.filter((a) => a.app_key).map(softwareRef), links, reloadLinks);
  const [linking, setLinking] = useState<ReturnType<typeof softwareRef> | null>(null);
  const extra = columnsOf(data).filter((k) => !["name", "version", "publisher", "source", "app_key", "origin", "icon", "scope"].includes(k));
  return (
    <>
      <p className="hint">{tn(data.length, "{n} app installed.", "{n} apps installed.")}</p>
      <Msg msg={tracking.msg} />
      <DataTable
        rows={data}
        pageKey="inventoryApps"
        searchable
        onPage={setPage}
        columns={[
          {
            key: "name",
            render: (a) => (
              <>
                <span className="device-cell">
                  <InstalledIcon platform={keyPlatform(String(a.app_key ?? ""))} name={String(a.name ?? "")} icon={typeof a.icon === "string" ? a.icon : null} />
                  <strong>{String(a.name ?? a.app_key ?? "—")}</strong>
                </span>
                <div className="muted small-text">
                  {typeof a.publisher === "string" && a.publisher ? `${a.publisher} · ` : ""}
                  <span className="mono">{String(a.app_key ?? "")}</span>
                </div>
              </>
            ),
          },
          { key: "version" },
          { key: "source" },
          // Older agents don't report it: no empty column then.
          ...(data.some((a) => a.origin) ? [{ key: "origin", label: t("Installed by"), render: (a: Obj) => originCell(a.origin) }] : []),
          // Only apps that aren't there for everyone say so.
          ...(data.some((a) => a.scope) ? [{ key: "scope", label: t("Installed for"), render: (a: Obj) => scopeLabel(a.scope) }] : []),
          ...extra.map((key) => ({ key })),
          {
            key: "actions",
            label: links ? t("In the catalog") : "",
            render: (a: Obj) => (
              <div className="app-actions">
                {links && !!a.app_key && (
                  <TrackedAs
                    app={softwareRef(a)}
                    tracking={tracking}
                    onLink={() => setLinking(softwareRef(a))}
                    approved={(l) => l.newest_approved && <div className="small-text">{t("Approved version: {version}", { version: l.newest_approved })}</div>}
                  />
                )}
                <RemoveAppButton app={{ ...softwareRef(a), name: String(a.name ?? ""), source: typeof a.source === "string" ? a.source : null }} />
              </div>
            ),
          },
        ]}
      />
      {linking && (
        <LinkDialog
          app={linking}
          onClose={() => setLinking(null)}
          onDone={() => {
            setLinking(null);
            tracking.reload();
          }}
        />
      )}
    </>
  );
}

/** How a container engine runs (inventory `containers.engines[].mode`). */
function engineModeLabel(mode: unknown): string {
  const m: Record<string, string> = {
    service: t("System engine"),
    user: t("User engine (rootless)"),
    docker_desktop: "Docker Desktop", // i18n-ignore
    podman_machine: t("Podman machine"),
    rancher_desktop: "Rancher Desktop", // i18n-ignore
    kubernetes: t("Part of a Kubernetes cluster"),
  };
  return typeof mode === "string" ? (m[mode] ?? nice(mode)) : "—";
}

/** The virtual machine an engine runs in. */
function engineVmLabel(vm: unknown): string {
  const m: Record<string, string> = { wsl: "WSL 2", hyperv: "Hyper-V", qemu: "QEMU", applehv: "Apple Hypervisor", libkrun: "libkrun" }; // i18n-ignore
  return typeof vm === "string" ? (m[vm] ?? vm) : "—";
}

const ENGINE_KINDS: Record<string, string> = {
  docker: "Docker", // i18n-ignore
  podman: "Podman", // i18n-ignore
  containerd: "containerd", // i18n-ignore
  crio: "CRI-O", // i18n-ignore
  lxc: "LXC", // i18n-ignore
  lxd: "LXD", // i18n-ignore
  incus: "Incus", // i18n-ignore
  nspawn: "systemd-nspawn", // i18n-ignore
  apptainer: "Apptainer", // i18n-ignore
  singularity: "SingularityCE", // i18n-ignore
};

const DISTRIBUTIONS: Record<string, string> = {
  k3s: "K3s", // i18n-ignore
  rke2: "RKE2", // i18n-ignore
  microk8s: "MicroK8s", // i18n-ignore
  k0s: "k0s", // i18n-ignore
  microshift: "MicroShift", // i18n-ignore
  kubeadm: "Kubernetes (kubeadm)", // i18n-ignore
  canonical_k8s: "Canonical Kubernetes", // i18n-ignore
  eks: "Amazon EKS", // i18n-ignore
  kind: "kind", // i18n-ignore
  k3d: "k3d", // i18n-ignore
  minikube: "minikube", // i18n-ignore
  rancher_desktop: "Rancher Desktop", // i18n-ignore
  docker_desktop: "Docker Desktop", // i18n-ignore
  kubernetes: "Kubernetes", // i18n-ignore
};

/** A short name for a cluster: "K3s", "kind · dev", "minikube · alice". */
export function clusterName(c: Obj): string {
  const kind = DISTRIBUTIONS[String(c.distribution)] ?? String(c.distribution ?? "—");
  const name = typeof c.name === "string" && c.name !== c.distribution ? c.name : c.user;
  return typeof name === "string" ? `${kind} · ${name}` : kind;
}

/** A short name for an engine: "Podman · podman-machine-default", "Docker · alice", "containerd · K3s". */
export function engineName(e: Obj, clusters?: Map<string, string>): string {
  const kind = ENGINE_KINDS[String(e.kind)] ?? String(e.kind ?? "—");
  if (typeof e.cluster === "string") return `${kind} · ${clusters?.get(e.cluster) ?? e.cluster}`;
  if (e.mode === "rancher_desktop") return `${kind} · Rancher Desktop`; // i18n-ignore
  if (typeof e.machine === "string") return `${kind} · ${e.machine}`;
  if (typeof e.user === "string") return `${kind} · ${e.user}`;
  return kind;
}

/** Ports or tags, one per line. */
function Lines({ list }: { list: unknown }) {
  if (!Array.isArray(list) || list.length === 0) return <span className="muted">—</span>;
  return (
    <span className="mono">
      {list.map((p, i) => (
        <div key={i}>{String(p)}</div>
      ))}
    </span>
  );
}

/** Whether an engine or cluster runs, and whether its lists are only the last ones it gave. */
function runState(e: Obj) {
  if (e.running === false) return <Status value="stopped" label={t("Not running")} />;
  if (e.answered === false) return <Status value="pending" label={t("Not answering, last known lists")} />;
  return e.running === true ? <Status value="running" label={t("Running")} /> : <span className="muted">—</span>;
}

/** The state of a container, node, workload, pod or Helm release. */
function stateCell(r: Obj) {
  const v = r.state ?? r.status;
  return (
    <>
      <Status value={typeof v === "string" ? v : null} />
      {typeof r.reason === "string" && <div className="muted">{r.reason}</div>}
    </>
  );
}

/** "Control plane" or "Worker" of this device in a cluster. */
function roleLabel(role: unknown): string {
  return role === "server" ? t("Control plane") : role === "worker" ? t("Worker") : typeof role === "string" ? nice(role) : "—";
}

/** The Kubernetes part of the `containers` section: clusters, nodes, Helm apps, workloads and pods. */
function Kubernetes({ data, names }: { data: Obj; names: Map<string, string> }) {
  const list = (k: string) => (Array.isArray(data[k]) ? (data[k] as unknown[]).filter(isObj) : []);
  const clusters = list("clusters");
  const nodes = list("nodes");
  const apps = list("apps");
  const workloads = list("workloads");
  const pods = list("pods");
  if (clusters.length === 0) return null;
  // With one cluster its name on every row says nothing.
  const cluster: Column[] = clusters.length > 1 ? [{ key: "cluster", label: t("Cluster"), render: (r) => names.get(String(r.cluster)) ?? String(r.cluster ?? "—") }] : [];
  const name: Column = { key: "name", render: (r) => <strong>{String(r.name ?? "—")}</strong> };
  const namespace: Column = { key: "namespace", label: t("Namespace") };
  const state: Column = { key: "state", label: t("State"), render: stateCell };
  const images: Column = { key: "images", label: t("Images"), render: (r) => <Lines list={r.images} /> };
  const unasked = clusters.some((c) => c.answered === undefined);
  return (
    <>
      <h4>{t("Kubernetes clusters")}</h4>
      <DataTable
        rows={clusters}
        pageKey="inventoryClusters"
        columns={[
          { key: "key", label: t("Cluster"), render: (c) => <strong>{clusterName(c)}</strong> },
          { key: "version" },
          { key: "role", label: t("This device"), render: (c) => roleLabel(c.role) },
          { key: "running", label: t("State"), render: runState },
          { key: "user", label: t("Account") },
        ]}
      />
      {unasked && <p className="hint">{t("Worker nodes and clusters that run inside containers or a virtual machine are listed without their workloads: enroll the control plane node to see those.")}</p>}
      {nodes.length > 0 && (
        <>
          <h4>{t("Nodes")}</h4>
          <DataTable
            rows={nodes}
            pageKey="inventoryNodes"
            columns={[
              name,
              ...cluster,
              { key: "roles", label: t("Roles"), render: (n) => (Array.isArray(n.roles) && n.roles.length ? n.roles.join(", ") : "—") },
              state,
              { key: "version" },
              { key: "runtime", label: t("Container runtime"), render: (n) => String(n.runtime ?? "—").replace("://", " ") },
              { key: "os", label: t("Operating system") },
              { key: "addresses", label: t("Addresses"), render: (n) => <Lines list={n.addresses} /> },
            ]}
          />
        </>
      )}
      {apps.length > 0 && (
        <>
          <h4>{t("Kubernetes apps (Helm)")}</h4>
          <DataTable
            rows={apps}
            pageKey="inventoryHelmApps"
            searchable
            columns={[name, ...cluster, namespace, { key: "chart", label: t("Helm chart") }, { key: "version", label: t("Chart version") }, { key: "status", label: t("State"), render: stateCell }]}
          />
        </>
      )}
      {workloads.length > 0 && (
        <>
          <h4>{t("Workloads")}</h4>
          <DataTable
            rows={workloads}
            pageKey="inventoryWorkloads"
            searchable
            columns={[
              name,
              { key: "kind", label: t("Kind") },
              ...cluster,
              namespace,
              state,
              { key: "ready", label: t("Ready"), render: (w) => (typeof w.desired === "number" ? `${Number(w.ready ?? 0)} / ${w.desired}` : "—") },
              images,
              { key: "ports", label: t("Ports"), render: (w) => <Lines list={w.ports} /> },
              { key: "created", label: t("Created"), render: (w) => scalarText("created_at", w.created) },
            ]}
          />
        </>
      )}
      {pods.length > 0 && (
        <>
          <h4>{t("Pods")}</h4>
          <DataTable
            rows={pods}
            pageKey="inventoryPods"
            searchable
            columns={[name, ...cluster, namespace, state, { key: "node", label: t("Node") }, { key: "workload", label: t("Workload") }, images]}
          />
        </>
      )}
    </>
  );
}

/**
 * The `containers` section (container engines and Kubernetes on Windows and Linux): clusters and
 * what runs on them, engines, then containers and images in tables. Devices whose agent is older
 * than the section don't have it at all, and older agents leave the clusters out.
 */
export function Containers({ data }: { data: unknown }) {
  if (!isObj(data)) return <Readable value={data} name="containers" />;
  const engines = Array.isArray(data.engines) ? data.engines.filter(isObj) : [];
  const containers = Array.isArray(data.containers) ? data.containers.filter(isObj) : [];
  const images = Array.isArray(data.images) ? data.images.filter(isObj) : [];
  const clusters = Array.isArray(data.clusters) ? data.clusters.filter(isObj) : [];
  if (engines.length === 0 && clusters.length === 0) return <span className="muted">{t("No container engine or Kubernetes cluster found on this device.")}</span>;
  const clusterNames = new Map(clusters.map((c) => [String(c.key), clusterName(c)]));
  const nameOf = new Map(engines.map((e) => [String(e.key), engineName(e, clusterNames)]));
  const engineCell = (r: Obj) => nameOf.get(String(r.engine)) ?? String(r.engine ?? "—");
  const running = containers.filter((c) => c.state === "running").length;
  return (
    <>
      <p className="hint">
        {clusters.length > 0 && <>{tn(clusters.length, "{n} cluster", "{n} clusters")} · </>}
        {tn(engines.length, "{n} engine", "{n} engines")} · {tn(containers.length, "{n} container", "{n} containers")} · {tn(running, "{n} running", "{n} running")} · {tn(images.length, "{n} image", "{n} images")}
      </p>
      {data.truncated === true && <p className="hint">{t("This device holds more than fits in a report: some lists are cut short.")}</p>}
      <Kubernetes data={data} names={clusterNames} />
      {engines.length > 0 && (
        <>
          <h4>{t("Engines")}</h4>
          <DataTable
            rows={engines}
            pageKey="inventoryEngines"
            columns={[
              { key: "key", label: t("Engine"), render: (e) => <strong>{engineName(e, clusterNames)}</strong> },
              { key: "version" },
              { key: "mode", label: t("Runs as"), render: (e) => engineModeLabel(e.mode) },
              { key: "rootless", label: t("Rootless") },
              { key: "vm", label: t("Virtual machine"), render: (e) => engineVmLabel(e.vm) },
              { key: "running", label: t("State"), render: runState },
              { key: "os", label: t("Operating system") },
              { key: "storage_driver", label: t("Storage driver") },
              ...(engines.some((e) => Array.isArray(e.oci_runtimes)) ? [{ key: "oci_runtimes", label: t("OCI runtimes"), render: (e: Obj) => <Lines list={e.oci_runtimes} /> }] : []),
              { key: "cpus", label: t("Processors") },
              { key: "memory_bytes" },
            ]}
          />
        </>
      )}
      <h4>{t("Containers")}</h4>
      {containers.length === 0 ? (
        <span className="muted">{t("No containers.")}</span>
      ) : (
        <DataTable
          rows={containers}
          pageKey="inventoryContainers"
          searchable
          columns={[
            {
              key: "name",
              render: (c) => (
                <>
                  <strong>{String(c.name ?? "—")}</strong>
                  {c.kind === "virtual_machine" && <div className="muted">{t("Virtual machine")}</div>}
                </>
              ),
            },
            { key: "image", label: t("Image"), render: (c) => <span className="mono">{String(c.image ?? "—")}</span> },
            { key: "state", label: t("State"), render: stateCell },
            { key: "ports", label: t("Ports"), render: (c) => <Lines list={c.ports} /> },
            { key: "created", label: t("Created"), render: (c) => scalarText("created_at", c.created) },
            { key: "project", label: t("Project or pod"), render: (c) => (c.namespace && c.pod ? `${String(c.namespace)}/${String(c.pod)}` : String(c.project ?? c.pod ?? "—")) },
            { key: "engine", label: t("Engine"), render: engineCell },
            { key: "id", label: t("ID") },
          ]}
        />
      )}
      <h4>{t("Images")}</h4>
      {images.length === 0 ? (
        <span className="muted">{t("No images.")}</span>
      ) : (
        <DataTable
          rows={images}
          pageKey="inventoryImages"
          searchable
          columns={[
            { key: "tags", label: t("Tags"), render: (i) => (Array.isArray(i.tags) && i.tags.length ? <Lines list={i.tags} /> : <span className="muted">{t("Untagged")}</span>) },
            { key: "size_bytes", label: t("Size") },
            { key: "created", label: t("Created"), render: (i) => scalarText("created_at", i.created) },
            { key: "engine", label: t("Engine"), render: engineCell },
            { key: "id", label: t("ID") },
          ]}
        />
      )}
    </>
  );
}

/** How far a device clock is from the server's signed time, in words ("2 h 5 min fast"). */
export function skewText(seconds: number): string {
  const s = Math.abs(Math.round(seconds));
  if (s < 2) return t("in step with the server");
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const fmt = {
    d: (n: number) => t("{n} d", { n }),
    h: (n: number) => t("{n} h", { n }),
    min: (n: number) => t("{n} min", { n }),
    s: (n: number) => t("{n} s", { n }),
  };
  const units: [number, keyof typeof fmt][] = d > 0 ? [[d, "d"], [h, "h"]] : h > 0 ? [[h, "h"], [m, "min"]] : m > 0 ? [[m, "min"], [s % 60, "s"]] : [[s, "s"]];
  const amount = units
    .filter(([n], i) => i === 0 || n > 0)
    .map(([n, u]) => fmt[u](n))
    .join(" ");
  return seconds > 0 ? t("{amount} fast", { amount }) : t("{amount} slow", { amount });
}

function timeSourceLabel(v: unknown): string {
  const labels: Record<string, string> = {
    ntp: t("NTP"),
    windows_time: t("Windows Time service"),
    network: t("Network time"),
    none: t("None"),
  };
  return typeof v === "string" ? labels[v] ?? v : "—";
}

function reasonLabel(v: unknown): string {
  return v === "impossible" ? t("The clock was impossibly far off") : v === "skew" ? t("No time source and too far off") : String(v ?? "—");
}

/** The os section, with the device clock (os.clock, docs/contracts/v1.md §33) shown on its own. */
/** The `virtualization` section: where the device runs, the host's guest tools and the serial
 * console. Physical PCs show one line. */
function Virtualization({ data }: { data: Obj }) {
  const tools = Array.isArray(data.guest_tools) ? data.guest_tools.filter(isObj) : null;
  const ports = Array.isArray(data.serial_ports) ? data.serial_ports.map(String) : null;
  const vm = data.kind === "vm";
  return (
    <dl className="kv">
      <dt>{t("Runs on")}</dt>
      <dd>
        {machineLabel(data.kind, data.platform)}
        {typeof data.product === "string" && data.product && <span className="muted"> · {data.product}</span>}
      </dd>
      {vm && tools && (
        <>
          <dt>{t("Guest tools")}</dt>
          <dd>
            {tools.length === 0
              ? t("None found")
              : tools.map((x, i) => (
                  <div key={i}>
                    {String(x.name ?? "")}{" "}
                    {typeof x.running === "boolean" && <Status value={x.running ? "compliant" : "pending"} label={x.running ? t("Running") : t("Not running")} />}
                  </div>
                ))}
          </dd>
        </>
      )}
      {vm && data.platform === "kvm" && typeof data.agent_channel === "boolean" && (
        <>
          <dt>{t("Guest agent channel")}</dt>
          <dd>{data.agent_channel ? t("Turned on at the host") : t("Turned off at the host: in Proxmox VE turn on Options, QEMU Guest Agent, then shut the machine down and start it again")}</dd>
        </>
      )}
      {vm && ports && (
        <>
          <dt>{t("Serial ports")}</dt>
          <dd>{ports.length === 0 ? t("None") : <span className="mono">{ports.join(", ")}</span>}</dd>
        </>
      )}
      {typeof data.serial_console === "boolean" && (
        <>
          <dt>{t("Serial console")}</dt>
          <dd>{data.serial_console ? t("On") : t("Off")}</dd>
        </>
      )}
    </dl>
  );
}

function OperatingSystem({ data }: { data: Obj }) {
  const clock = isObj(data.clock) ? data.clock : null;
  const skew = clock && typeof clock.skew_seconds === "number" ? clock.skew_seconds : null;
  const fix = clock && isObj(clock.last_correction) ? clock.last_correction : null;
  return (
    <>
      <KeyValues value={data} skip={clock ? ["clock"] : []} />
      {clock && (
        <>
          <h4>{t("Clock")}</h4>
          <dl className="kv">
            <dt>{t("Difference from the server")}</dt>
            <dd>{skew === null ? "—" : <Status value={Math.abs(skew) > 300 ? "pending" : "compliant"} label={skewText(skew)} />}</dd>
            <dt>{t("Time source")}</dt>
            <dd>{timeSourceLabel(clock.time_source)}</dd>
            <dt>{t("Synchronized")}</dt>
            <dd>{clock.synced === true ? t("Yes") : clock.synced === false ? t("No") : "—"}</dd>
            {fix && (
              <>
                <dt>{t("Last set by MyDM")}</dt>
                <dd>
                  {t("{at}: from {from} to {to}", { at: fmtDateTime(fix.at as string), from: fmtDateTime(fix.from as string), to: fmtDateTime(fix.to as string) })}
                  <br />
                  <span className="muted">{reasonLabel(fix.reason)}</span>
                </dd>
              </>
            )}
          </dl>
        </>
      )}
    </>
  );
}

/** Who made or resolves an account of the `directory_accounts` section (contract §39.4). */
export function accountSourceLabel(source: unknown): string {
  const m: Record<string, string> = {
    local: t("Local"),
    mydm: t("MyDM sign-in"),
    himmelblau: t("Himmelblau (Entra ID)"),
    authd: t("authd"),
    sssd_idp: t("SSSD (identity provider)"),
  };
  return typeof source === "string" ? (m[source] ?? source) : "—";
}

/** Accounts per source, most first, for the section's summary line. */
export function accountsBySource(accounts: Obj[]): { source: string; count: number }[] {
  const n = new Map<string, number>();
  for (const a of accounts) {
    const s = typeof a.source === "string" ? a.source : "";
    n.set(s, (n.get(s) ?? 0) + 1);
  }
  return [...n.entries()].map(([source, count]) => ({ source, count })).sort((a, b) => b.count - a.count || a.source.localeCompare(b.source));
}

/** Linux directory sign-in (`directory_accounts`): the client, then people's accounts with where they come from. */
function DirectoryAccounts({ data }: { data: Obj }) {
  const accounts = isRows(data.accounts) ? data.accounts : null;
  return (
    <>
      <dl className="kv">
        <dt>{t("Directory client")}</dt>
        <dd>{data.provider ? accountSourceLabel(data.provider) : <span className="muted">{t("None configured")}</span>}</dd>
        {data.version !== undefined && (
          <>
            <dt>{t("Version")}</dt>
            <dd className="mono">{String(data.version)}</dd>
          </>
        )}
        {typeof data.running === "boolean" && (
          <>
            <dt>{t("Service")}</dt>
            <dd>
              <Status value={data.running ? "active" : "failed"} label={data.running ? t("Running") : t("Not running")} />
            </dd>
          </>
        )}
      </dl>
      {accounts && accounts.length > 0 ? (
        <>
          <p className="hint">
            {accountsBySource(accounts).map((g) => (
              <span key={g.source} className="tag">
                {accountSourceLabel(g.source)}: {g.count}
              </span>
            ))}
          </p>
          <DataTable
            rows={accounts}
            pageKey="inventoryDirectoryAccounts"
            columns={[
              { key: "name", render: (a) => <strong>{String(a.name ?? "—")}</strong> },
              { key: "source", label: t("Source"), render: (a) => <span className="tag">{accountSourceLabel(a.source)}</span> },
              { key: "uid" },
              { key: "home", render: (a) => (a.home ? <span className="mono">{String(a.home)}</span> : <span className="muted">—</span>) },
              ...columnsOf(accounts)
                .filter((k) => !["name", "source", "uid", "home"].includes(k))
                .map((key) => ({ key })),
            ]}
          />
        </>
      ) : (
        <span className="muted">{t("No accounts reported.")}</span>
      )}
    </>
  );
}

const launcherNames: Record<string, string> = { steam: "Steam", epic: "Epic Games", gog: "GOG", xbox: "Xbox", android: "Android" }; // i18n-ignore

/** A launcher's name; one this console doesn't know yet by its id. */
export function launcherLabel(id: unknown): string {
  return typeof id === "string" ? (launcherNames[id] ?? id) : "—";
}

/** The launchers with a name here, for filters. */
export const LAUNCHER_IDS = Object.keys(launcherNames);

/** A size as people read it. */
export function gameSize(bytes: unknown): string {
  if (typeof bytes !== "number" || bytes <= 0) return "—";
  const gb = bytes / 1024 ** 3;
  return gb >= 1 ? `${fmtNumber(Math.round(gb * 10) / 10)} GB` : `${fmtNumber(Math.max(1, Math.round(bytes / 1024 ** 2)))} MB`;
}

/** Games installed through launchers and stores (`games`, docs/design/games-inventory.md). */
function Games({ data }: { data: Obj }) {
  if (data.off === true) return <span className="muted">{t("This device no longer reports games.")}</span>;
  const games = isRows(data.games) ? data.games : [];
  const unread = (isRows(data.launchers) ? data.launchers : []).filter((l) => l.state !== "read");
  return (
    <>
      {unread.map((l) => (
        <p key={String(l.id)} className="bad-text small-text">
          {t("The list of games of {launcher} could not be read.", { launcher: launcherLabel(l.id) })}
        </p>
      ))}
      {data.truncated === true && <p className="muted small-text">{t("More games were found than are listed.")}</p>}
      {games.length ? (
        <DataTable
          rows={games}
          pageKey="inventory.games"
          columns={[
            { key: "name", render: (g) => <strong>{String(g.name ?? "—")}</strong> },
            { key: "launcher", label: t("Launcher"), render: (g) => launcherLabel(g.launcher) },
            { key: "size_bytes", label: t("Size"), render: (g) => gameSize(g.size_bytes) },
            { key: "path", render: (g) => (g.path ? <span className="mono small-text">{String(g.path)}</span> : <span className="muted">—</span>) },
          ]}
        />
      ) : (
        <span className="muted">{t("No games found.")}</span>
      )}
    </>
  );
}

function InventorySection({ name, data }: { name: string; data: unknown }) {
  if (name === "containers") return <Containers data={data} />;
  if (name === "games" && isObj(data)) return <Games data={data} />;
  if (name === "directory_accounts" && isObj(data)) return <DirectoryAccounts data={data} />;
  if (name === "virtualization" && isObj(data)) return <Virtualization data={data} />;
  if (name === "hardware" && isObj(data)) return <Hardware data={data} />;
  if (name === "network" && isObj(data)) return <Network data={data} />;
  if (name === "os" && isObj(data)) return <OperatingSystem data={data} />;
  if (name === "apps") return <Software data={data} />;
  return <Readable value={data} name={name} pageKey={`inventory.${name}`} />;
}

/** Section names in display order, leaving out the ones shown elsewhere on the page. */
export function inventoryOrder(names: string[], skip: string[] = []): string[] {
  const rest = names.filter((n) => !SECTION_ORDER.includes(n)).sort();
  return [...SECTION_ORDER.filter((n) => names.includes(n)), ...rest].filter((n) => !skip.includes(n));
}

/**
 * A device's inventory (`GET /devices/{id}/inventory`) as sections of key-value lists and tables
 * (PLAN.md, Device inventory). `skip` leaves out sections the page shows on its own.
 */
export function Inventory({ sections, json, skip = [] }: { sections: Record<string, unknown>; json: boolean; skip?: string[] }) {
  const names = inventoryOrder(Object.keys(sections), skip);
  if (Object.keys(sections).length === 0) return <Empty icon={Cpu}>{t("No inventory reported yet.")}</Empty>;
  if (json) {
    const all = Object.fromEntries(Object.entries(sections).map(([k, v]) => [k, (v as SectionRow)?.data]));
    const text = JSON.stringify(all, null, 2);
    return (
      <>
        <div className="row json-toggle-bar">
          <CopyButton text={text} label={t("Copy JSON")} />
        </div>
        <pre>{text}</pre>
      </>
    );
  }
  return (
    <div className="inventory">
      {names.map((name) => {
        const row = sections[name] as SectionRow | undefined;
        return (
          <div key={name} className="inventory-section">
            <header className="inventory-head">
              <h3>{sectionTitle(name)}</h3>
              {row?.observed_at && <span className="muted small-text">{t("Reported {when}", { when: fmtDateTime(row.observed_at) })}</span>}
            </header>
            <InventorySection name={name} data={name === "hardware" ? withoutPlaceholders(row?.data) : row?.data} />
          </div>
        );
      })}
    </div>
  );
}
