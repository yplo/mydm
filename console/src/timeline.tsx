// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Device timeline and the past-inventory view (docs/contracts/v1.md §44).
import { History } from "lucide-react";
import { fmtDateTime, t, tn } from "./i18n";
import { useServerPage } from "./pages";
import { Empty, nice, Section } from "./ui";
import { useKept } from "./place";

export type TimelineRow = {
  at: string;
  kind: string;
  title_key: string;
  params: Record<string, unknown>;
  actor?: string;
};

type Change = { item: string; change: string; old?: unknown; new?: unknown };

export const TIMELINE_KINDS = ["apps", "hardware", "security", "inventory", "management"] as const;

export function kindLabel(k: string): string {
  switch (k) {
    case "apps":
      return t("Apps");
    case "hardware":
      return t("Hardware");
    case "security":
      return t("Security");
    case "inventory":
      return t("Inventory");
    case "management":
      return t("Management");
    default:
      return nice(k);
  }
}

/** The short value shown for an item: an app's version, a component's model and size, else the value. */
function short(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (typeof v !== "object") return String(v);
  const o = v as Record<string, unknown>;
  if (typeof o.version === "string") return o.version;
  // A replaced device: its name and serial number.
  const ids = [o.hostname, o.serial].filter((x) => typeof x === "string" && x !== "");
  if ("device_id" in o && ids.length > 0) return ids.join(", ");
  const parts = [o.model, typeof o.capacity === "number" ? bytes(o.capacity) : null].filter((p) => p !== null && p !== undefined && p !== "");
  if (parts.length > 0) return parts.join(" ");
  return JSON.stringify(v);
}

/** Bytes as GB or MB, decimal, as makers label memory and disks. */
export function bytes(n: number): string {
  if (n >= 1e9) return `${Math.round(n / 1e8) / 10} GB`; // i18n-ignore
  return `${Math.round(n / 1e5) / 10} MB`; // i18n-ignore
}

/** The name of an item: an app's name when the change carries it, else the item key. */
function itemName(c: Change): string {
  const v = (c.new ?? c.old) as Record<string, unknown> | undefined;
  return v && typeof v === "object" && typeof v.name === "string" ? v.name : c.item;
}

export function changeText(c: Change): string {
  const item = itemName(c);
  if (c.change === "added") return t("{item} added", { item });
  if (c.change === "removed") return t("{item} removed", { item });
  return t("{item}: {old} → {new}", { item, old: short(c.old), new: short(c.new) });
}

/** Asking before updates and restarts (contract §56.4): what was asked about, and the answer. */
function promptText(r: TimelineRow): { title: string; lines: string[] } {
  const p = r.params ?? {};
  const names = (Array.isArray(p.names) ? p.names : []).filter((n): n is string => typeof n === "string");
  if (p.restart === true) names.push(t("Restart"));
  const lines = names.length ? [names.join(", ")] : [];
  if (typeof p.until === "string") lines.push(t("until {when}", { when: fmtDateTime(p.until) }));
  const title =
    r.title_key === "event.install_prompt_shown"
      ? t("Asked the user before updating or restarting")
      : r.title_key === "event.install_prompt_deadline"
        ? t("Went ahead at the deadline")
        : p.answer === "later"
          ? t("Put off by the user")
          : t("Started by the user");
  return { title, lines };
}

type Part = { name: string; text: string };

/** The /64 an IPv6 address is in, as the server compares it; other addresses as they are. */
function network(a: string): string {
  const ip = a.split("/")[0];
  if (!ip.includes(":")) return ip;
  const [head, tail] = ip.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const all = tail === undefined ? left : [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right];
  return `${all.slice(0, 4).map((x) => x.replace(/^0+(?=.)/, "")).join(":")}::/64`;
}

/** The disks or network interfaces of a section, each with what is worth showing of it. */
function parts(item: string, v: unknown): Part[] | null {
  if (!Array.isArray(v)) return null;
  const list = v.filter((x): x is Record<string, unknown> => typeof x === "object" && x !== null);
  if (item === "disks") {
    return list
      .filter((d) => d.fs !== "overlay")
      .map((d) => ({
        name: String(d.mount ?? ""),
        text: [d.fs, typeof d.total_bytes === "number" && d.fs !== "zfs" ? bytes(d.total_bytes) : null].filter(Boolean).join(", "),
      }));
  }
  if (item === "interfaces") {
    return list
      .filter((i) => !/^(veth|cali|rmnet|r_rmnet|v4-rmnet|ccmni)/.test(String(i.name ?? "")))
      .map((i) => {
        const mac = typeof i.mac === "string" && i.mac !== "00:00:00:00:00:00" ? i.mac : "";
        const all = Array.isArray(i.addresses) ? i.addresses.map(String) : [];
        const shown = [...new Set(all.filter((a) => !/^(127\.|169\.254\.|fe[89ab]|::1(\/|$))/i.test(a)).map(network))].sort();
        return { name: String(i.name ?? ""), text: [...shown, mac].filter(Boolean).join(", ") };
      })
      .filter((p) => p.text !== "");
  }
  return null;
}

/** The lines of one change: for the disks and the network interfaces only the ones that differ. */
export function changeLines(c: Change): string[] {
  const old = parts(c.item, c.old);
  const now = parts(c.item, c.new);
  if (c.change !== "changed" || !old || !now) return [changeText(c)];
  const names = [...new Set([...old, ...now].map((p) => p.name))];
  const lines = names.flatMap((name) => {
    const a = old.find((p) => p.name === name);
    const b = now.find((p) => p.name === name);
    if (!a) return [t("{item} added", { item: b?.text ? `${name} (${b.text})` : name })];
    if (!b) return [t("{item} removed", { item: name })];
    return a.text === b.text ? [] : [t("{item}: {old} → {new}", { item: name, old: a.text || "—", new: b.text || "—" })];
  });
  return lines.length > 0 ? lines : [nice(c.item)];
}

/** Title and detail lines of one row. */
export function rowText(r: TimelineRow): { title: string; lines: string[] } {
  if (r.title_key === "inventory.changed") {
    const n = Number(r.params.count ?? 0);
    const changes = (r.params.changes as Change[] | undefined) ?? [];
    const lines = changes.flatMap(changeLines);
    if (n > changes.length) lines.push(t("… and {n} more", { n: n - changes.length }));
    return { title: tn(n, "{section}: {n} change", "{section}: {n} changes", { section: nice(String(r.params.section ?? "")) }), lines };
  }
  if (r.title_key === "event.download_pause_started") {
    const until = typeof r.params?.until === "string" ? fmtDateTime(r.params.until) : "";
    return { title: t("Downloads paused by the user"), lines: until ? [t("until {when}", { when: until })] : [] };
  }
  if (r.title_key === "event.download_pause_ended") {
    return { title: r.params?.who === "expired" ? t("Download pause ended") : t("Downloads resumed by the user"), lines: [] };
  }
  if (r.title_key.startsWith("event.install_prompt_")) return promptText(r);
  const action = r.title_key.startsWith("audit.") ? r.title_key.slice(6) : r.title_key;
  return { title: nice(action.replace(/\./g, " ")), lines: r.actor ? [t("by {actor}", { actor: r.actor })] : [] };
}

export function DeviceTimeline({ id }: { id: string }) {
  const [kind, setKind] = useKept("timeline.kind", "");
  const { rows, err, pager } = useServerPage<TimelineRow>(`/devices/${id}/timeline${kind ? `?kinds=${kind}` : ""}`, "timeline");
  return (
    <Section
      title={t("Timeline")}
      icon={History}
      actions={
        <select aria-label={t("Show")} value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">{t("All")}</option>
          {TIMELINE_KINDS.map((k) => (
            <option key={k} value={k}>
              {kindLabel(k)}
            </option>
          ))}
        </select>
      }
    >
      {err && <p className="error">{err}</p>}
      {rows?.length === 0 && !err ? (
        <Empty icon={History}>{t("Nothing recorded for this device yet.")}</Empty>
      ) : (
        <table>
          <tbody>
            {rows?.map((r, i) => {
              const x = rowText(r);
              return (
                <tr key={`${r.at}-${i}`}>
                  <td className="small-text">{fmtDateTime(r.at)}</td>
                  <td>{kindLabel(r.kind)}</td>
                  <td>
                    <strong>{x.title}</strong>
                    {x.lines.map((l, j) => (
                      <div key={j} className="small-text muted">
                        {l}
                      </div>
                    ))}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {pager}
    </Section>
  );
}

/** `datetime-local` value → the end of that minute in UTC, for `?as_of=`. */
export function asOfParam(local: string): string | null {
  if (!local) return null;
  const d = new Date(local);
  if (Number.isNaN(d.getTime())) return null;
  return new Date(d.getTime() + 59_999).toISOString();
}
