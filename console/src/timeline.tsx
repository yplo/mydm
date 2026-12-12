// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Device timeline and the past-inventory view (docs/contracts/v1.md §44).
import { useEffect, useState } from "react";
import { History } from "lucide-react";
import { api } from "./api";
import { fmtDateTime, t, tn } from "./i18n";
import { Empty, nice, Section } from "./ui";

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

/** Title and detail lines of one row. */
export function rowText(r: TimelineRow): { title: string; lines: string[] } {
  if (r.title_key === "inventory.changed") {
    const n = Number(r.params.count ?? 0);
    const changes = (r.params.changes as Change[] | undefined) ?? [];
    const lines = changes.map(changeText);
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
  const action = r.title_key.startsWith("audit.") ? r.title_key.slice(6) : r.title_key;
  return { title: nice(action.replace(/\./g, " ")), lines: r.actor ? [t("by {actor}", { actor: r.actor })] : [] };
}

export function DeviceTimeline({ id }: { id: string }) {
  const [kind, setKind] = useState("");
  const [rows, setRows] = useState<TimelineRow[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const load = async (before: string | null) => {
    const q = new URLSearchParams({ limit: "50" });
    if (kind) q.set("kinds", kind);
    if (before) q.set("before", before);
    try {
      const r = await api.get<{ items: TimelineRow[]; next_cursor: string | null }>(`/devices/${id}/timeline?${q}`);
      setRows((old) => (before ? [...old, ...r.items] : r.items));
      setNext(r.next_cursor);
      setErr(null);
    } catch (e) {
      setErr(String(e));
    }
  };
  useEffect(() => {
    void load(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, kind]);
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
      {rows.length === 0 && !err ? (
        <Empty icon={History}>{t("Nothing recorded for this device yet.")}</Empty>
      ) : (
        <table>
          <tbody>
            {rows.map((r, i) => {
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
      {next && (
        <button onClick={() => void load(next)}>{t("Load more")}</button>
      )}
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
