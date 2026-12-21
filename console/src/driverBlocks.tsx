// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Blocked drivers on the Driver updates page (/api/v1/drivers/blocks): drivers devices don't get,
// whatever is approved. One driver, a kind of driver and/or a maker (graphics drivers that come
// from the maker's own site, say), or every driver, for one device group or for all.

import { useState } from "react";
import { Ban, Trash2 } from "lucide-react";
import { api } from "./api";
import { Empty, Note, Section } from "./ui";
import { t } from "./i18n";

export interface Block {
  id: string;
  device_group_id?: string | null;
  driver_class?: string | null;
  provider?: string | null;
  update_id?: string | null;
  /** That driver's name. */
  title?: string | null;
  reason?: string | null;
  created_by: string;
  created_at: string;
}
/** The driver a block starts from (a row's Block button). */
export interface BlockedDriver {
  update_id: string;
  title: string;
  driver_class?: string | null;
  provider?: string | null;
}
export type Kind = "one" | "some" | "all";

/** Graphics drivers: "Video" in the Microsoft Update Catalog, "Display" in Windows. */
const GRAPHICS = ["display", "video"];

/** What to block first for a driver: for graphics drivers the maker's whole line, because the next
 * release is a new entry that a block of this one wouldn't stop. */
export function firstKind(d: BlockedDriver | null): Kind {
  if (!d) return "some";
  return GRAPHICS.includes((d.driver_class ?? "").toLowerCase()) && d.provider ? "some" : "one";
}

/** The different values, sorted, without regard to case. */
export function choices(values: (string | null | undefined)[]): string[] {
  const seen = new Map<string, string>();
  for (const v of values) if (v && !seen.has(v.toLowerCase())) seen.set(v.toLowerCase(), v);
  return [...seen.values()].sort((a, b) => a.localeCompare(b));
}

/** What a block covers, in words. */
export function blockLabel(b: Pick<Block, "driver_class" | "provider" | "update_id" | "title">): string {
  if (b.update_id) return b.title ?? b.update_id;
  if (b.driver_class && b.provider) return t("{class} drivers from {provider}", { class: b.driver_class, provider: b.provider });
  if (b.driver_class) return t("{class} drivers", { class: b.driver_class });
  if (b.provider) return t("Drivers from {provider}", { provider: b.provider });
  return t("All drivers");
}

export function BlockForm({
  driver,
  drivers,
  groups,
  group: first,
  onAdded,
  onClose,
}: {
  driver: BlockedDriver | null;
  drivers: BlockedDriver[];
  groups: { id: string; name: string }[];
  group: string;
  onAdded: () => void;
  onClose: () => void;
}) {
  const [kind, setKind] = useState<Kind>(firstKind(driver));
  const [cls, setCls] = useState(driver?.driver_class ?? "");
  const [provider, setProvider] = useState(driver?.provider ?? "");
  const [group, setGroup] = useState(first);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const classes = choices(["Display" /* i18n-ignore */, ...drivers.map((d) => d.driver_class)]);
  const providers = choices(drivers.map((d) => d.provider));
  const add = async () => {
    setBusy(true);
    setErr("");
    try {
      await api.post("/drivers/blocks", {
        group_id: group || null,
        reason: reason.trim() || null,
        ...(kind === "one" ? { update_id: driver?.update_id } : kind === "all" ? { all_drivers: true } : { driver_class: cls || null, provider: provider.trim() || null }),
      });
      onAdded();
    } catch (x) {
      setErr((x as Error).message);
      setBusy(false);
    }
  };
  const radio = (k: Kind, label: string) => (
    <label className="check">
      <input type="radio" name="driver-block" checked={kind === k} onChange={() => setKind(k)} /> {label}
    </label>
  );
  return (
    <Section title={t("Block driver updates")} icon={Ban}>
      <p className="hint">
        {t("Blocked drivers are never installed or offered, also when they are approved. Drivers already installed stay, and people can still install a maker's own driver.")}
      </p>
      <div className="row" role="radiogroup" aria-label={t("Block driver updates")}>
        {driver && radio("one", t("Only {driver}", { driver: driver.title }))}
        {radio("some", t("Every driver of a kind or maker, also later versions"))}
        {radio("all", t("All drivers"))}
      </div>
      <div className="form-grid">
        {kind === "some" && (
          <>
            <label>
              <span>{t("Driver class")}</span>
              <select value={cls} onChange={(e) => setCls(e.target.value)}>
                <option value="">{t("Any")}</option>
                {choices([...classes, cls]).map((c) => (
                  <option key={c}>{c}</option>
                ))}
              </select>
            </label>
            <label>
              <span>{t("Provider")}</span>
              <input list="driver-providers" value={provider} maxLength={200} placeholder={t("Any")} onChange={(e) => setProvider(e.target.value)} />
              <datalist id="driver-providers">
                {providers.map((p) => (
                  <option key={p} value={p} />
                ))}
              </datalist>
            </label>
          </>
        )}
        <label>
          <span>{t("Block for")}</span>
          <select value={group} onChange={(e) => setGroup(e.target.value)}>
            <option value="">{t("All groups")}</option>
            {groups.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>{t("Reason (optional)")}</span>
          <input value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} />
        </label>
      </div>
      <Note>{t("Windows Update then installs no drivers by itself on these PCs: Windows can only turn that off for all drivers together. Approve the other drivers here.")}</Note>
      <div className="row">
        <button className="primary" disabled={busy || (kind === "some" && !cls && !provider.trim())} onClick={() => void add()}>
          <Ban size={16} aria-hidden="true" /> {t("Block")}
        </button>
        <button disabled={busy} onClick={onClose}>
          {t("Cancel")}
        </button>
      </div>
      {err && <Note tone="bad">{err}</Note>}
    </Section>
  );
}

export function BlockList({
  blocks,
  groupName,
  busy,
  editable,
  onNew,
  onLift,
}: {
  blocks: Block[];
  groupName: (id?: string | null) => string;
  busy: boolean;
  editable: boolean;
  /** Absent while the form is open. */
  onNew?: () => void;
  onLift: (b: Block, label: string) => void;
}) {
  return (
    <Section
      title={t("Blocked drivers")}
      icon={Ban}
      actions={
        editable &&
        onNew && (
          <button onClick={onNew}>
            <Ban size={16} aria-hidden="true" /> {t("Block drivers")}
          </button>
        )
      }
    >
      {blocks.length === 0 ? (
        <Empty icon={Ban}>{t("No driver is blocked. Block graphics drivers, for example, when PCs use the maker's own.")}</Empty>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Drivers")}</th>
              <th>{t("Blocked for")}</th>
              <th>{t("Reason")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {blocks.map((b) => (
              <tr key={b.id}>
                <td>
                  <strong>{blockLabel(b)}</strong>
                </td>
                <td>{groupName(b.device_group_id)}</td>
                <td>
                  {b.reason || "—"}
                  <div className="hint">{t("{who}, {when}", { who: b.created_by, when: new Date(b.created_at).toLocaleDateString() })}</div>
                </td>
                <td className="actions">
                  {editable && (
                    <button disabled={busy} onClick={() => onLift(b, blockLabel(b))}>
                      <Trash2 size={16} aria-hidden="true" /> {t("Lift block")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}
