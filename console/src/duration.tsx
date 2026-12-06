// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Durations: a number with a unit picker (minutes, hours, days, weeks, months, years) for every
// time field, so admins don't convert by hand. The value sent to the API stays in the field's own
// unit (a schema's `x-unit`, or the unit a hand-written form passes), so nothing on the wire
// changes. A month counts as 30 days and a year as 365 days.

import { useState } from "react";
import { t, tn } from "./i18n";

export type TimeUnit = "seconds" | "minutes" | "hours" | "days" | "weeks" | "months" | "years";

const SECONDS: Record<TimeUnit, number> = {
  seconds: 1,
  minutes: 60,
  hours: 3600,
  days: 86400,
  weeks: 7 * 86400,
  months: 30 * 86400,
  years: 365 * 86400,
};

const ORDER: TimeUnit[] = ["seconds", "minutes", "hours", "days", "weeks", "months", "years"];

export function isTimeUnit(u: unknown): u is TimeUnit {
  return typeof u === "string" && u in SECONDS;
}

/** Units offered for a field stored in `base`: the base and larger ones, up to what `max` allows. */
export function unitsFor(base: TimeUnit, max?: number): TimeUnit[] {
  const b = SECONDS[base];
  return ORDER.filter((u) => SECONDS[u] >= b && (max === undefined || SECONDS[u] / b <= max));
}

/** The largest offered unit the stored value is a whole number of (the base for 0 or no value). */
export function bestUnit(value: number | undefined, base: TimeUnit, units: TimeUnit[]): TimeUnit {
  if (!value) return base;
  const b = SECONDS[base];
  for (const u of [...units].reverse()) {
    const ratio = SECONDS[u] / b;
    if (value % ratio === 0) return u;
  }
  return base;
}

/** `amount` of `unit` in the field's stored unit, rounded to a whole number. */
export function toBase(amount: number, unit: TimeUnit, base: TimeUnit): number {
  return Math.round((amount * SECONDS[unit]) / SECONDS[base]);
}

/** A stored value in `unit`, e.g. 3 days -> 3 in days, 10080 minutes -> 1 in weeks. */
export function fromBase(value: number, unit: TimeUnit, base: TimeUnit): number {
  return (value * SECONDS[base]) / SECONDS[unit];
}

/** "2 weeks", "90 minutes", "1 year": the stored value in its best whole unit. */
export function formatDuration(value: number, base: TimeUnit): string {
  const u = bestUnit(value, base, unitsFor(base));
  const n = fromBase(value, u, base);
  return unitCount(n, u);
}

/** "3 days" in the console's language (literal keys so i18n-extract finds them). */
function unitCount(n: number, u: TimeUnit): string {
  switch (u) {
    case "seconds":
      return tn(n, "{n} second", "{n} seconds");
    case "minutes":
      return tn(n, "{n} minute", "{n} minutes");
    case "hours":
      return tn(n, "{n} hour", "{n} hours");
    case "days":
      return tn(n, "{n} day", "{n} days");
    case "weeks":
      return tn(n, "{n} week", "{n} weeks");
    case "months":
      return tn(n, "{n} month", "{n} months");
    case "years":
      return tn(n, "{n} year", "{n} years");
  }
}

/** Unit name for the picker. */
function unitName(u: TimeUnit): string {
  switch (u) {
    case "seconds":
      return t("seconds");
    case "minutes":
      return t("minutes");
    case "hours":
      return t("hours");
    case "days":
      return t("days");
    case "weeks":
      return t("weeks");
    case "months":
      return t("months");
    case "years":
      return t("years");
  }
}

interface Props {
  /** Stored value in `base`, or undefined when not set. */
  value: number | undefined;
  base: TimeUnit;
  min?: number;
  max?: number;
  placeholder?: string;
  onChange: (v: number | undefined) => void;
  "aria-label"?: string;
}

export function DurationInput({ value, base, min, max, placeholder, onChange, ...rest }: Props) {
  const units = unitsFor(base, max);
  const [unit, setUnit] = useState<TimeUnit>(() => bestUnit(value, base, units));
  const shown = value === undefined ? "" : String(+fromBase(value, unit, base).toFixed(3));
  const minIn = min === undefined ? undefined : fromBase(min, unit, base);
  const maxIn = max === undefined ? undefined : fromBase(max, unit, base);
  return (
    <span className="duration">
      <input
        type="number"
        min={minIn}
        max={maxIn}
        step="any"
        placeholder={placeholder}
        value={shown}
        aria-label={rest["aria-label"]}
        onChange={(e) => onChange(e.target.value === "" ? undefined : toBase(Number(e.target.value), unit, base))}
      />
      <select value={unit} onChange={(e) => setUnit(e.target.value as TimeUnit)} aria-label={t("Unit")}>
        {units.map((u) => (
          <option key={u} value={u}>
            {unitName(u)}
          </option>
        ))}
      </select>
    </span>
  );
}
