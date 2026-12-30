// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A value people need elsewhere (a name, serial number, address, ID, fingerprint, password) with a small
// copy button beside it. Text that stands on its own, such as a command, uses `CopyButton` (copy.tsx).

import { useEffect, useRef, useState, type ReactNode } from "react";
import { Check, Copy, X } from "lucide-react";
import { copyText } from "./copy";
import { t } from "./i18n";

/** Takes the message of the copy before away: only the newest one shows. */
let clearLast: (() => void) | null = null;

/**
 * `children` (or the value itself) with its copy button; without a value only `children`, or a dash.
 *
 * `value` is what gets copied, so a shortened fingerprint still copies whole. `what` names it for the
 * button, screen readers and the confirmation, which never repeat the value: it may be a secret.
 *
 * In lists, `quiet` keeps the page calm: the button shows only while the mouse is over the cell or the
 * keyboard is on it, and not on touch screens, where the item's own page has it. `quiet="touch"` is for
 * lists whose items have no page of their own: touch screens then show it.
 */
export function Copyable({ value, what, quiet, children }: { value?: string | null; what: string; quiet?: boolean | "touch"; children?: ReactNode }) {
  const [state, setState] = useState<"copied" | "failed" | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const [clear] = useState(() => () => {
    clearTimeout(timer.current);
    setState(null);
  });
  useEffect(
    () => () => {
      clearTimeout(timer.current);
      if (clearLast === clear) clearLast = null;
    },
    [clear],
  );
  if (!value) return <>{children ?? "—"}</>;
  const Icon = state === "copied" ? Check : state === "failed" ? X : Copy;
  const label = t("Copy: {what}", { what });
  return (
    <span className={`copyable${quiet ? " quiet" : ""}${quiet === "touch" ? " on-touch" : ""}`}>
      {children ?? value}
      <button
        type="button"
        className={`copy-icon${state ? ` ${state}` : ""}`}
        aria-label={label}
        title={label}
        onClick={async (e) => {
          // The row around it may open something on a click, and a label may move the focus.
          e.stopPropagation();
          e.preventDefault();
          const ok = await copyText(value, e.currentTarget.parentElement ?? document.body);
          clearLast?.();
          clearLast = clear;
          setState(ok ? "copied" : "failed");
          timer.current = setTimeout(clear, ok ? 2000 : 6000);
        }}
      >
        <Icon size={14} aria-hidden="true" />
      </button>
      <span role="status" className={state ? "copy-toast" : "sr-only"}>
        {state === "copied" ? t("Copied: {what}", { what }) : state === "failed" ? t("Not copied. Select the text and copy it yourself.") : ""}
      </span>
    </span>
  );
}
