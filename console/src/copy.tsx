// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The console's one copy button. It says "Copied" only when the browser did copy, and also works in
// Safari on a phone and on pages without HTTPS, where browsers have no `navigator.clipboard`.

import { useEffect, useRef, useState } from "react";
import { Check, Copy } from "lucide-react";
import { t } from "./i18n";

/** Copies through a selected text field, the only way without HTTPS. `near` keeps the field inside
 * an open dialog, which would otherwise take the focus back before the copy. */
function copyBySelection(text: string, near: HTMLElement): boolean {
  const back = document.activeElement;
  const field = document.createElement("textarea");
  field.value = text;
  field.readOnly = true; // no keyboard on phones
  field.setAttribute("aria-hidden", "true");
  // 16 px: Safari on iPhone zooms into fields with smaller text.
  field.style.cssText = "position:fixed;top:0;left:0;width:1px;height:1px;padding:0;border:0;opacity:0;font-size:16px";
  near.appendChild(field);
  try {
    field.focus({ preventScroll: true });
    field.setSelectionRange(0, text.length);
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    field.remove();
    if (back instanceof HTMLElement) back.focus({ preventScroll: true });
  }
}

/** Copies text to the clipboard and says whether that worked. Call it straight from a click:
 * Safari refuses it after waiting for anything else, such as an answer from the server. */
export async function copyText(text: string, near: HTMLElement = document.body): Promise<boolean> {
  if (navigator.clipboard) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Refused, for example by a browser policy: try the other way.
    }
  }
  return copyBySelection(text, near);
}

/** Copies `text`, with a short "Copied" confirmation that screen readers say too. */
export function CopyButton({ text, label = t("Copy") }: { text: string; label?: string }) {
  const [state, setState] = useState<"copied" | "failed" | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  return (
    <>
      <button
        type="button"
        className="small"
        onClick={async (e) => {
          const ok = await copyText(text, e.currentTarget.parentElement ?? document.body);
          setState(ok ? "copied" : "failed");
          clearTimeout(timer.current);
          timer.current = setTimeout(() => setState(null), ok ? 2000 : 6000);
        }}
      >
        {state === "copied" ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
        {state === "copied" ? t("Copied") : label}
      </button>
      <span role="status" className={state === "failed" ? "copy-failed" : "sr-only"}>
        {state === "copied" ? t("Copied") : state === "failed" ? t("Not copied. Select the text and copy it yourself.") : ""}
      </span>
    </>
  );
}
