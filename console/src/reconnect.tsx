// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** A device whose certificate ended too long ago asks to come back: the notice on its page, where an
 * admin lets it in (docs/design/expired-certificates-and-reconnecting.md). Shows nothing otherwise. */
import { useState } from "react";
import { RotateCcw } from "lucide-react";
import { api } from "./api";
import { fmtDateTime, t } from "./i18n";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Note } from "./ui";

export interface Reconnect {
  state: "none" | "waiting" | "allowed";
  requested_at?: string;
  last_try_at?: string;
  address?: string | null;
  certificate_ended_at?: string;
  allowed_until?: string | null;
  allowed_by?: string | null;
}

/** What the notice says, or null when there is none. A permission that ran out counts as waiting. */
export function reconnectText(r: Reconnect, when: (iso?: string | null) => string): string | null {
  if (r.state === "waiting") {
    return t("This device asks to come back. Its certificate ended on {ended}, too long ago to renew by itself. It last tried on {tried} from {address}.", {
      ended: when(r.certificate_ended_at),
      tried: when(r.last_try_at),
      address: r.address ?? "?",
    });
  }
  if (r.state === "allowed") {
    return t("This device may come back until {until} (allowed by {who}). It gets a new certificate at its next try and stays the same device.", { until: when(r.allowed_until), who: r.allowed_by ?? "?" });
  }
  return null;
}

export function ReconnectNotice({ deviceId, canReconnect }: { deviceId: string; canReconnect: boolean }) {
  const [r, , reload] = useLoad<Reconnect>(`/devices/${deviceId}/reconnect`);
  const [msg, setMsg] = useState<Flash>(null);
  const text = r && reconnectText(r, (iso) => (iso ? fmtDateTime(iso) : "?"));
  const run = async (what: () => Promise<unknown>) => {
    try {
      await what();
      setMsg(null);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  if (!r || !text) return null;
  return (
    <Note tone="info">
      <p>{text}</p>
      {canReconnect && r.state === "waiting" && (
        <>
          <p>{t("Let it in only if you know where the device is. It proves that it still has its old key, not who holds it.")}</p>
          <button onClick={() => run(() => api.post(`/devices/${deviceId}/reconnect`, {}))}>
            <RotateCcw aria-hidden="true" />
            {t("Let it reconnect")}
          </button>
        </>
      )}
      {canReconnect && r.state === "allowed" && <button onClick={() => run(() => api.del(`/devices/${deviceId}/reconnect`))}>{t("Take back")}</button>}
      <Msg msg={msg} />
    </Note>
  );
}
