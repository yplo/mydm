// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** "Has it worked here": how a catalog app does on the devices whose policies have it, on the app's
 * page and before it is added to another policy. */
import { ClipboardCheck } from "lucide-react";
import { useLoad } from "./pages";
import { Note, ObjLinks, Section } from "./ui";
import { t, tj, tn } from "./i18n";

export interface AppOutcomes {
  installed: number;
  failed: number;
  waiting: number;
  not_asked: number;
  unsupported: number;
  not_reported: number;
  failures: { detail: string; devices: number; on: { device_id: string; hostname?: string | null }[] }[];
}

/** What an admin should make of it: it failed somewhere, it works, or nobody knows yet. */
export function verdict(o: AppOutcomes): { tone: "bad" | "ok" | "info"; text: string } {
  if (o.failed > 0)
    return o.installed > 0
      ? { tone: "bad", text: tn(o.failed, "It failed on {n} device and is installed on others.", "It failed on {n} devices and is installed on others.") }
      : { tone: "bad", text: tn(o.failed, "It failed on {n} device and is installed on none.", "It failed on {n} devices and is installed on none.") };
  if (o.installed > 0) return { tone: "ok", text: tn(o.installed, "Installed on {n} device by a policy, without failures.", "Installed on {n} devices by a policy, without failures.") };
  return { tone: "info", text: t("No policy has installed this app on a device yet. Try it on one device before you give it to many.") };
}

export function OutcomeDetails({ o }: { o: AppOutcomes }) {
  const v = verdict(o);
  const rest = [
    o.waiting > 0 && tn(o.waiting, "{n} device is waiting to install it", "{n} devices are waiting to install it"),
    o.not_asked > 0 && tn(o.not_asked, "offered on {n} device, where nobody asked for it", "offered on {n} devices, where nobody asked for it"),
    o.unsupported > 0 && tn(o.unsupported, "not for {n} device", "not for {n} devices"),
    o.not_reported > 0 && tn(o.not_reported, "{n} device hasn't reported yet", "{n} devices haven't reported yet"),
  ].filter(Boolean);
  return (
    <>
      <Note tone={v.tone}>{v.text}</Note>
      {o.failures.map((f) => (
        <p key={f.detail}>
          {tj("{devices}: {why}", {
            devices: (
              <strong>
                <ObjLinks kind="device" items={f.on.map((d) => ({ id: d.device_id, name: d.hostname || d.device_id.slice(0, 8) }))} />
                {f.devices > f.on.length && ` ${t("and {n} more", { n: f.devices - f.on.length })}`}
              </strong>
            ),
            why: <span>{f.detail || t("no reason given")}</span>,
          })}
        </p>
      ))}
      {rest.length > 0 && <p className="hint">{rest.join(" · ")}</p>}
    </>
  );
}

export function AppOutcomesSection({ appId }: { appId: string }) {
  const [o, err] = useLoad<AppOutcomes>(`/apps/${appId}/outcomes`);
  if (err || !o) return null;
  return (
    <Section title={t("Has it worked here")} icon={ClipboardCheck} fold={{ id: "app-outcomes", summary: verdict(o).text }}>
      <OutcomeDetails o={o} />
    </Section>
  );
}

/** The same in the dialog that adds the app to a policy. */
export function OutcomesOf({ appId }: { appId: string }) {
  const [o] = useLoad<AppOutcomes>(`/apps/${appId}/outcomes`);
  return o ? <OutcomeDetails o={o} /> : null;
}
