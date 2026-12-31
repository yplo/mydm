// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What a field can pick from: the lists the server or browser already has, by name. A setting schema
// names one with `x-pick`, a server setting with `kind.pick` (mdm_db::settings::pick_of), and a
// hand-written form passes it to KnownPicker or KnownMultiPicker. When a list can't be read (the role
// may not see it), the field takes typed text as before.
import { useEffect, useMemo, useState } from "react";
import { api, type Device } from "./api";
import { feedPackage } from "./feedPackage";
import { t, tn } from "./i18n";
import { choiceOf, MultiPicker, Picker, type Choice } from "./picker";
import { isSid, sidChoices, sidName } from "./sids";

export type PickSource =
  | "device_group"
  | "device_group_id"
  | "device"
  | "device_user"
  | "time_zone"
  | "windows_time_zone"
  | "android_app"
  | "windows_program"
  | "windows_product"
  | "sync_app"
  | "compliance_profile"
  | "windows_sid";

interface Source {
  load: (q: string) => Promise<Choice[]>;
  /** The server searches: asked again for what is typed. */
  search?: boolean;
  /** Values outside the list are fine too (patterns, apps no device reported yet). */
  other?: boolean;
  /** A value outside the list that is right all the same (an older name of a time zone). */
  valid?: (v: string) => boolean;
  /** What a typed value outside the list must look like, where not any text will do. */
  accepts?: (v: string) => boolean;
  /** What a stored value outside the list is called, if that can be told from the value. */
  named?: (v: string) => string | undefined;
}

interface Named {
  id: string;
  name: string;
}

const devicesText = (n: number) => tn(n, "{n} device", "{n} devices");
const byLabel = (a: Choice, b: Choice) => a.label.localeCompare(b.label);

/** The first choice of each value. */
export function once(choices: Choice[]): Choice[] {
  const seen = new Set<string>();
  return choices.filter((c) => c.value !== "" && !seen.has(c.value) && seen.add(c.value));
}

/** The choices, with one for every stored value outside the list that has a name of its own. */
export function withNamed(choices: Choice[] | null, value: string[], named?: (v: string) => string | undefined): Choice[] | null {
  if (!choices || !named) return choices;
  const more = value.flatMap((v) => {
    const label = choiceOf(choices, v) ? undefined : named(v);
    return label ? [{ value: v, label }] : [];
  });
  return [...choices, ...more];
}

/** "GMT+8" for a zone now, or null when the browser doesn't know the zone. */
export function zoneOffset(zone: string, at = new Date()): string | null {
  try {
    return new Intl.DateTimeFormat("en", { timeZone: zone, timeZoneName: "shortOffset" }).formatToParts(at).find((p) => p.type === "timeZoneName")?.value ?? ""; // i18n-ignore
  } catch {
    return null;
  }
}

let zones: Choice[] | null = null;
/** Every IANA time zone the browser knows, with its offset today. */
export function timeZones(): Choice[] {
  zones ??= once(["UTC", ...Intl.supportedValuesOf("timeZone")].map((z) => ({ value: z, label: z.replace(/_/g, " "), detail: zoneOffset(z) ?? undefined })));
  return zones;
}

/** Windows' own time zone IDs (tzutil /l on Windows 11, December 2026), west to east; not translated. */
export const WINDOWS_TIME_ZONES =
  "Dateline Standard Time|UTC-11|Aleutian Standard Time|Hawaiian Standard Time|Marquesas Standard Time|Alaskan Standard Time|UTC-09|British Columbia Standard Time|Pacific Standard Time (Mexico)|UTC-08|Pacific Standard Time|Alberta Standard Time|US Mountain Standard Time|Mountain Standard Time (Mexico)|Mountain Standard Time|Yukon Standard Time|Manitoba Standard Time|Central America Standard Time|Central Standard Time|Easter Island Standard Time|Central Standard Time (Mexico)|Canada Central Standard Time|SA Pacific Standard Time|Eastern Standard Time (Mexico)|Eastern Standard Time|Haiti Standard Time|Cuba Standard Time|US Eastern Standard Time|Turks And Caicos Standard Time|Atlantic Standard Time|Venezuela Standard Time|Central Brazilian Standard Time|SA Western Standard Time|Pacific SA Standard Time|Newfoundland Standard Time|Tocantins Standard Time|Paraguay Standard Time|E. South America Standard Time|SA Eastern Standard Time|Argentina Standard Time|Montevideo Standard Time|Magallanes Standard Time|Saint Pierre Standard Time|Bahia Standard Time|UTC-02|Greenland Standard Time|Azores Standard Time|Cape Verde Standard Time|UTC|GMT Standard Time|Greenwich Standard Time|Sao Tome Standard Time|Morocco Standard Time|W. Europe Standard Time|Central Europe Standard Time|Romance Standard Time|Central European Standard Time|W. Central Africa Standard Time|Jordan Standard Time|GTB Standard Time|Middle East Standard Time|Egypt Standard Time|E. Europe Standard Time|Syria Standard Time|West Bank Standard Time|South Africa Standard Time|FLE Standard Time|Israel Standard Time|South Sudan Standard Time|Kaliningrad Standard Time|Sudan Standard Time|Libya Standard Time|Namibia Standard Time|Arabic Standard Time|Turkey Standard Time|Arab Standard Time|Belarus Standard Time|Russian Standard Time|E. Africa Standard Time|Iran Standard Time|Arabian Standard Time|Astrakhan Standard Time|Azerbaijan Standard Time|Russia Time Zone 3|Mauritius Standard Time|Saratov Standard Time|Georgian Standard Time|Volgograd Standard Time|Caucasus Standard Time|Afghanistan Standard Time|West Asia Standard Time|Ekaterinburg Standard Time|Pakistan Standard Time|Qyzylorda Standard Time|India Standard Time|Sri Lanka Standard Time|Nepal Standard Time|Central Asia Standard Time|Bangladesh Standard Time|Omsk Standard Time|Myanmar Standard Time|SE Asia Standard Time|Altai Standard Time|W. Mongolia Standard Time|North Asia Standard Time|N. Central Asia Standard Time|Tomsk Standard Time|China Standard Time|North Asia East Standard Time|Singapore Standard Time|W. Australia Standard Time|Taipei Standard Time|Ulaanbaatar Standard Time|Aus Central W. Standard Time|Transbaikal Standard Time|Tokyo Standard Time|North Korea Standard Time|Korea Standard Time|Yakutsk Standard Time|Cen. Australia Standard Time|AUS Central Standard Time|E. Australia Standard Time|AUS Eastern Standard Time|West Pacific Standard Time|Tasmania Standard Time|Vladivostok Standard Time|Lord Howe Standard Time|Bougainville Standard Time|Russia Time Zone 10|Magadan Standard Time|Norfolk Standard Time|Sakhalin Standard Time|Central Pacific Standard Time|Russia Time Zone 11|New Zealand Standard Time|UTC+12|Fiji Standard Time|Chatham Islands Standard Time|UTC+13|Tonga Standard Time|Samoa Standard Time|Line Islands Standard Time".split("|"); // i18n-ignore

export const plain = (values: string[]): Choice[] => once(values.map((v) => ({ value: v, label: v })));

export const deviceChoice = (d: Device): Choice => ({
  value: d.id,
  label: d.hostname || d.serial || d.id,
  detail: [d.serial, d.asset_tag, d.primary_user_name].filter(Boolean).join(" · ") || undefined,
  platform: d.platform,
});

/** Android apps by package: the catalog's, then those phones report. */
export function androidApps(catalog: { platform: string; name: string; identifier: string }[], installed: { app_key: string; name: string; devices: number }[]): Choice[] {
  const on = new Map(installed.map((a) => [a.app_key, a.devices]));
  const choice = (pkg: string, name: string): Choice => ({ value: pkg, label: name || pkg, detail: [pkg, on.has(pkg) ? devicesText(on.get(pkg)!) : t("In the catalog")].join(" · ") });
  return once([...catalog.filter((a) => a.platform === "android").map((a) => choice(feedPackage(a).pkg, a.name)).sort(byLabel), ...installed.map((a) => choice(a.app_key, a.name)).sort(byLabel)]);
}

/** Both answers, or what one gives when the role may not see the other. */
async function either<A, B>(a: Promise<A[]>, b: Promise<B[]>): Promise<[A[], B[]]> {
  const [x, y] = await Promise.allSettled([a, b]);
  if (x.status === "rejected" && y.status === "rejected") throw x.reason;
  return [x.status === "fulfilled" ? x.value : [], y.status === "fulfilled" ? y.value : []];
}

const SOURCES: Record<PickSource, Source> = {
  device_group: { load: async () => (await api.get<Named[]>("/device-groups")).map((g) => ({ value: g.name, label: g.name, same: [g.id] })) },
  device_group_id: { load: async () => (await api.get<Named[]>("/device-groups")).map((g) => ({ value: g.id, label: g.name })) },
  device: {
    search: true,
    load: async (q) => (await api.get<{ items: Device[] }>(`/devices?limit=20&hide_retired=true${q ? `&q=${encodeURIComponent(q)}` : ""}`)).items.map(deviceChoice),
  },
  device_user: {
    search: true,
    other: true,
    load: async (q) =>
      (await api.get<{ items: { username: string; display_name?: string; email?: string | null }[] }>(`/end-users?limit=20&hide_disabled=true${q ? `&q=${encodeURIComponent(q)}` : ""}`)).items.map((u) => ({
        value: u.username,
        label: u.username,
        detail: [u.display_name, u.email].filter((x) => x && x !== u.username).join(" · ") || undefined,
      })),
  },
  time_zone: { load: async () => timeZones(), valid: (v) => zoneOffset(v) !== null },
  windows_time_zone: { load: async () => plain(WINDOWS_TIME_ZONES), other: true },
  android_app: {
    other: true,
    load: async () => androidApps(...(await either(api.get<{ platform: string; name: string; identifier: string }[]>("/apps"), api.get<{ app_key: string; name: string; devices: number }[]>("/installed-apps?platform=android&include_os=true")))),
  },
  windows_program: {
    other: true,
    load: async () =>
      once((await api.get<{ name: string; publisher?: string; devices: number }[]>("/installed-apps?platform=windows")).map((a) => ({ value: a.name, label: a.name, detail: [a.publisher, devicesText(a.devices)].filter(Boolean).join(" · ") }))).sort(byLabel),
  },
  windows_product: { other: true, load: async () => once((await api.get<{ name: string; updates: number }[]>("/os-updates/products")).map((p) => ({ value: p.name, label: p.name, detail: tn(p.updates, "{n} update", "{n} updates") }))).sort(byLabel) },
  sync_app: {
    other: true,
    load: async () =>
      (await api.get<{ items: { id: string; name?: string | null; removed: boolean }[] }>("/user-sync/apps")).items.filter((a) => !a.removed).map((a) => ({ value: a.id, label: a.name || a.id, detail: a.name && a.name !== a.id ? a.id : undefined })),
  },
  compliance_profile: {
    other: true,
    load: async () => once((await api.get<{ profiles: { profile_id: string; platform?: string }[] }>("/compliance/summary")).profiles.map((p) => ({ value: p.profile_id, label: p.profile_id, platform: p.platform }))),
  },
  // Accounts and groups of Windows user rights: stored as SIDs, shown by name.
  windows_sid: { load: async () => sidChoices(), other: true, accepts: isSid, named: sidName },
};

export const isPickSource = (s: unknown): s is PickSource => typeof s === "string" && s in SOURCES;

/** The choices of a source; `failed` when they can't be read. A searching source answers `onSearch`. */
function useChoices(name: PickSource) {
  const source = SOURCES[name];
  const [choices, setChoices] = useState<Choice[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [q, setQ] = useState("");
  const asked = source.search ? q.trim() : "";
  useEffect(() => {
    let live = true;
    const timer = setTimeout(
      () =>
        source.load(asked).then(
          (c) => live && (setChoices(c), setFailed(false)),
          () => live && (setChoices([]), setFailed(true)),
        ),
      asked ? 250 : 0,
    );
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [source, asked]);
  return { choices, failed, onSearch: source.search ? setQ : undefined, other: source.other || failed, valid: source.valid, accepts: source.accepts, named: source.named };
}

interface Props {
  source: PickSource;
  id?: string;
  label?: string;
  placeholder?: string;
  none?: string;
  disabled?: boolean;
}

export function KnownPicker({ source, value, onChange, ...rest }: Props & { value: string; onChange: (v: string, label?: string) => void }) {
  const { valid, failed, choices, accepts: _, named: __, ...known } = useChoices(source);
  const all = useMemo(() => (choices && value && valid?.(value) && !choices.some((c) => c.value === value) ? [{ value, label: value }, ...choices] : choices), [choices, value, valid]);
  return <Picker {...rest} {...known} choices={all} value={value} onChange={onChange} />;
}

export function KnownMultiPicker({ source, value, onChange, ...rest }: Props & { value: string[]; onChange: (v: string[]) => void }) {
  const { valid: _, failed: __, named, choices, ...known } = useChoices(source);
  return <MultiPicker {...rest} {...known} choices={withNamed(choices, value, named)} value={value} onChange={onChange} />;
}

/** An account on one device: those it reports, or any other name (a domain account that never signed in). */
export function DeviceAccountPicker({ deviceId, ...rest }: { deviceId: string; label?: string; placeholder?: string; value: string; onChange: (v: string) => void }) {
  const [choices, setChoices] = useState<Choice[] | null>(null);
  useEffect(() => {
    let live = true;
    api.get<{ accounts: { name: string; full_name?: string; enabled: boolean }[]; directory_accounts: string[] }>(`/devices/${deviceId}/password-resets`).then(
      (d) => live && setChoices(once([...d.accounts.filter((a) => a.enabled).map((a) => ({ value: a.name, label: a.name, detail: [a.full_name, t("Local account")].filter(Boolean).join(" · ") })), ...d.directory_accounts.map((a) => ({ value: a, label: a, detail: t("Directory account") }))])),
      () => live && setChoices([]),
    );
    return () => {
      live = false;
    };
  }, [deviceId]);
  return <Picker {...rest} other choices={choices} />;
}
