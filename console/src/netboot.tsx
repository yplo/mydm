// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Network boot: machines waiting at the boot menu, running installs, boot profiles and images,
// registered hardware and enrollment codes; and the Reinstall section of a device page
// (PLAN.md, Network boot installs and recovery (PXE)). Everything goes through /api/v1/boot.

import { isPlaceholder } from "./readable";
import {
  useEffect,
  useRef,
  useState,
  type ClipboardEvent,
  type KeyboardEvent,
} from "react";
import {
  Ban,
  Check,
  Copy,
  Cpu,
  Disc3,
  HardDrive,
  Hourglass,
  KeyRound,
  ListChecks,
  Pencil,
  Plus,
  Printer,
  RotateCcw,
  Trash2,
  TriangleAlert,
  Upload,
  UserPlus,
  X,
} from "lucide-react";
import { api, type Group } from "./api";
import { HardwareImport } from "./hardwareImport";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, PlatformIcon, Empty, Note, Section, Status } from "./ui";
import { fmtDateTime, t, tj, tn } from "./i18n";

interface Image {
  id: string;
  name: string;
  os_family: string;
  version?: string;
  sha256: string;
  size: number;
  retired_at?: string;
  /** x86_64, aarch64 or i686; absent when not recorded (any machine may boot it). */
  arch?: string;
}
interface Account {
  name: string;
  full_name?: string;
  admin?: boolean;
}
interface ProfileSettings {
  locale?: string;
  keyboard?: string;
  timezone?: string;
  hostname?: string;
  disk_layout?: string;
  accounts?: Account[];
  /** Also make the administrator of the device group's policies (the vault keeps its password). */
  managed_admin?: boolean;
  ssh_server?: boolean;
  serial_console?: boolean;
  ssh_keys?: string[];
  /** Container image a bootc install deploys (Bazzite and other image-based Linux). */
  bootc_image?: string;
  /** Name (or index) of the Windows image inside install.wim. */
  windows_edition?: string;
  windows_timezone?: string;
  windows_product_key?: string;
  /** Updates Windows 7, 8 and 8.1 need before the agent, as content store files. */
  windows_prereqs?: PrereqFile[];
}
interface PrereqFile {
  name: string;
  sha256: string;
}
interface Profile {
  id: string;
  name: string;
  image_id: string;
  device_group_id?: string;
  settings: ProfileSettings;
  retired_at?: string;
}
interface Host {
  id: string;
  smbios_uuid?: string;
  serial?: string;
  macs: string[];
  manufacturer?: string;
  product?: string;
  registered: boolean;
  profile_id?: string;
  hostname?: string;
  device_id?: string;
  reinstall_profile_id?: string;
  reinstall_until?: string;
  last_boot_at?: string;
  last_ip?: string;
  network?: Network;
  /** The processor the machine reported at its last network boot (x86_64, aarch64, i686). */
  arch?: string;
  /** pcbios or efi. */
  platform?: string;
  /** The active device this machine is (linked, or recognised by its serial number). */
  device?: { id: string; hostname?: string; platform: string };
  /** The boot profile of its latest network install. */
  last_profile_id?: string;
}
/** IP configuration a machine reported at its last network boot. */
export interface Network {
  ipv4?: {
    address: string;
    netmask?: string;
    gateway?: string;
    source?: string;
  };
  ipv6?: {
    address: string;
    prefix?: number;
    gateway?: string;
    source?: string;
  };
  dns?: { ipv4?: string[]; ipv6?: string[] };
  domain?: string;
}
interface Pairing {
  id: string;
  number: string;
  kind: string;
  client_ip: string;
  status: string;
  created_at: string;
  expires_at: string;
  host?: Host;
}
interface Session {
  id: string;
  host_id: string;
  profile_id: string;
  kind: string;
  started_via: string;
  approved_by?: string;
  hostname?: string;
  device_id?: string;
  status: string;
  last_message?: string;
  created_at: string;
}
export interface Code {
  id: string;
  description?: string;
  profile_id: string;
  max_uses: number;
  use_count: number;
  expires_at: string;
  revoked_at?: string;
}

const when = (v?: string) => fmtDateTime(v);
const KEY_BACK = "Backspace"; // i18n-ignore
/** How an IPv6 address was configured; protocol names, not translated. */
const SOURCE6: Record<string, string> = {
  dhcpv6: "DHCPv6", // i18n-ignore
  slaac: "SLAAC", // i18n-ignore
  "link-local": "link-local", // i18n-ignore
  static: "static", // i18n-ignore
};
const HOST_RULE_EXAMPLE = "pc-{serial}"; // i18n-ignore
const ACCOUNT_EXAMPLE = "itadmin"; // i18n-ignore

// ---- what a boot profile installs ----

/** Product names of the OS families boot images can hold; not translated. */
const FAMILY: Record<string, string> = {
  ubuntu: "Ubuntu", // i18n-ignore
  rocky: "Rocky Linux", // i18n-ignore
  fedora: "Fedora", // i18n-ignore
  debian: "Debian", // i18n-ignore
  windows: "Windows",
};

/** The platform (for the glyph) and a label such as "Windows 11" or "Ubuntu 24.04" for an image. */
export function osOf(image?: {
  os_family: string;
  version?: string;
  arch?: string;
}): {
  platform: string;
  label: string;
} {
  if (!image) return { platform: "", label: t("unknown OS") };
  const family = FAMILY[image.os_family] ?? image.os_family;
  const name = [family, image.version].filter(Boolean).join(" ");
  return {
    platform: image.os_family === "windows" ? "windows" : "linux",
    label: image.arch ? `${name} · ${archLabel(image.arch)}` : name,
  };
}

/** Universal Blue's Bazzite images, offered as presets for a bootc profile (any image works). */
export const BOOTC_PRESETS: { image: string; label: string }[] = [
  // Product and image names, not translated.
  ["bazzite", "Bazzite (KDE)"], // i18n-ignore
  ["bazzite-gnome", "Bazzite GNOME"], // i18n-ignore
  ["bazzite-nvidia", "Bazzite NVIDIA"], // i18n-ignore
  ["bazzite-gnome-nvidia", "Bazzite GNOME NVIDIA"], // i18n-ignore
  ["bazzite-deck", "Bazzite Deck"], // i18n-ignore
].map(([name, label]) => ({
  image: `ghcr.io/ublue-os/${name}:stable`, // i18n-ignore
  label,
}));

/** What a bootc image is called, as `mdm_netboot::render::bootc_label` names it on the boot screen. */
export function bootcLabel(image: string): string {
  const name = image.split("@")[0];
  const last = (name.split("/").pop() ?? name).split(":")[0];
  if (last === "bazzite") return "Bazzite"; // i18n-ignore
  if (last.startsWith("bazzite-")) return `Bazzite (${last.slice(8)})`; // i18n-ignore
  return last;
}

/** The OS a profile installs: its container image for bootc profiles, else its boot image's OS. */
function profileOs(
  l: Lookup,
  p?: Profile,
): { platform: string; label: string } {
  const bootc = p?.settings.bootc_image;
  if (bootc) return { platform: "linux", label: bootcLabel(bootc) };
  return osOf(p ? imageOf(l, p) : undefined);
}

// ---- processor architectures ----

/** How an architecture is named; x64 and Arm64 are product terms. */
export function archLabel(a?: string): string {
  switch (a) {
    case "x86_64":
      return "x64"; // i18n-ignore
    case "aarch64":
      return "Arm64"; // i18n-ignore
    case "i686":
      return t("32-bit x86");
    default:
      return t("any processor");
  }
}

/**
 * Whether an image installs on a machine (mirrors mdm_netboot::arch::fits): unknown on either
 * side fits; a 32-bit image also fits a 64-bit BIOS machine; UEFI firmware starts only its own.
 */
export function archFits(
  image?: { arch?: string },
  host?: { arch?: string; platform?: string },
): boolean {
  const i = image?.arch;
  const m = host?.arch;
  const known = ["x86_64", "aarch64", "i686"];
  if (!i || !m || !known.includes(i) || !known.includes(m)) return true;
  return (
    i === m || (i === "i686" && m === "x86_64" && host?.platform === "pcbios")
  );
}

/** "x64, UEFI" for a machine; empty when it hasn't reported. */
function machineArch(h?: Host): string {
  if (!h?.arch) return "";
  const fw =
    h.platform === "efi"
      ? "UEFI" // i18n-ignore
      : h.platform === "pcbios"
        ? "BIOS" // i18n-ignore
        : "";
  return [archLabel(h.arch), fw].filter(Boolean).join(", ");
}

interface Lookup {
  profiles: Profile[];
  images: Image[];
  groups: Group[];
}

const imageOf = (l: Lookup, p?: Profile) =>
  l.images.find((i) => i.id === p?.image_id);
const groupName = (l: Lookup, p?: Profile) =>
  l.groups.find((g) => g.id === p?.device_group_id)?.name;

/** "Office PCs" with its OS glyph, for tables and lists. */
function ProfileName({ l, id }: { l: Lookup; id?: string }) {
  const p = l.profiles.find((x) => x.id === id);
  if (!p) return <>—</>;
  const os = profileOs(l, p);
  return (
    <span className="profile-name" title={os.label}>
      <PlatformIcon platform={os.platform} size={14} />
      {p.name}
    </span>
  );
}

/** Option text for a boot profile in a select: name and OS. */
function profileOption(l: Lookup, p: Profile): string {
  return `${p.name} · ${profileOs(l, p).label}`;
}

/** Boot profiles as tiles to pick one: OS glyph, name, OS and the group it joins. */
function ProfileTiles({
  l,
  value,
  onChange,
  only,
  host,
}: {
  l: Lookup;
  value: string;
  onChange: (id: string) => void;
  only?: (p: Profile) => boolean;
  /** Offer only profiles whose image fits this machine's processor. */
  host?: Host;
}) {
  const live = l.profiles.filter((p) => !p.retired_at && (!only || only(p)));
  const list = live.filter((p) => archFits(imageOf(l, p), host));
  const hidden = live.length - list.length;
  const hiddenNote =
    hidden > 0 ? (
      <p className="hint">
        {tn(
          hidden,
          "{n} profile for another processor is not shown (this machine is {arch}).",
          "{n} profiles for another processor are not shown (this machine is {arch}).",
          { arch: machineArch(host) },
        )}
      </p>
    ) : null;
  if (list.length === 0)
    return (
      <>
        <p className="hint">
          {t("No boot profile fits. Create one on the Boot profiles tab.")}
        </p>
        {hiddenNote}
      </>
    );
  return (
    <div className="profile-tiles" role="radiogroup">
      {list.map((p) => {
        const os = profileOs(l, p);
        const group = groupName(l, p);
        return (
          <button
            key={p.id}
            type="button"
            role="radio"
            aria-checked={value === p.id}
            className={
              value === p.id ? "profile-tile selected" : "profile-tile"
            }
            onClick={() => onChange(p.id)}
          >
            <PlatformIcon platform={os.platform} size={22} />
            <span className="profile-tile-text">
              <b>{p.name}</b>
              <span className="hint">
                {group
                  ? t("{os} · group {group}", { os: os.label, group })
                  : os.label}
              </span>
            </span>
            {value === p.id && (
              <Check
                className="profile-tile-check"
                size={16}
                aria-hidden="true"
              />
            )}
          </button>
        );
      })}
      {hiddenNote}
    </div>
  );
}

// ---- machines ----

// Model on the first line, serial and MAC below it, so a long VM serial doesn't stretch the table.
function MachineCell({ h }: { h?: Host }) {
  if (!h) return <>—</>;
  const model = [h.manufacturer, h.product].filter((x) => !isPlaceholder(x)).join(" ");
  const ids = [
    machineArch(h),
    h.serial && t("serial {serial}", { serial: h.serial }),
    h.macs[0] && t("MAC {mac}", { mac: h.macs[0] }),
  ]
    .filter(Boolean)
    .join(", ");
  return (
    <>
      {model || t("Machine")}
      {ids && <div className="hint machine-ids">{ids}</div>}
    </>
  );
}

/** IPv4 and IPv6 lines for a machine: address, mask or prefix, gateway, DHCP or static, DNS. */
export function NetworkLines({ n, mac }: { n?: Network; mac?: string }) {
  if (!n)
    return (
      <span className="hint">
        {t("No network details reported (older boot loader or first boot).")}
      </span>
    );
  const v4 = n.ipv4;
  const v6 = n.ipv6;
  return (
    <dl className="net-lines">
      <dt>IPv4</dt> {/* i18n-ignore */}
      <dd>
        {v4 ? (
          <>
            <span className="mono">
              {v4.address}
              {v4.netmask ? ` / ${v4.netmask}` : ""}
            </span>{" "}
            <span className="nb-chip">
              {v4.source === "dhcp" ? t("DHCP") : t("static")}
            </span>
            {v4.gateway && (
              <span className="net-gw">
                {t("gateway {gw}", { gw: v4.gateway })}
              </span>
            )}
          </>
        ) : (
          <span className="hint">{t("not configured")}</span>
        )}
      </dd>
      <dt>IPv4 DNS</dt> {/* i18n-ignore */}
      <dd className="mono">
        {n.dns?.ipv4?.join(", ") || <span className="hint">{t("none")}</span>}
      </dd>
      <dt>IPv6</dt> {/* i18n-ignore */}
      <dd>
        {v6 ? (
          <>
            <span className="mono">
              {v6.address}
              {v6.prefix !== undefined ? `/${v6.prefix}` : ""}
            </span>{" "}
            {v6.source && (
              <span className="nb-chip">{SOURCE6[v6.source] ?? v6.source}</span>
            )}
            {v6.gateway && (
              <span className="net-gw">
                {t("gateway {gw}", { gw: v6.gateway })}
              </span>
            )}
          </>
        ) : (
          <span className="hint">{t("not configured")}</span>
        )}
      </dd>
      <dt>IPv6 DNS</dt> {/* i18n-ignore */}
      <dd className="mono">
        {n.dns?.ipv6?.join(", ") || <span className="hint">{t("none")}</span>}
      </dd>
      {n.domain && (
        <>
          <dt>{t("Domain")}</dt>
          <dd className="mono">{n.domain}</dd>
        </>
      )}
      {mac && (
        <>
          <dt>MAC</dt> {/* i18n-ignore */}
          <dd className="mono">{mac}</dd>
        </>
      )}
    </dl>
  );
}

/** The boot profile a machine has: the assigned one, else the one it was last installed with. */
export function knownProfile(h?: {
  profile_id?: string;
  last_profile_id?: string;
}): string | undefined {
  return h?.profile_id ?? h?.last_profile_id ?? undefined;
}

/**
 * Whether a profile can be assigned to a machine: its image fits the processor, and an enrolled
 * device keeps its OS family (the server checks the same).
 */
export function canAssign(
  image: { arch?: string; os_family: string } | undefined,
  h: { arch?: string; platform?: string; device?: { platform: string } },
): boolean {
  return (
    archFits(image, h) &&
    (!h.device ||
      (image?.os_family === "windows") === (h.device.platform === "windows"))
  );
}

interface AssignResult {
  assigned: Host[];
  refused: { id: string; reason: string }[];
}

/** Picks a boot profile for one or more known machines, or takes theirs away. */
function AssignPanel({
  l,
  hosts,
  close,
  done,
}: {
  l: Lookup;
  hosts: Host[];
  close: () => void;
  done: (msg: Flash) => void;
}) {
  const only = hosts.length === 1 ? hosts[0] : undefined;
  const [profile, setProfile] = useState(only?.profile_id ?? "");
  const [busy, setBusy] = useState(false);
  const fits = (p?: Profile) =>
    !!p && hosts.every((h) => canAssign(imageOf(l, p), h));
  const fresh = hosts.filter((h) => !h.device).length;
  const enrolled = hosts.length - fresh;
  // The choice may stop fitting when more machines are ticked.
  const chosen = l.profiles.find((p) => p.id === profile && !p.retired_at);
  const save = async (id: string | null) => {
    if (
      id &&
      fresh > 0 &&
      !confirm(
        tn(
          fresh,
          "{n} machine has no enrolled device. Its next network boot erases its disk and installs the profile, with nobody at the keyboard. Continue?",
          "{n} machines have no enrolled device. Their next network boot erases their disks and installs the profile, with nobody at the keyboard. Continue?",
        ),
      )
    )
      return;
    setBusy(true);
    try {
      const r = await api.post<AssignResult>("/boot/hosts/assign", {
        profile_id: id,
        host_ids: hosts.map((h) => h.id),
      });
      if (r.refused.length > 0)
        done(
          fail(
            new Error(
              r.refused
                .map(
                  (x) =>
                    `${machine(hosts.find((h) => h.id === x.id))}: ${x.reason}`,
                )
                .join("; "),
            ),
          ),
        );
      else
        done(
          id
            ? tn(
                r.assigned.length,
                "Boot profile assigned to {n} machine.",
                "Boot profile assigned to {n} machines.",
              )
            : t("Boot profile removed."),
        );
    } catch (e) {
      done(fail(e));
    } finally {
      setBusy(false);
    }
  };
  // The panel sits above the table: bring it into view when its button is far down the list.
  const card = useRef<HTMLDivElement>(null);
  // Braces matter: browsers may return a promise here, which React would take for a cleanup.
  useEffect(() => {
    card.current?.scrollIntoView({ block: "nearest" });
  }, []);
  return (
    <div className="waiting-card" ref={card}>
      <div className="field-label">
        {only
          ? t("Boot profile for {machine}", {
              machine: only.device?.hostname ?? machine(only),
            })
          : tn(
              hosts.length,
              "Boot profile for {n} machine",
              "Boot profile for {n} machines",
            )}
      </div>
      <ProfileTiles
        l={l}
        value={profile}
        onChange={setProfile}
        // For one machine, ProfileTiles itself leaves out other processors and says so.
        only={(p) =>
          hosts.every((h) =>
            canAssign(imageOf(l, p), only ? { device: h.device } : h),
          )
        }
        host={only}
      />
      {enrolled > 0 && (
        <p className="hint">
          {t(
            "Enrolled devices keep running. The profile is used when you choose Reinstall on the device page, and only profiles of the device's own OS family are offered.",
          )}
        </p>
      )}
      <div className="waiting-foot">
        {fresh > 0 ? (
          <span className="warn-text">
            <TriangleAlert size={16} aria-hidden="true" />
            {t(
              "Machines without an enrolled device are erased and installed at their next network boot.",
            )}
          </span>
        ) : (
          <span />
        )}
        <span className="row">
          <button disabled={busy} onClick={close}>
            {t("Cancel")}
          </button>
          {hosts.some((h) => h.profile_id) && (
            <button disabled={busy} onClick={() => save(null)}>
              <X aria-hidden="true" />
              {t("Remove the profile")}
            </button>
          )}
          <button
            className="primary"
            disabled={busy || !fits(chosen)}
            onClick={() => save(profile)}
          >
            <Check aria-hidden="true" />
            {t("Assign boot profile")}
          </button>
        </span>
      </div>
    </div>
  );
}

/** Ticking machines in a table and assigning them a boot profile, one or several at once. */
function useAssign(l: Lookup, hosts: Host[], reload: () => void) {
  const [ticked, setTicked] = useState<string[]>([]);
  const [open, setOpen] = useState<string[]>([]);
  const [msg, setMsg] = useState<Flash>(null);
  const picked = hosts.filter((h) => ticked.includes(h.id));
  const editing = hosts.filter((h) => open.includes(h.id));
  const all = hosts.length > 0 && picked.length === hosts.length;
  return {
    tickAll: (
      <input
        type="checkbox"
        aria-label={t("Select all machines")}
        checked={all}
        onChange={() => setTicked(all ? [] : hosts.map((h) => h.id))}
      />
    ),
    tick: (h: Host) => (
      <input
        type="checkbox"
        aria-label={t("Select {machine}", { machine: machine(h) })}
        checked={ticked.includes(h.id)}
        onChange={() =>
          setTicked(
            ticked.includes(h.id)
              ? ticked.filter((x) => x !== h.id)
              : [...ticked, h.id],
          )
        }
      />
    ),
    button: (h: Host, short = false) => (
      <button
        onClick={() => {
          setMsg(null);
          setOpen([h.id]);
        }}
      >
        {h.profile_id
          ? t("Change")
          : short
            ? t("Assign")
            : t("Assign boot profile")}
      </button>
    ),
    panel: (
      <>
        {picked.length > 0 && (
          <div className="row">
            <button
              onClick={() => {
                setMsg(null);
                setOpen(picked.map((h) => h.id));
              }}
            >
              <Cpu aria-hidden="true" />
              {tn(
                picked.length,
                "Assign a boot profile to {n} selected machine",
                "Assign a boot profile to {n} selected machines",
              )}
            </button>
          </div>
        )}
        {editing.length > 0 && (
          <AssignPanel
            key={open.join()}
            l={l}
            hosts={editing}
            close={() => setOpen([])}
            done={(m) => {
              setMsg(m);
              setOpen([]);
              setTicked([]);
              reload();
            }}
          />
        )}
        <Msg msg={msg} />
      </>
    ),
  };
}

/** The device a machine is, as a link. */
function DeviceLink({ h }: { h: Host }) {
  const id = h.device?.id ?? h.device_id;
  if (!id) return <>—</>;
  return (
    <InnerLink href={`#/device/${id}`}>
      {h.device?.hostname ?? h.hostname ?? t("open")}
    </InnerLink>
  );
}

/** Machines that reached the boot menu and have no boot profile yet, on the Machines page. */
function WithoutProfile({ l }: { l: Lookup }) {
  const [hosts, err, reload] = useLoad<Host[]>("/boot/hosts");
  const list = (hosts ?? []).filter((h) => h.last_boot_at && !knownProfile(h));
  const assign = useAssign(l, list, reload);
  return (
    <Section
      title={t("Machines without a boot profile")}
      icon={HardDrive}
      actions={<button onClick={reload}>{t("Refresh")}</button>}
    >
      {err && <Note tone="bad">{err}</Note>}
      {assign.panel}
      {list.length === 0 ? (
        <Empty icon={HardDrive}>
          {t("Every machine that booted from the network has a boot profile.")}
        </Empty>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{assign.tickAll}</th>
              <th>{t("Machine")}</th>
              <th>{t("Device")}</th>
              <th>{t("Last boot")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.map((h) => (
              <tr key={h.id}>
                <td>{assign.tick(h)}</td>
                <td>
                  <MachineCell h={h} />
                </td>
                <td>
                  <DeviceLink h={h} />
                </td>
                <td>
                  {when(h.last_boot_at)}{" "}
                  {h.last_ip && <span className="hint">{h.last_ip}</span>}
                </td>
                <td>{assign.button(h)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}

function machine(h?: Host): string {
  if (!h) return "—";
  const model = [h.manufacturer, h.product].filter((x) => !isPlaceholder(x)).join(" ");
  return [
    model || t("Machine"),
    h.serial && t("serial {serial}", { serial: h.serial }),
    h.macs[0] && t("MAC {mac}", { mac: h.macs[0] }),
  ]
    .filter(Boolean)
    .join(", ");
}

/** Six boxes for the pairing number: typing moves on, Backspace moves back, pasting fills them all. */
export function DigitBoxes({
  value,
  onChange,
  label,
}: {
  value: string;
  onChange: (v: string) => void;
  label: string;
}) {
  const refs = useRef<(HTMLInputElement | null)[]>([]);
  const digits = value.slice(0, 6).split("");
  const put = (i: number, d: string) => {
    const next = Array.from({ length: 6 }, (_, j) =>
      j === i ? d : (digits[j] ?? ""),
    );
    onChange(next.join(""));
  };
  const key = (i: number, e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === KEY_BACK && !digits[i] && i > 0) {
      put(i - 1, "");
      refs.current[i - 1]?.focus();
      e.preventDefault();
    }
    if (e.key === "ArrowLeft" && i > 0) refs.current[i - 1]?.focus(); // i18n-ignore
    if (e.key === "ArrowRight" && i < 5) refs.current[i + 1]?.focus(); // i18n-ignore
  };
  const paste = (e: ClipboardEvent<HTMLInputElement>) => {
    const d = e.clipboardData.getData("text").replace(/\D/g, "").slice(0, 6);
    if (d) {
      e.preventDefault();
      onChange(d);
      refs.current[Math.min(d.length, 5)]?.focus();
    }
  };
  return (
    <div className="digit-boxes" role="group" aria-label={label}>
      {Array.from({ length: 6 }, (_, i) => (
        <input
          key={i}
          ref={(el) => {
            refs.current[i] = el;
          }}
          inputMode="numeric"
          autoComplete="off"
          maxLength={1}
          aria-label={t("Digit {n}", { n: i + 1 })}
          value={digits[i] ?? ""}
          onKeyDown={(e) => key(i, e)}
          onPaste={paste}
          onChange={(e) => {
            const v = e.target.value.replace(/\D/g, "").slice(-1);
            put(i, v);
            if (v && i < 5) refs.current[i + 1]?.focus();
          }}
        />
      ))}
    </div>
  );
}

function Waiting({ l }: { l: Lookup }) {
  const [list, err, reload] = useLoad<Pairing[]>("/boot/pairings");
  const [form, setForm] = useState<
    Record<string, { profile_id: string; hostname: string; number: string }>
  >({});
  const [msg, setMsg] = useState<Flash>(null);
  const waiting = (list ?? []).filter((p) => p.status === "waiting");
  const blank = { profile_id: "", hostname: "", number: "" };
  const set = (id: string, k: string, v: string) =>
    setForm({ ...form, [id]: { ...blank, ...form[id], [k]: v } });
  const decide = async (p: Pairing, approve: boolean) => {
    const f = form[p.id] ?? blank;
    try {
      await api.post(
        `/boot/pairings/${p.id}/${approve ? "approve" : "reject"}`,
        {
          number: f.number,
          profile_id: f.profile_id || undefined,
          hostname: f.hostname || undefined,
        },
      );
      setMsg(
        approve
          ? t("Approved. {machine} continues with the install.", {
              machine: machine(p.host),
            })
          : t("Rejected. The machine boots its own disk."),
      );
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section
      title={t("Waiting machines")}
      icon={Hourglass}
      actions={<button onClick={reload}>{t("Refresh")}</button>}
    >
      {err && <Note tone="bad">{err}</Note>}
      {waiting.length === 0 ? (
        <Empty icon={Hourglass}>
          {t("No machine is waiting at the boot menu.")}
        </Empty>
      ) : (
        waiting.map((p) => {
          const f = form[p.id] ?? blank;
          const ready = f.number.length === 6;
          return (
            <div key={p.id} className="waiting-card">
              <div className="waiting-head">
                <div>
                  <b>
                    <MachineCell h={p.host} />
                  </b>
                  <div className="hint">
                    {t("{ip}, since {time}", {
                      ip: p.client_ip,
                      time: when(p.created_at),
                    })}
                  </div>
                  <NetworkLines n={p.host?.network} />
                </div>
                <Status
                  value={p.kind === "reinstall" ? "pending" : "queued"}
                  label={
                    p.kind === "reinstall"
                      ? t("Reinstall a known device")
                      : t("New install")
                  }
                />
              </div>
              <div className="waiting-body">
                <div className="waiting-left">
                  <div className="field-label">{t("Number on its screen")}</div>
                  <DigitBoxes
                    value={f.number}
                    onChange={(v) => set(p.id, "number", v)}
                    label={t("Number on its screen")}
                  />
                  <label className="field-label">
                    {t("Host name")}
                    <input
                      placeholder={t("from the profile")}
                      value={f.hostname}
                      onChange={(e) => set(p.id, "hostname", e.target.value)}
                    />
                  </label>
                </div>
                <div>
                  <div className="field-label">
                    {t("Install with boot profile")}
                  </div>
                  <ProfileTiles
                    l={l}
                    value={f.profile_id}
                    onChange={(id) => set(p.id, "profile_id", id)}
                    host={p.host}
                  />
                </div>
              </div>
              <div className="waiting-foot">
                <span className="warn-text">
                  <TriangleAlert size={16} aria-hidden="true" />
                  {t("Approving erases this machine's disk.")}
                </span>
                <span className="row">
                  <button disabled={!ready} onClick={() => decide(p, false)}>
                    <Ban aria-hidden="true" />
                    {t("Reject")}
                  </button>
                  <button
                    className="primary"
                    disabled={!ready || !f.profile_id}
                    onClick={() => decide(p, true)}
                  >
                    <Check aria-hidden="true" />
                    {t("Approve and install")}
                  </button>
                </span>
              </div>
            </div>
          );
        })
      )}
      <p className="hint">
        {t(
          "Type the number shown on the machine's screen: it makes sure you approve the machine in front of you. Approving erases its disk.",
        )}
      </p>
      <Msg msg={msg} />
    </Section>
  );
}

function Installs({ l }: { l: Lookup }) {
  const [list, err, reload] = useLoad<Session[]>("/boot/sessions");
  const [open, setOpen] = useState<string | null>(null);
  const [detail] = useLoad<{
    events: { id: number; at: string; kind: string; message?: string }[];
  }>(open ? `/boot/sessions/${open}` : null, [open]);
  return (
    <Section
      title={t("Installs")}
      icon={ListChecks}
      actions={<button onClick={reload}>{t("Refresh")}</button>}
    >
      {err && <Note tone="bad">{err}</Note>}
      {!list || list.length === 0 ? (
        <Empty icon={ListChecks}>{t("No network installs yet.")}</Empty>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Started")}</th>
              <th>{t("Host name")}</th>
              <th>{t("Boot profile")}</th>
              <th>{t("Kind")}</th>
              <th>{t("Status")}</th>
              <th>{t("Last message")}</th>
            </tr>
          </thead>
          <tbody>
            {list.map((s) => (
              <tr
                key={s.id}
                className={open === s.id ? "sel" : ""}
                onClick={() => setOpen(open === s.id ? null : s.id)}
              >
                <td>{when(s.created_at)}</td>
                <td>
                  {s.device_id ? (
                    <InnerLink href={`#/device/${s.device_id}`}>
                      {s.hostname ?? s.device_id}
                    </InnerLink>
                  ) : (
                    (s.hostname ?? "—")
                  )}
                </td>
                <td>
                  <ProfileName l={l} id={s.profile_id} />
                </td>
                <td>
                  {s.kind === "recover" ? t("Reinstall") : t("New install")} (
                  {s.started_via})
                </td>
                <td>
                  <Status value={s.status} />
                </td>
                <td>{s.last_message ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {open && detail && (
        <ul className="events">
          {detail.events.map((e) => (
            <li key={e.id}>
              <span className="hint">{when(e.at)}</span> {e.kind}
              {e.message ? `: ${e.message}` : ""}
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

// ---- the page ----

/** Network boot, at `#/netboot/<part>`; the sidebar lists the parts (navTree.ts). */
export function NetBoot({
  part = "machines",
  canManage,
}: {
  part?: string;
  canManage: boolean;
}) {
  const [profiles, , reloadProfiles] = useLoad<Profile[]>("/boot/profiles");
  const [images, , reloadImages] = useLoad<Image[]>("/boot/images");
  const [groups] = useLoad<Group[]>("/device-groups");
  const l: Lookup = {
    profiles: profiles ?? [],
    images: images ?? [],
    groups: groups ?? [],
  };
  switch (part) {
    case "profiles":
      return <Profiles l={l} reload={reloadProfiles} />;
    case "codes":
      return <Codes l={l} />;
    case "images":
      return <Images images={l.images} reload={reloadImages} />;
    case "hardware":
      return <Hardware l={l} canManage={canManage} />;
    default:
      return (
        <>
          <Note>
            {tj(
              "Machines start from the network through netboot.xyz, which reads its menu from the MDM. Known devices boot their own disk unless you choose {reinstall} on the device page. New machines show a pairing number to approve here, or take an enrollment code. Apps and settings come from the device group's policies once the agent enrolls; user files are not restored.",
              { reinstall: <b>{t("Reinstall")}</b> },
            )}
          </Note>
          <Waiting l={l} />
          {canManage && <WithoutProfile l={l} />}
          <Installs l={l} />
        </>
      );
  }
}

// ---- boot profiles ----

interface ProfileForm {
  id: string;
  name: string;
  image_id: string;
  device_group_id: string;
  hostname: string;
  timezone: string;
  locale: string;
  keyboard: string;
  accounts: Account[];
  managed_admin: boolean;
  ssh_server: boolean;
  serial_console: boolean;
  bootc_image: string;
  windows_edition: string;
  windows_timezone: string;
  windows_product_key: string;
  windows_prereqs: PrereqFile[];
  /** The profile's settings as loaded, so ones without a field here (SSH keys, trusted
   * certificates, what a newer server adds) are kept when it is saved. */
  loaded: ProfileSettings;
}

/** Windows 7, 8 and 8.1 media, as the server decides it (`mdm_netboot::arch::windows_legacy`). */
export function windowsLegacy(version?: string): boolean {
  const v = (version ?? "")
    .trim()
    .toLowerCase()
    .replace(/^windows\s*/, "");
  return [6, 7, 8].includes(parseInt(v, 10));
}

const WINDOWS_EDITIONS = [
  "Windows 11 Pro", // i18n-ignore
  "Windows 11 Enterprise", // i18n-ignore
  "Windows 11 Education", // i18n-ignore
  "Windows 11 Home", // i18n-ignore
  "Windows 10 Pro", // i18n-ignore
  "Windows 10 Enterprise", // i18n-ignore
  "Windows 10 Education", // i18n-ignore
  "Windows 10 Home", // i18n-ignore
  "Windows 8.1 Pro", // i18n-ignore
  "Windows 7 PROFESSIONAL", // i18n-ignore
  "Windows 7 ULTIMATE", // i18n-ignore
];
const WINDOWS_TIMEZONES = [
  "UTC",
  "AUS Eastern Standard Time", // i18n-ignore
  "Central Standard Time", // i18n-ignore
  "China Standard Time", // i18n-ignore
  "Eastern Standard Time", // i18n-ignore
  "GMT Standard Time", // i18n-ignore
  "India Standard Time", // i18n-ignore
  "Korea Standard Time", // i18n-ignore
  "Pacific Standard Time", // i18n-ignore
  "Romance Standard Time", // i18n-ignore
  "SE Asia Standard Time", // i18n-ignore
  "Singapore Standard Time", // i18n-ignore
  "Taipei Standard Time", // i18n-ignore
  "Tokyo Standard Time", // i18n-ignore
  "W. Europe Standard Time", // i18n-ignore
];

const BLANK_PROFILE: ProfileForm = {
  id: "",
  name: "",
  image_id: "",
  device_group_id: "",
  hostname: "",
  timezone: "UTC",
  locale: "en_US.UTF-8",
  keyboard: "us",
  accounts: [],
  managed_admin: true,
  ssh_server: false,
  serial_console: false,
  bootc_image: "",
  windows_edition: "",
  windows_timezone: "",
  windows_product_key: "",
  windows_prereqs: [],
  loaded: {},
};

function Profiles({ l, reload }: { l: Lookup; reload: () => void }) {
  const [f, setF] = useState<ProfileForm | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const edit = (p: Profile) =>
    setF({
      id: p.id,
      name: p.name,
      image_id: p.image_id,
      device_group_id: p.device_group_id ?? "",
      hostname: p.settings.hostname ?? "",
      timezone: p.settings.timezone ?? "UTC",
      locale: p.settings.locale ?? "en_US.UTF-8",
      keyboard: p.settings.keyboard ?? "us",
      accounts: (p.settings.accounts ?? []).map((a) => ({ ...a })),
      managed_admin: !!p.settings.managed_admin,
      ssh_server: !!p.settings.ssh_server,
      serial_console: !!p.settings.serial_console,
      bootc_image: p.settings.bootc_image ?? "",
      windows_edition: p.settings.windows_edition ?? "",
      windows_timezone: p.settings.windows_timezone ?? "",
      windows_product_key: p.settings.windows_product_key ?? "",
      windows_prereqs: p.settings.windows_prereqs ?? [],
      loaded: p.settings,
    });
  const save = async () => {
    if (!f) return;
    const body = {
      name: f.name,
      image_id: f.image_id,
      device_group_id: f.device_group_id || undefined,
      settings: {
        ...f.loaded,
        hostname: f.hostname,
        timezone: f.timezone,
        locale: f.locale,
        keyboard: f.keyboard,
        accounts: f.accounts
          .filter((a) => a.name.trim())
          .map((a) => ({
            name: a.name.trim(),
            full_name: (a.full_name ?? "").trim(),
            admin: !!a.admin,
          })),
        managed_admin: f.managed_admin,
        ssh_server: f.ssh_server,
        ...(f.serial_console ? { serial_console: true } : {}),
        bootc_image: f.bootc_image.trim() || undefined,
        windows_edition: f.windows_edition.trim() || undefined,
        windows_timezone: f.windows_timezone.trim() || undefined,
        windows_product_key:
          f.windows_product_key.trim().toUpperCase() || undefined,
        windows_prereqs: f.windows_prereqs.length
          ? f.windows_prereqs
          : undefined,
      },
    };
    try {
      if (f.id) await api.put(`/boot/profiles/${f.id}`, body);
      else await api.post("/boot/profiles", body);
      setMsg(t("Saved {name}.", { name: f.name }));
      setF(null);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const live = l.profiles.filter((p) => !p.retired_at);
  return (
    <Section
      title={t("Boot profiles")}
      icon={Cpu}
      actions={
        !f && (
          <button
            className="primary"
            onClick={() => setF({ ...BLANK_PROFILE })}
          >
            <Plus aria-hidden="true" />
            {t("New boot profile")}
          </button>
        )
      }
    >
      <p className="hint">
        {t(
          "A boot profile says which OS to install (its boot image), which device group the machine joins, and how to set it up. The group's policies then bring its settings and apps.",
        )}
      </p>
      {f && <ProfileEditor l={l} f={f} setF={setF} save={save} />}
      {live.length === 0 && !f ? (
        <Empty icon={Cpu}>
          {t(
            "No boot profiles yet. A profile says which OS to install and which device group the machine joins.",
          )}
        </Empty>
      ) : (
        <div className="profile-cards">
          {live.map((p) => {
            const img = imageOf(l, p);
            const os = profileOs(l, p);
            const group = groupName(l, p);
            const accounts = p.settings.accounts ?? [];
            return (
              <div key={p.id} className="profile-card">
                <div className="profile-card-head">
                  <PlatformIcon platform={os.platform} size={26} />
                  <div>
                    <b>{p.name}</b>
                    <div className="hint">{os.label}</div>
                  </div>
                </div>
                <dl>
                  <dt>{t("Boot image")}</dt>
                  <dd>{img?.name ?? "—"}</dd>
                  <dt>{t("Device group")}</dt>
                  <dd>{group ?? t("none")}</dd>
                  <dt>{t("Host name rule")}</dt>
                  <dd className="mono">
                    {p.settings.hostname || "pc-{serial}" /* i18n-ignore */}
                  </dd>
                  <dt>{t("Accounts")}</dt>
                  <dd>
                    {p.settings.managed_admin && (
                      <span className="nb-chip nb-chip-admin">
                        {t("Administrator from the policies")}
                      </span>
                    )}
                    {accounts.length === 0 && p.settings.managed_admin
                      ? null
                      : accounts.length === 0
                      ? t("none")
                      : accounts.map((a) => (
                          <span
                            key={a.name}
                            className={
                              a.admin ? "nb-chip nb-chip-admin" : "nb-chip"
                            }
                          >
                            {a.name}
                            {a.admin ? ` · ${t("admin")}` : ""}
                          </span>
                        ))}
                  </dd>
                </dl>
                <div className="row">
                  <button onClick={() => edit(p)}>
                    <Pencil aria-hidden="true" />
                    {t("Edit")}
                  </button>
                  <button
                    className="icon-only"
                    title={t("Retire")}
                    onClick={async () => {
                      if (
                        !confirm(
                          t(
                            "Retire {name}? Machines can't be installed with it any more; installed devices stay as they are.",
                            { name: p.name },
                          ),
                        )
                      )
                        return;
                      await api
                        .del(`/boot/profiles/${p.id}`)
                        .catch((e) => setMsg(fail(e)));
                      reload();
                    }}
                  >
                    <Trash2 aria-hidden="true" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
      <Msg msg={msg} />
    </Section>
  );
}

/** Edition, time zone, key and (Windows 7, 8 and 8.1) the updates to install first. */
function WindowsFields({
  f,
  setF,
  legacy,
}: {
  f: ProfileForm;
  setF: (f: ProfileForm) => void;
  legacy: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const upload = async (files: File[]) => {
    setBusy(true);
    const added: PrereqFile[] = [];
    try {
      for (const file of files) {
        setMsg(t("Uploading {name}…", { name: file.name }));
        const b = await api.upload<{ sha256: string }>("/content", file);
        added.push({ name: file.name, sha256: b.sha256 });
      }
      setMsg(null);
    } catch (e) {
      setMsg(fail(e));
    }
    const kept = f.windows_prereqs.filter(
      (p) => !added.some((a) => a.name === p.name),
    );
    setF({ ...f, windows_prereqs: [...kept, ...added] });
    setBusy(false);
  };
  return (
    <fieldset disabled={busy}>
      <legend>Windows</legend> {/* i18n-ignore */}
      <div className="form-grid">
        <label>
          {t("Edition")}
          <input
            list="windows-editions"
            value={f.windows_edition}
            placeholder={t("The image's Pro edition")}
            onChange={(e) => setF({ ...f, windows_edition: e.target.value })}
          />
        </label>
        <label>
          {t("Windows time zone")}
          <input
            list="windows-timezones"
            value={f.windows_timezone}
            placeholder="UTC" /* i18n-ignore */
            onChange={(e) => setF({ ...f, windows_timezone: e.target.value })}
          />
        </label>
        <label>
          {t("Product key (optional)")}
          <input
            className="mono"
            autoComplete="off"
            value={f.windows_product_key}
            placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX" /* i18n-ignore */
            onChange={(e) =>
              setF({ ...f, windows_product_key: e.target.value })
            }
          />
        </label>
      </div>
      <datalist id="windows-editions">
        {WINDOWS_EDITIONS.map((e) => (
          <option key={e} value={e} />
        ))}
      </datalist>
      <datalist id="windows-timezones">
        {WINDOWS_TIMEZONES.map((z) => (
          <option key={z} value={z} />
        ))}
      </datalist>
      <p className="hint">
        {t(
          "The edition must be in the ISO, with the name Windows setup shows for it.",
        )}
      </p>
      {legacy && (
        <>
          <div className="field-label">{t("Updates to install first")}</div>
          <p className="hint">
            {t(
              "Windows 7, 8 and 8.1 can't run the agent without a few Microsoft updates. Upload them in the order they install: on Windows 7 KB4490628, KB4474419, .NET Framework 4.8 (offline installer) and KB3191566.",
            )}
          </p>
          <ol>
            {f.windows_prereqs.map((p) => (
              <li key={p.name}>
                <span className="mono" style={{ overflowWrap: "anywhere" }}>
                  {p.name}
                </span>{" "}
                <button
                  type="button"
                  className="icon-only"
                  title={t("Remove")}
                  onClick={() =>
                    setF({
                      ...f,
                      windows_prereqs: f.windows_prereqs.filter((x) => x !== p),
                    })
                  }
                >
                  <X aria-hidden="true" />
                </button>
              </li>
            ))}
          </ol>
          <label className="button">
            <Upload aria-hidden="true" />
            {t("Upload updates (.msu, .exe)")}
            <input
              type="file"
              accept=".msu,.exe"
              multiple
              hidden
              onChange={(e) => {
                upload([...(e.target.files ?? [])]);
                e.target.value = "";
              }}
            />
          </label>
        </>
      )}
      <Msg msg={msg} />
    </fieldset>
  );
}

function ProfileEditor({
  l,
  f,
  setF,
  save,
}: {
  l: Lookup;
  f: ProfileForm;
  setF: (f: ProfileForm | null) => void;
  save: () => void;
}) {
  const live = l.images.filter((i) => !i.retired_at);
  const img = l.images.find((i) => i.id === f.image_id);
  const linux = img && img.os_family !== "windows";
  const bootcOk = img?.os_family === "fedora" || img?.os_family === "rocky";
  const preset = BOOTC_PRESETS.some((b) => b.image === f.bootc_image)
    ? f.bootc_image
    : f.bootc_image
      ? "custom"
      : "";
  // The administrator the group's policies make, for this platform.
  const platform = img?.os_family === "windows" ? "windows" : "linux";
  const [managed, setManaged] = useState<string | null | undefined>(undefined);
  useEffect(() => {
    let live = true;
    setManaged(undefined);
    api
      .get<{ name: string | null }>(
        `/boot/managed-admin?platform=${platform}${f.device_group_id ? `&device_group_id=${f.device_group_id}` : ""}`,
      )
      .then(
        (v) => live && setManaged(v.name),
        () => undefined,
      );
    return () => {
      live = false;
    };
  }, [platform, f.device_group_id]);
  const setAcc = (i: number, a: Partial<Account>) =>
    setF({
      ...f,
      accounts: f.accounts.map((x, j) => (j === i ? { ...x, ...a } : x)),
    });
  return (
    <div className="profile-editor">
      <h3>
        {f.id ? t("Edit {name}", { name: f.name }) : t("New boot profile")}
      </h3>
      <fieldset>
        <legend>{t("What to install")}</legend>
        <label className="field-label">
          {t("Name")}
          <input
            value={f.name}
            placeholder={t("Office PCs")}
            onChange={(e) => setF({ ...f, name: e.target.value })}
          />
        </label>
        <div className="field-label">{t("Boot image")}</div>
        {live.length === 0 ? (
          <p className="hint">
            {t("Add a boot image first, on the Boot images tab.")}
          </p>
        ) : (
          <div className="profile-tiles" role="radiogroup">
            {live.map((i) => {
              const os = osOf(i);
              return (
                <button
                  key={i.id}
                  type="button"
                  role="radio"
                  aria-checked={f.image_id === i.id}
                  className={
                    f.image_id === i.id
                      ? "profile-tile selected"
                      : "profile-tile"
                  }
                  onClick={() =>
                    setF({
                      ...f,
                      image_id: i.id,
                      // Only Anaconda installers deploy container images.
                      bootc_image: ["fedora", "rocky"].includes(i.os_family)
                        ? f.bootc_image
                        : "",
                    })
                  }
                >
                  <PlatformIcon platform={os.platform} size={22} />
                  <span className="profile-tile-text">
                    <b>{os.label}</b>
                    <span className="hint">{i.name}</span>
                  </span>
                  {f.image_id === i.id && (
                    <Check
                      className="profile-tile-check"
                      size={16}
                      aria-hidden="true"
                    />
                  )}
                </button>
              );
            })}
          </div>
        )}
      </fieldset>
      {bootcOk && (
        <fieldset>
          <legend>{t("Container image")}</legend>
          <div className="form-grid">
            <label>
              {t("Image-based OS")}
              <select
                value={preset}
                onChange={(e) =>
                  setF({
                    ...f,
                    bootc_image:
                      e.target.value === "custom"
                        ? f.bootc_image || "ghcr.io/" // i18n-ignore
                        : e.target.value,
                  })
                }
              >
                {img?.os_family === "rocky" && (
                  <option value="">{t("None: install packages")}</option>
                )}
                {img?.os_family === "fedora" && !f.bootc_image && (
                  <option value="">{t("Choose one")}</option>
                )}
                {BOOTC_PRESETS.map((b) => (
                  <option key={b.image} value={b.image}>
                    {b.label}
                  </option>
                ))}
                <option value="custom">{t("Other container image")}</option>
              </select>
            </label>
            {preset === "custom" && (
              <label>
                {t("Image reference")}
                <input
                  className="mono"
                  placeholder="quay.io/fedora/fedora-bootc:45" /* i18n-ignore */
                  value={f.bootc_image}
                  onChange={(e) => setF({ ...f, bootc_image: e.target.value })}
                />
              </label>
            )}
          </div>
          <p className="hint">
            {t(
              "The installer deploys this bootc container image from its registry, so machines need to reach it. Later updates come from the same image and check its signature.",
            )}
          </p>
        </fieldset>
      )}
      {img?.os_family === "windows" && (
        <WindowsFields f={f} setF={setF} legacy={windowsLegacy(img.version)} />
      )}
      <fieldset>
        <legend>{t("Where it goes")}</legend>
        <div className="form-grid">
          <label>
            {t("Device group")}
            <select
              value={f.device_group_id}
              onChange={(e) => setF({ ...f, device_group_id: e.target.value })}
            >
              <option value="">{t("None")}</option>
              {l.groups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            {t("Host name rule")}
            <input
              placeholder={HOST_RULE_EXAMPLE}
              value={f.hostname}
              onChange={(e) => setF({ ...f, hostname: e.target.value })}
            />{" "}
            {/* i18n-ignore */}
          </label>
        </div>
        <p className="hint">
          {t(
            "The group's policies install the apps and settings after the agent enrolls. {serial} in the host name rule is replaced by the machine's serial number.",
          )}
        </p>
      </fieldset>
      <fieldset>
        <legend>{t("Install settings")}</legend>
        <div className="form-grid">
          <label>
            {t("Time zone")}
            <input
              value={f.timezone}
              onChange={(e) => setF({ ...f, timezone: e.target.value })}
            />
          </label>
          <label>
            {t("Locale")}
            <input
              value={f.locale}
              onChange={(e) => setF({ ...f, locale: e.target.value })}
            />
          </label>
          <label>
            {t("Keyboard")}
            <input
              value={f.keyboard}
              onChange={(e) => setF({ ...f, keyboard: e.target.value })}
            />
          </label>
          {linux && (
            <label className="check">
              <input
                type="checkbox"
                checked={f.ssh_server}
                onChange={(e) => setF({ ...f, ssh_server: e.target.checked })}
              />
              {t("Install the SSH server (Linux)")}
            </label>
          )}
          {linux && (
            <label className="check">
              <input
                type="checkbox"
                checked={f.serial_console}
                onChange={(e) => setF({ ...f, serial_console: e.target.checked })}
              />
              {t("Serial console on the first serial port, for Proxmox VE and other hosts (Linux)")}
            </label>
          )}
        </div>
      </fieldset>
      <fieldset>
        <legend>{t("Local accounts")}</legend>
        <label className="check">
          <input
            type="checkbox"
            checked={f.managed_admin}
            onChange={(e) => setF({ ...f, managed_admin: e.target.checked })}
          />
          {managed
            ? t("Make the administrator of the group's policies: {name}", { name: managed })
            : t("Make the administrator of the group's policies")}
        </label>
        {f.managed_admin && managed === null && (
          <p className="error">
            {t(
              "No policy of this device group makes a local administrator, so none is created: nothing would ever set its password. Add a Credential rotation setting that creates the account to a policy of the group.",
            )}
          </p>
        )}
        {f.accounts.length > 0 && (
          <table className="account-rows">
            <thead>
              <tr>
                <th>{t("User name")}</th>
                <th>{t("Full name")}</th>
                <th>{t("Administrator")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {f.accounts.map((a, i) => (
                <tr key={i}>
                  <td>
                    <input
                      value={a.name}
                      placeholder={ACCOUNT_EXAMPLE}
                      onChange={(e) => setAcc(i, { name: e.target.value })}
                    />{" "}
                    {/* i18n-ignore */}
                  </td>
                  <td>
                    <input
                      value={a.full_name ?? ""}
                      placeholder={t("IT Admin")}
                      onChange={(e) => setAcc(i, { full_name: e.target.value })}
                    />
                  </td>
                  <td>
                    <input
                      type="checkbox"
                      aria-label={t("Administrator")}
                      checked={!!a.admin}
                      onChange={(e) => setAcc(i, { admin: e.target.checked })}
                    />
                  </td>
                  <td>
                    <button
                      className="icon-only"
                      title={t("Remove")}
                      onClick={() =>
                        setF({
                          ...f,
                          accounts: f.accounts.filter((_, j) => j !== i),
                        })
                      }
                    >
                      <X aria-hidden="true" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <button
          onClick={() =>
            setF({
              ...f,
              accounts: [
                ...f.accounts,
                { name: "", full_name: "", admin: f.accounts.length === 0 && !f.managed_admin },
              ],
            })
          }
        >
          <UserPlus aria-hidden="true" />
          {t("Add account")}
        </button>
        <p className="hint">
          {t(
            "No passwords are set at install. The administrator account's password is set and escrowed by the credential vault once the agent enrolls; other accounts choose theirs at first sign-in.",
          )}
        </p>
      </fieldset>
      <div className="row">
        <button
          className="primary"
          disabled={!f.name || !f.image_id}
          onClick={save}
        >
          <Check aria-hidden="true" />
          {f.id ? t("Save profile") : t("Create profile")}
        </button>
        <button onClick={() => setF(null)}>{t("Cancel")}</button>
      </div>
    </div>
  );
}

// ---- boot images ----

/** An ISO in the server's boot image folder (`GET /boot/folder`). */
interface FolderFile {
  path: string;
  size: number;
  os_family?: string | null;
  last?: { status: string; error?: string | null } | null;
}
interface Folder {
  configured: boolean;
  error?: string | null;
  files: FolderFile[];
  truncated: boolean;
}

/** ISOs the server's admin mounted (MDM_BOOT_IMAGE_DIR): added without uploading them. */
function ImageFolder({ onAdded }: { onAdded: () => void }) {
  const [folder, , reload] = useLoad<Folder>("/boot/folder");
  const [filter, setFilter] = useState("");
  const [families, setFamilies] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<Flash>(null);
  const copying = (folder?.files ?? []).filter(
    (f) => f.last?.status === "downloading",
  ).length;
  // Copies run on the server: look again while there is one, and refresh the images after it.
  const before = useRef(0);
  useEffect(() => {
    if (copying < before.current) onAdded();
    before.current = copying;
    if (!copying) return;
    const timer = setInterval(reload, 3000);
    return () => clearInterval(timer);
  }, [copying]);
  if (!folder?.configured) return null;
  const add = async (f: FolderFile) => {
    try {
      await api.post("/boot/folder", {
        path: f.path,
        os_family: families[f.path] || f.os_family || undefined,
      });
      setMsg(null);
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const shown = folder.files.filter((f) =>
    f.path.toLowerCase().includes(filter.trim().toLowerCase()),
  );
  return (
    <>
      <h3>{t("From the server's folder")}</h3>
      <p className="hint">
        {t(
          "Installation ISOs in the folder your server's administrator connected. Adding one copies it into MyDM and checks it; the folder isn't changed.",
        )}
      </p>
      {folder.error ? (
        <Note tone="bad">
          {t("The server can't read the folder: {error}", {
            error: folder.error,
          })}
        </Note>
      ) : (
        <>
          <input
            type="search"
            aria-label={t("Find an ISO")}
            placeholder={t("Find an ISO")}
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          {shown.length === 0 ? (
            <Empty icon={Disc3}>{t("No ISO files found.")}</Empty>
          ) : (
            <div
              className="table-scroll"
              style={{ maxHeight: "24rem", overflow: "auto" }}
            >
              <table>
                <thead>
                  <tr>
                    <th>{t("File")}</th>
                    <th>{t("Size")}</th>
                    <th>{t("OS")}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {shown.map((f) => {
                    const family = families[f.path] ?? f.os_family ?? "";
                    const state = f.last?.status;
                    return (
                      <tr key={f.path}>
                        <td style={{ overflowWrap: "anywhere" }}>
                          {f.path}
                          {state === "failed" && (
                            <p className="hint">
                              {t("Not added: {error}", {
                                error: f.last?.error ?? "",
                              })}
                            </p>
                          )}
                        </td>
                        <td>
                          {t("{size} GB", { size: (f.size / 1e9).toFixed(2) })}
                        </td>
                        <td>
                          <select
                            aria-label={t("OS")}
                            value={family}
                            onChange={(e) =>
                              setFamilies({
                                ...families,
                                [f.path]: e.target.value,
                              })
                            }
                          >
                            <option value="">{t("Choose…")}</option>
                            <FamilyOptions />
                          </select>
                        </td>
                        <td>
                          {state === "downloading" ? (
                            <Status value="queued" label={t("Copying…")} />
                          ) : (
                            <button disabled={!family} onClick={() => add(f)}>
                              <Plus aria-hidden="true" />
                              {state === "added" ? t("Add again") : t("Add")}
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          {folder.truncated && (
            <p className="hint">
              {t("The folder has more ISO files than can be listed here.")}
            </p>
          )}
        </>
      )}
      <Msg msg={msg} />
    </>
  );
}

/** The operating systems a boot image can be. */
function FamilyOptions() {
  return (
    <>
      <option value="ubuntu">Ubuntu</option> {/* i18n-ignore */}
      <option value="rocky">{t("Rocky / Alma / RHEL")}</option>
      <option value="fedora">
        {t("Fedora netinstall (Bazzite and other bootc images)")}
      </option>
      <option value="debian">Debian</option> {/* i18n-ignore */}
      <option value="windows">{t("Windows 10 / 11")}</option>
    </>
  );
}

function Images({ images, reload }: { images: Image[]; reload: () => void }) {
  const [f, setF] = useState({
    name: "",
    os_family: "ubuntu",
    version: "",
    sha256: "",
    arch: "",
  });
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState(false);
  const setArch = async (i: Image, arch: string) => {
    try {
      await api.patch(`/boot/images/${i.id}`, { arch: arch || null });
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const upload = async (file?: File) => {
    if (!file) return;
    setBusy(true);
    setMsg(t("Uploading {name}…", { name: file.name }));
    try {
      const b = await api.upload<{ sha256: string }>("/content", file);
      setF({
        ...f,
        sha256: b.sha256,
        name: f.name || file.name.replace(/\.iso$/i, ""),
      });
      setMsg(
        t("Uploaded {name}. Check the details and add it.", {
          name: file.name,
        }),
      );
    } catch (e) {
      setMsg(fail(e));
    }
    setBusy(false);
  };
  const add = async () => {
    try {
      await api.post("/boot/images", {
        ...f,
        version: f.version || undefined,
        arch: f.arch || undefined,
      });
      setMsg(t("Added {name}.", { name: f.name }));
      setF({
        name: "",
        os_family: "ubuntu",
        version: "",
        sha256: "",
        arch: "",
      });
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const live = images.filter((i) => !i.retired_at);
  return (
    <Section title={t("Boot images")} icon={Disc3}>
      {live.length === 0 ? (
        <Empty icon={Disc3}>
          {t(
            "No boot images yet. Upload the vendor's installation ISO: Ubuntu live-server, Rocky/Alma/RHEL DVD, Fedora netinstall (for Bazzite), or Windows 10/11.",
          )}
        </Empty>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("Name")}</th>
              <th>{t("OS")}</th>
              <th>{t("Processor")}</th>
              <th>{t("Size")}</th>
              <th>SHA-256</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {live.map((i) => {
              const os = osOf(i);
              return (
                <tr key={i.id}>
                  <td>{i.name}</td>
                  <td>
                    <span className="profile-name">
                      <PlatformIcon platform={os.platform} size={14} />
                      {os.label}
                    </span>
                  </td>
                  <td>
                    <select
                      aria-label={t("Processor")}
                      value={i.arch ?? ""}
                      onChange={(e) => setArch(i, e.target.value)}
                    >
                      <option value="">{t("any processor")}</option>
                      <option value="x86_64">{archLabel("x86_64")}</option>
                      <option value="aarch64">{archLabel("aarch64")}</option>
                      <option value="i686">{archLabel("i686")}</option>
                    </select>
                  </td>
                  <td>{t("{size} GB", { size: (i.size / 1e9).toFixed(2) })}</td>
                  <td className="mono">{i.sha256.slice(0, 16)}…</td>
                  <td>
                    <button
                      className="icon-only"
                      title={t("Retire")}
                      onClick={async () => {
                        await api
                          .del(`/boot/images/${i.id}`)
                          .catch((e) => setMsg(fail(e)));
                        reload();
                      }}
                    >
                      <Trash2 aria-hidden="true" />
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      <ImageFolder onAdded={reload} />
      <h3>{t("Add a boot image")}</h3>
      <div className="row">
        <label className="button">
          <Upload aria-hidden="true" />
          {t("Upload an ISO")}
          <input
            type="file"
            accept=".iso"
            hidden
            disabled={busy}
            onChange={(e) => upload(e.target.files?.[0])}
          />
        </label>
        <input
          placeholder={t("Name")}
          value={f.name}
          onChange={(e) => setF({ ...f, name: e.target.value })}
        />
        <select
          value={f.os_family}
          onChange={(e) => setF({ ...f, os_family: e.target.value })}
        >
          <FamilyOptions />
        </select>
        <input
          placeholder={t("Version")}
          value={f.version}
          onChange={(e) => setF({ ...f, version: e.target.value })}
        />
        <select
          aria-label={t("Processor")}
          value={f.arch}
          onChange={(e) => setF({ ...f, arch: e.target.value })}
        >
          <option value="">{t("Processor: read from the ISO")}</option>
          <option value="x86_64">{archLabel("x86_64")}</option>
          <option value="aarch64">{archLabel("aarch64")}</option>
          <option value="i686">{archLabel("i686")}</option>
        </select>
        <button
          className="primary"
          disabled={!f.sha256 || !f.name}
          onClick={add}
        >
          <Plus aria-hidden="true" />
          {t("Add image")}
        </button>
      </div>
      <Msg msg={msg} />
    </Section>
  );
}

// ---- hardware ----

function Hardware({ l, canManage }: { l: Lookup; canManage: boolean }) {
  const [hosts, err, reload] = useLoad<Host[]>("/boot/hosts");
  const assign = useAssign(l, hosts ?? [], reload);
  const [f, setF] = useState({
    serial: "",
    mac: "",
    profile_id: "",
    hostname: "",
  });
  const [msg, setMsg] = useState<Flash>(null);
  const live = l.profiles.filter((p) => !p.retired_at);
  const register = async () => {
    try {
      await api.post("/boot/hosts", {
        serial: f.serial || undefined,
        macs: f.mac ? [f.mac] : [],
        profile_id: f.profile_id || undefined,
        hostname: f.hostname || undefined,
      });
      setMsg(
        t(
          "Registered. Its next network boot installs with the profile, with nobody at the keyboard.",
        ),
      );
      setF({ serial: "", mac: "", profile_id: "", hostname: "" });
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section title={t("Hardware")} icon={HardDrive}>
      {err && <Note tone="bad">{err}</Note>}
      {canManage && assign.panel}
      {!hosts || hosts.length === 0 ? (
        <Empty icon={HardDrive}>
          {t("No machine has booted from the network yet.")}
        </Empty>
      ) : (
        <table>
          <thead>
            <tr>
              {canManage && <th>{assign.tickAll}</th>}
              <th>{t("Machine")}</th>
              <th>{t("Network")}</th>
              <th>{t("Device")}</th>
              <th>{t("Boot profile")}</th>
              <th>{t("Reinstall armed")}</th>
              <th>{t("Last boot")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {hosts.map((h) => (
              <tr key={h.id}>
                {canManage && <td>{assign.tick(h)}</td>}
                <td>
                  <MachineCell h={h} />
                </td>
                <td>
                  <NetworkLines n={h.network} />
                </td>
                <td>
                  <DeviceLink h={h} />
                </td>
                <td>
                  {knownProfile(h) && (
                    <div>
                      <ProfileName l={l} id={knownProfile(h)} />
                      <div className="hint">
                        {!h.profile_id
                          ? t("from its last install")
                          : h.registered && !h.device
                            ? t("installs at its next network boot")
                            : t("used when you reinstall it")}
                      </div>
                    </div>
                  )}
                  {canManage ? assign.button(h, true) : !knownProfile(h) && "—"}
                </td>
                <td>
                  {h.reinstall_until && new Date(h.reinstall_until) > new Date()
                    ? t("until {time}", { time: when(h.reinstall_until) })
                    : "—"}
                </td>
                <td>
                  {when(h.last_boot_at)}{" "}
                  {h.last_ip && <span className="hint">{h.last_ip}</span>}
                </td>
                <td>
                  <button
                    className="icon-only"
                    title={t("Forget")}
                    onClick={async () => {
                      await api
                        .del(`/boot/hosts/${h.id}`)
                        .catch((e) => setMsg(fail(e)));
                      reload();
                    }}
                  >
                    <Trash2 aria-hidden="true" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>{t("Register hardware in advance")}</h3>
      <p className="hint">
        {t(
          "A registered machine installs at its next network boot with nobody at the keyboard. Use it for machines you have unpacked and wired but not started.",
        )}
      </p>
      <div className="row">
        <input
          placeholder={t("Serial number")}
          value={f.serial}
          onChange={(e) => setF({ ...f, serial: e.target.value })}
        />
        <input
          placeholder={t("or MAC address")}
          value={f.mac}
          onChange={(e) => setF({ ...f, mac: e.target.value })}
        />
        <select
          value={f.profile_id}
          onChange={(e) => setF({ ...f, profile_id: e.target.value })}
        >
          <option value="">{t("Boot profile…")}</option>
          {live.map((p) => (
            <option key={p.id} value={p.id}>
              {profileOption(l, p)}
            </option>
          ))}
        </select>
        <input
          placeholder={t("Host name (optional)")}
          value={f.hostname}
          onChange={(e) => setF({ ...f, hostname: e.target.value })}
        />
        <button
          className="primary"
          disabled={!(f.serial || f.mac) || !f.profile_id}
          onClick={register}
        >
          <Plus aria-hidden="true" />
          {t("Register")}
        </button>
      </div>
      <Msg msg={msg} />
      {canManage && <HardwareImport profiles={live} onDone={reload} />}
    </Section>
  );
}

// ---- enrollment codes ----

/** Ready-made lifetimes for a code, in hours (the API allows 1 to 168). */
const LIFETIMES = [1, 8, 24, 72, 168];

function lifetimeLabel(h: number): string {
  return h < 24
    ? tn(h, "{n} hour", "{n} hours")
    : tn(h / 24, "{n} day", "{n} days");
}

/** Where a code stands: still usable, used up, expired or revoked. */
export function codeState(
  c: Code,
  now = new Date(),
): "active" | "used" | "expired" | "revoked" {
  if (c.revoked_at) return "revoked";
  if (c.use_count >= c.max_uses) return "used";
  if (new Date(c.expires_at) <= now) return "expired";
  return "active";
}

/** Opens a printable card with the code and what to do at the machine. */
function printCard(code: string, profile: string, os: string, expires: string) {
  const w = window.open("", "_blank", "width=480,height=440");
  if (!w) return;
  const esc = (s: string) =>
    s.replace(
      /[&<>"]/g,
      (c) =>
        ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c] ?? c,
    );
  w.document.write(
    `<!doctype html><meta charset="utf-8"><title>${esc(t("Enrollment code"))}</title>` +
      `<body style="font-family:system-ui,sans-serif;padding:24px;color:#111;background:#fff">` +
      `<div style="border:2px solid #111;border-radius:12px;padding:20px;max-width:380px">` +
      `<div style="font-size:14px">${esc(t("MyDM network install"))}</div>` +
      `<div style="font:600 30px ui-monospace,monospace;letter-spacing:3px;margin:12px 0">${esc(code)}</div>` +
      `<div style="font-size:14px">${esc(t("Installs {profile} ({os}). Valid until {time}.", { profile, os, time: expires }))}</div>` +
      `<ol style="font-size:14px;padding-left:20px">` +
      `<li>${esc(t("Start the machine from the network (PXE)."))}</li>` +
      `<li>${esc(t("At the MyDM menu choose Install: enter an enrolment code."))}</li>` +
      `<li>${esc(t("Type the code. The disk is erased and the install starts."))}</li>` +
      `</ol></div><script>window.print()</script></body>`,
  );
  w.document.close();
}

function Codes({ l }: { l: Lookup }) {
  const [codes, , reload] = useLoad<Code[]>("/boot/codes");
  const [f, setF] = useState({
    profile_id: "",
    max_uses: 1,
    hours: 24,
    description: "",
  });
  const [shown, setShown] = useState<{
    code: string;
    profile_id: string;
    expires_at: string;
    max_uses: number;
  } | null>(null);
  const [copied, setCopied] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const create = async () => {
    try {
      const r = await api.post<{ code: string; expires_at: string }>(
        "/boot/codes",
        { ...f, description: f.description || undefined },
      );
      setShown({
        code: r.code,
        profile_id: f.profile_id,
        expires_at: r.expires_at,
        max_uses: f.max_uses,
      });
      setCopied(false);
      setMsg(null);
      setF({ ...f, description: "" });
      reload();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const order = { active: 0, used: 1, expired: 2, revoked: 3 };
  const list = [...(codes ?? [])].sort(
    (a, b) =>
      order[codeState(a)] - order[codeState(b)] ||
      b.expires_at.localeCompare(a.expires_at),
  );
  const shownProfile = l.profiles.find((p) => p.id === shown?.profile_id);
  const shownOs = profileOs(l, shownProfile).label;
  return (
    <>
      <Section title={t("New enrollment code")} icon={KeyRound}>
        <p className="hint">
          {t(
            "Someone at the machine types the code at the boot menu instead of waiting for an approval. The code decides what is installed: its boot profile's OS and group. Codes are shown once.",
          )}
        </p>
        {shown && (
          <div className="code-card">
            <div className="code-card-main">
              <PlatformIcon
                platform={profileOs(l, shownProfile).platform}
                size={28}
              />
              <div>
                <div className="code-value mono">{shown.code}</div>
                <div className="hint">
                  {tn(
                    shown.max_uses,
                    "{profile} ({os}) · one machine · until {time}",
                    "{profile} ({os}) · up to {n} machines · until {time}",
                    {
                      profile: shownProfile?.name ?? "—",
                      os: shownOs,
                      time: when(shown.expires_at),
                    },
                  )}
                </div>
              </div>
            </div>
            <div className="row">
              <button
                onClick={async () => {
                  await navigator.clipboard
                    ?.writeText(shown.code)
                    .catch(() => undefined);
                  setCopied(true);
                }}
              >
                <Copy aria-hidden="true" />
                {copied ? t("Copied") : t("Copy")}
              </button>
              <button
                onClick={() =>
                  printCard(
                    shown.code,
                    shownProfile?.name ?? "",
                    shownOs,
                    when(shown.expires_at),
                  )
                }
              >
                <Printer aria-hidden="true" />
                {t("Print card")}
              </button>
              <button
                className="icon-only"
                title={t("Hide")}
                onClick={() => setShown(null)}
              >
                <X aria-hidden="true" />
              </button>
            </div>
            <p className="hint">
              {t(
                "At the boot menu choose Install: enter an enrolment code, then type the code. It is not shown again.",
              )}
            </p>
          </div>
        )}
        <div className="field-label">{t("Boot profile")}</div>
        <ProfileTiles
          l={l}
          value={f.profile_id}
          onChange={(id) => setF({ ...f, profile_id: id })}
        />
        <div className="form-grid">
          <label>
            {t("Machines it may install")}
            <input
              type="number"
              min={1}
              max={500}
              value={f.max_uses}
              onChange={(e) =>
                setF({
                  ...f,
                  max_uses: Math.max(
                    1,
                    Math.min(500, Number(e.target.value) || 1),
                  ),
                })
              }
            />
          </label>
          <label>
            {t("Valid for")}
            <select
              value={f.hours}
              onChange={(e) => setF({ ...f, hours: Number(e.target.value) })}
            >
              {LIFETIMES.map((h) => (
                <option key={h} value={h}>
                  {lifetimeLabel(h)}
                </option>
              ))}
            </select>
          </label>
          <label>
            {t("Description (optional)")}
            <input
              placeholder={t("Second floor PCs")}
              value={f.description}
              onChange={(e) => setF({ ...f, description: e.target.value })}
            />
          </label>
        </div>
        <div className="row">
          <button className="primary" disabled={!f.profile_id} onClick={create}>
            <Plus aria-hidden="true" />
            {t("Create code")}
          </button>
        </div>
        <Msg msg={msg} />
      </Section>
      <Section title={t("Enrollment codes")} icon={ListChecks}>
        {list.length === 0 ? (
          <Empty icon={KeyRound}>{t("No enrollment codes yet.")}</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>{t("Boot profile")}</th>
                <th>{t("Description")}</th>
                <th>{t("Used")}</th>
                <th>{t("Expires")}</th>
                <th>{t("Status")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {list.map((c) => {
                const state = codeState(c);
                return (
                  <tr key={c.id}>
                    <td>
                      <ProfileName l={l} id={c.profile_id} />
                    </td>
                    <td>{c.description ?? ""}</td>
                    <td>
                      <div className="use-bar" aria-hidden="true">
                        <span
                          style={{
                            width: `${Math.min(100, (100 * c.use_count) / Math.max(1, c.max_uses))}%`,
                          }}
                        />
                      </div>
                      <span className="hint">
                        {t("{used} of {max}", {
                          used: c.use_count,
                          max: c.max_uses,
                        })}
                      </span>
                    </td>
                    <td>{when(c.expires_at)}</td>
                    <td>
                      <Status
                        value={
                          state === "used"
                            ? "done"
                            : state === "expired"
                              ? "disabled"
                              : state
                        }
                        label={
                          {
                            active: t("Active"),
                            used: t("Used up"),
                            expired: t("Expired"),
                            revoked: t("Revoked"),
                          }[state]
                        }
                      />
                    </td>
                    <td>
                      {state === "active" && (
                        <button
                          className="icon-only"
                          title={t("Revoke")}
                          onClick={async () => {
                            await api
                              .del(`/boot/codes/${c.id}`)
                              .catch((e) => setMsg(fail(e)));
                            reload();
                          }}
                        >
                          <Trash2 aria-hidden="true" />
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </Section>
    </>
  );
}

// ---- device page ----

/** Reinstall a Windows or Linux device at its next network boot, back to its last known state. */
export function DeviceReinstall({
  deviceId,
  platform,
  canManage,
}: {
  deviceId: string;
  platform: string;
  canManage: boolean;
}) {
  const [profiles] = useLoad<Profile[]>("/boot/profiles");
  const [images] = useLoad<Image[]>("/boot/images");
  const [groups] = useLoad<Group[]>("/device-groups");
  const [hosts, , reloadHosts] = useLoad<Host[]>("/boot/hosts");
  const [profile, setProfile] = useState("");
  const [msg, setMsg] = useState<Flash>(null);
  const l: Lookup = {
    profiles: profiles ?? [],
    images: images ?? [],
    groups: groups ?? [],
  };
  const host = hosts?.find((h) => (h.device?.id ?? h.device_id) === deviceId);
  const armed =
    host?.reinstall_until && new Date(host.reinstall_until) > new Date();
  const last = l.profiles.find(
    (p) => p.id === knownProfile(host) && !p.retired_at,
  );
  const choice = profile || (last?.id ?? "");
  const assign = async () => {
    try {
      const r = await api.post<AssignResult>("/boot/hosts/assign", {
        profile_id: choice,
        device_ids: [deviceId],
      });
      setMsg(
        r.refused.length > 0
          ? fail(new Error(r.refused[0].reason))
          : t(
              "Boot profile assigned. Nothing is installed until you choose Reinstall.",
            ),
      );
      reloadHosts();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const arm = async () => {
    if (
      !confirm(
        t(
          "At its next network boot this device's disk is erased and its OS reinstalled. Its group, name, policies, apps and accounts come back; user files do not. Continue?",
        ),
      )
    )
      return;
    try {
      await api.post(`/devices/${deviceId}/reinstall`, {
        profile_id: choice || undefined,
      });
      setMsg(
        t(
          "Armed for 24 hours. Start the device from the network (PXE) to reinstall it.",
        ),
      );
      reloadHosts();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const disarm = async () => {
    try {
      await api.del(`/devices/${deviceId}/reinstall`);
      setMsg(t("Cancelled. The device boots its own disk."));
      reloadHosts();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <>
      <p className="hint">
        {t(
          "Erase this device and install it again from the network. It comes back in the same group under the same name, and the agent puts back its policies, apps and accounts. User files are not restored.",
        )}
      </p>
      {armed ? (
        <div className="row">
          <Status
            value="pending"
            label={t("Reinstall armed until {time}", {
              time: when(host?.reinstall_until),
            })}
          />
          <button onClick={disarm}>
            <Ban aria-hidden="true" />
            {t("Cancel reinstall")}
          </button>
        </div>
      ) : (
        <>
          <div className="field-label">
            {!last
              ? t("Boot profile")
              : host?.profile_id
                ? t("Boot profile (assigned: {name})", {
                    name: profileOption(l, last),
                  })
                : t("Boot profile (last time: {name})", {
                    name: profileOption(l, last),
                  })}
          </div>
          {/* Same OS family only: the device keeps its record, so it can't change platform. */}
          <ProfileTiles
            l={l}
            value={choice}
            onChange={setProfile}
            host={host}
            only={(p) =>
              (imageOf(l, p)?.os_family === "windows") ===
              (platform === "windows")
            }
          />
          <div className="row">
            {canManage && (
              <button
                disabled={!choice || choice === host?.profile_id}
                onClick={assign}
              >
                <Check aria-hidden="true" />
                {t("Assign without reinstalling")}
              </button>
            )}
            <button className="danger" onClick={arm}>
              <RotateCcw aria-hidden="true" />
              {t("Reinstall at next network boot")}
            </button>
          </div>
        </>
      )}
      <Msg msg={msg} />
    </>
  );
}
