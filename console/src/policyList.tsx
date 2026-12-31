// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The one list of a policy's page (docs/design/app-version-choices.md, "One list"): its apps, the apps
// that wait for an approved version, and its other settings, each with where it stands (live, changed,
// new, removed). Rows open to change what they do; several ticked apps change at once.
import { useEffect, useState, type ReactNode } from "react";
import { AppWindow, Check, ChevronDown, ExternalLink, Hourglass, Pause, Play, Plus, SlidersHorizontal, Trash2, Undo2, Users, Zap } from "lucide-react";
import { api, type Setting } from "./api";
import { AppIcon } from "./appIcon";
import { ElevationChoice, elevationOf, ElevationMark, isElevation, withElevation } from "./appElevation";
import { asked, ChoiceField, choicesFor, choicesOf, choiceTitle, instead, madeChoices, unconfirmed, withChoices, type AppChoices, type ChoiceKey } from "./appChoices";
import type { CatalogApp } from "./apps";
import { ruleLine } from "./approvalFollow";
import { installOnlySource } from "./appUpdates";
import { PackageName } from "./feedPackage";
import { t, tn } from "./i18n";
import { useKeptFlag } from "./place";
import { fail, Msg, type Flash } from "./pages";
import { appModeLabel, appOfSetting, waitingApps, waitingState, type Waiting } from "./policyApps";
import { choiceMode, missingLabel, modeHint, ModeChoice, modeOf, ModeTable, modesFor, SettingChoice, shortSummary, withMode, type AppMode } from "./policyAppRow";
import { canonical } from "./policyMerge";
import { RowMenu, type MenuItem } from "./rowMenu";
import { Dialog } from "./trackedApps";
import { Empty, InnerLink, Note, platformLabel, Section, Status } from "./ui";

/** Where a setting of the editor stands beside the latest published version. */
export type EntryState = "live" | "changed" | "new";

/** Whether two settings are the same entry: the same catalog app, whatever the policy does with it, or
 * the same type and id. */
export function sameEntry(a: Setting, b: Setting, catalog: CatalogApp[]): boolean {
  const [x, y] = [appOfSetting(a, catalog)?.id, appOfSetting(b, catalog)?.id];
  if (x || y) return x === y;
  return a.type === b.type && (a.id ?? "default") === (b.id ?? "default");
}

export function entryState(s: Setting, published: Setting[] | null, catalog: CatalogApp[], clean: (s: Setting) => Setting = (x) => x): EntryState {
  const before = published?.filter((p) => sameEntry(p, s, catalog)) ?? [];
  if (!before.length) return "new";
  const now = canonical(clean(s));
  return before.some((p) => canonical(clean(p)) === now) ? "live" : "changed";
}

/** What the published version has and the editor doesn't: devices keep it until the next version. */
export function removedEntries(settings: Setting[], published: Setting[] | null, catalog: CatalogApp[]): Setting[] {
  return (published ?? []).filter((p) => !settings.some((s) => sameEntry(p, s, catalog)));
}

function EntryStatus({ state, version }: { state: EntryState | "removed"; version?: number | null }) {
  const next = (version ?? 0) + 1;
  switch (state) {
    case "live":
      return <Status value="active" label={t("Live in v{version}", { version: version ?? "" })} />;
    case "changed":
      return <Status value="pending" label={t("Changed in v{version}", { version: next })} />;
    case "new":
      return <Status value="pending" label={t("New in v{version}", { version: next })} />;
    case "removed":
      return <Status value="failed" label={t("Removed in v{version}", { version: next })} />;
  }
}

/** One answer for several apps; what is left out isn't changed. */
export interface BulkAnswer {
  mode?: AppMode;
  choices: Partial<AppChoices>;
}

/** The setting with the answers it can take, and those it can't. */
export function answered(s: Setting, a: BulkAnswer, platform: string): { next: Setting; not: ("missing" | ChoiceKey)[] } {
  const not: ("missing" | ChoiceKey)[] = [];
  let next = s;
  if (a.mode && a.mode !== modeOf(s)) {
    if (modesFor(s).includes(a.mode)) next = withMode(s, a.mode);
    else not.push("missing");
  }
  const mode = choiceMode(next);
  const change: Partial<AppChoices> = {};
  // Another first answer has other defaults; a question left at "Don't change" keeps what it did.
  const was = choiceMode(s);
  if (was && mode && was !== mode) {
    const [old, now] = [choicesOf(s, was), choicesOf(next, mode)];
    for (const k of ["when_older", "when_newer"] as const) if (old[k] !== now[k] && choicesFor(was, [s.type]).includes(k) && choicesFor(mode, [next.type]).includes(k)) Object.assign(change, { [k]: old[k] });
  }
  for (const k of ["when_older", "when_newer", "when_uninstalled"] as const) {
    const v = a.choices[k];
    if (!v) continue;
    const can = choicesFor(mode, [next.type]).includes(k) && !instead(v, platform, [next.type]);
    // Going back deletes the app's data on Android: only when that was confirmed.
    if (!can || (platform === "android" && v === "restore" && !a.choices.android_data_loss)) not.push(k);
    else Object.assign(change, { [k]: v }, platform === "android" && v === "restore" ? { android_data_loss: true } : {});
  }
  return { next: Object.keys(change).length ? withChoices(next, mode, change) : next, not };
}

const questionTitle = (k: "missing" | ChoiceKey) => (k === "missing" ? t("When a device doesn't have the app") : choiceTitle(k));

type Picked = { key: string; app: CatalogApp; index?: number; add?: Waiting };

/** A waiting app as the setting it becomes, to ask what it can take. */
const asSetting = (app: CatalogApp, add: Waiting): Setting => {
  const mode = (add.mode ?? "install") as AppMode;
  const kind = app.sources?.[0]?.feed_kind;
  const type = app.platform === "android" ? "android.applications@1" : kind === "alpine" ? "linux.apk_package@1" : kind === "freebsd" ? "freebsd.pkg_package@1" : mode === "vm" ? "windows.vm_guest_app@1" : "desktop.applications@1";
  const s: Setting = { type, id: "default", value: type === "android.applications@1" ? { installType: "FORCE_INSTALLED" } : { action: "install" } };
  return withChoices(mode === "vm" ? s : withMode(s, mode), mode, add.choices ?? {});
};

const post = (app: CatalogApp, policy: string, mode: AppMode, leave: boolean, choices: Partial<AppChoices>) => api.post(`/apps/${app.id}/add-to-policy`, { policy_id: policy, mode, when_approved: true, leave_manual_copies: leave && (mode === "install" || mode === "upgrade"), ...choices });

/** Change what happens with the ticked apps: each question starts at "Don't change". */
function BulkChange({ picked, settings, onApply, onClose }: { picked: Picked[]; settings: Setting[]; onApply: (a: BulkAnswer) => void; onClose: () => void }) {
  const [a, setA] = useState<BulkAnswer>({ choices: {} });
  const platforms = [...new Set(picked.map((p) => p.app.platform))];
  const of = (p: Picked) => (p.add ? asSetting(p.app, p.add) : settings[p.index!]);
  const results = picked.map((p) => ({ p, ...answered(of(p), a, p.app.platform), before: of(p) }));
  const changed = results.filter((r) => canonical(r.next) !== canonical(r.before));
  const skipped = (["missing", "when_older", "when_newer", "when_uninstalled"] as const).map((k) => ({ k, apps: results.filter((r) => r.not.includes(k)).map((r) => `${r.p.app.name} (${platformLabel(r.p.app.platform)})`) })).filter((x) => x.apps.length);
  const mode = a.mode ?? "install";
  const now = changed.filter((r) => r.p.add).length;
  const next = changed.length - now;
  return (
    <Dialog title={tn(picked.length, "Change {n} app in this policy", "Change {n} apps in this policy")} onClose={onClose} wide>
      <p className="hint">{t("Only what you choose here changes. Everything else stays as it is for each app.")}</p>
      <fieldset className="choices version-choice">
        <legend>{questionTitle("missing")}</legend>
        <label>
          <input type="radio" name="bulk-missing" checked={!a.mode} onChange={() => setA({ ...a, mode: undefined })} />
          <span>
            <strong>{t("Don't change")}</strong>
          </span>
        </label>
        {(["upgrade", "store", "install"] as const).map((m) => (
          <label key={m}>
            <input type="radio" name="bulk-missing" checked={a.mode === m} onChange={() => setA({ ...a, mode: m })} />
            <span>
              <strong>{missingLabel(m)}</strong>
              <span className="small-text muted mode-hint">{modeHint(m)}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <div className="version-choices">
        {asked(mode).map((k) => (
          <ChoiceField key={k} k={k} mode={mode} platforms={platforms} androidApps={picked.filter((p) => p.app.platform === "android").map((p) => p.app.name)} made={a.choices} value={a.choices[k]} onChange={(c) => setA({ ...a, choices: { ...a.choices, ...c } })} unset />
        ))}
      </div>
      <ModeTable modes={["upgrade", "store", "install"]} value={a.mode} leave={false} choices={a.choices} platforms={platforms} unset />
      {skipped.map((x) => (
        <Note key={x.k}>{t("“{question}” stays as it is for: {apps}", { question: questionTitle(x.k), apps: x.apps.join(", ") })}</Note>
      ))}
      <p>
        {next > 0 && tn(next, "{n} app changes in the next version of this policy. Devices get it once you publish that version.", "{n} apps change in the next version of this policy. Devices get them once you publish that version.")}{" "}
        {now > 0 && tn(now, "{n} waiting app keeps the choice for when it is approved.", "{n} waiting apps keep the choice for when they are approved.")}
      </p>
      <div className="row">
        <button className="primary" disabled={!changed.length || unconfirmed(a.choices, platforms)} onClick={() => onApply(a)}>
          <Check size={16} aria-hidden="true" /> {tn(changed.length, "Change {n} app", "Change {n} apps")}
        </button>
        <button onClick={onClose}>{t("Cancel")}</button>
      </div>
    </Dialog>
  );
}

function AppName({ app, detail }: { app: CatalogApp; detail?: ReactNode }) {
  return (
    <>
      <AppIcon appId={app.id} sha={app.icon_sha256} size={28} />
      <div className="policy-app-name">
        <InnerLink href={`#/app/${app.id}`}>
          <strong>{app.name}</strong>
        </InnerLink>
        <div className="small-text">
          <PackageName app={app} />
        </div>
        {detail && <div className="small-text muted">{detail}</div>}
      </div>
    </>
  );
}

const Tick = ({ on, name, onChange }: { on: boolean; name: string; onChange: (on: boolean) => void }) => <input type="checkbox" className="row-tick" aria-label={t("Select {name}", { name })} checked={on} onChange={(e) => onChange(e.target.checked)} />;

const ChangeButton = ({ open, name, toggle }: { open: boolean; name: string; toggle: () => void }) => (
  <button aria-expanded={open} aria-label={t("Change {name}", { name })} onClick={toggle}>
    <SlidersHorizontal size={16} aria-hidden="true" /> {t("Change")}
  </button>
);

/** An app of the policy: what happens with it on devices, in a few words, and the form to change it. */
function AppRow({ s, app, platforms, state, version, tick, menu, onChange, children, elevation, canElevate, onElevation }: { s: Setting; app: CatalogApp; platforms: string[]; state: EntryState; version?: number | null; tick?: ReactNode; menu: MenuItem[]; onChange: (s: Setting) => void; children: ReactNode; elevation?: Setting; canElevate?: boolean; onElevation?: (s: Setting | null) => void }) {
  const [open, setOpen] = useState(false);
  const mode = choiceMode(s);
  const src = app.sources?.[0];
  const v = (s.value as { version?: string } | null)?.version;
  return (
    <>
      <div className="policy-app-row">
        {tick}
        <AppName app={app} detail={[v || src?.approved_version || app.latest_version_code, !src && t("Uploaded: no feed"), (src?.pending ?? 0) > 0 && tn(src!.pending, "{n} version waiting", "{n} versions waiting")].filter(Boolean).join(" · ")} />
        <span className="policy-app-does">
          {mode ? shortSummary(s) : appModeLabel(s.type)} <ElevationMark s={elevation} />
        </span>
        <span className="policy-app-state">
          <EntryStatus state={state} version={version} />
          {src?.halted_reason && <Status value="failed" label={t("Rollout paused")} />}
        </span>
        <span className="row policy-app-buttons">
          <ChangeButton open={open} name={app.name} toggle={() => setOpen(!open)} />
          <RowMenu label={t("More actions for {name}", { name: app.name })} items={menu} />
        </span>
      </div>
      {open && (
        <div className="mode-details">
          {src && <p className="hint">{ruleLine(src)}</p>}
          {mode && <SettingChoice s={s} platforms={platforms} onChange={onChange} />}
          {onElevation && app.platform === "windows" && mode === "install" && (s.type === "desktop.applications@1" || s.type === "windows.archive_app@1") && (
            <ElevationChoice app={app} current={elevation} canChange={!!canElevate} onChange={onElevation} />
          )}
          <details open={!mode}>
            <summary>{t("Advanced")}</summary>
            {children}
          </details>
        </div>
      )}
    </>
  );
}

/** An app that goes into the policy once a version is approved: what the policy then does with it can
 * be chosen now, and is kept with the waiting app. */
function WaitingRow({ app, add, tick, approve, save, remove }: { app: CatalogApp; add: Waiting; tick?: ReactNode; approve?: { run: () => void; blocked?: string }; save?: (mode: AppMode, leave: boolean, choices: Partial<AppChoices>) => Promise<boolean>; remove?: () => void }) {
  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState((add.mode ?? "install") as AppMode);
  const [choices, setChoices] = useState<Partial<AppChoices>>(add.choices ?? {});
  const [leave, setLeave] = useState(!!add.leave_manual_copies);
  const w = waitingState(app, add);
  // Nothing to approve here: the app's page says what to do.
  const review = !approve;
  const only = installOnlySource(app.sources?.[0]);
  const android = app.platform === "android";
  const type = asSetting(app, add).type;
  return (
    <>
      <div className="policy-app-row">
        {tick}
        <AppName
          app={app}
          detail={
            <>
              <Hourglass size={13} aria-hidden="true" /> {add.version ? t("waiting: {version}", { version: add.version }) : t("no version yet")}
            </>
          }
        />
        <span className="policy-app-does">{shortSummary(asSetting(app, add))}</span>
        <span className="policy-app-state">
          <Status value={w.value} label={w.label} />
        </span>
        <span className="row policy-app-buttons">
          {review && (
            <InnerLink className="button" title={t("Approval, quarantine and rollout per group")} href={`#/app/${app.id}`}>
              <ExternalLink size={16} aria-hidden="true" /> {t("Review")}
            </InnerLink>
          )}
          {approve && (
            <button disabled={!!approve.blocked} title={approve.blocked} onClick={approve.run}>
              <Check size={16} aria-hidden="true" /> {add.version_status === "ready" ? t("Approve") : t("Approve early")}
            </button>
          )}
          {save && <ChangeButton open={open} name={app.name} toggle={() => setOpen(!open)} />}
          <RowMenu label={t("More actions for {name}", { name: app.name })} items={[...(review ? [] : [{ label: t("Review"), icon: ExternalLink, title: t("Approval, quarantine and rollout per group"), run: () => (location.hash = `#/app/${app.id}`) }]), ...(remove ? [{ label: t("Don't add it to this policy"), icon: Trash2, run: remove }] : [])]} />
        </span>
        <div className="small-text muted mode-hint waiting-next">{[t("Not on devices yet."), w.until, w.next].filter(Boolean).join(" ")}</div>
      </div>
      {open && save && (
        <div className="mode-details">
          <ModeChoice modes={only ? ["install"] : add.mode === "vm" ? ["upgrade", "store", "install", "vm"] : ["upgrade", "store", "install"]} value={mode} onChange={setMode} platforms={[app.platform]} types={[type]} choices={choices} onChoices={setChoices} leave={leave} onLeave={only || android ? undefined : setLeave} />
          <div className="row">
            <button className="primary" disabled={unconfirmed(choices, [app.platform])} onClick={() => void save(mode, leave, choices).then((ok) => ok && setOpen(false))}>
              <Check size={16} aria-hidden="true" /> {t("Keep these choices")}
            </button>
            <span className="small-text muted">{t("Used when a version is approved. Nothing is published now.")}</span>
          </div>
        </div>
      )}
    </>
  );
}

/** A setting that isn't an app: closed until someone opens it, or the list beside goes to it. */
function OtherRow({ anchor, icon, title, tags, state, version, start, onRemove, children }: { anchor: string; icon: ReactNode; title: string; tags: ReactNode; state: EntryState; version?: number | null; start: boolean; onRemove: () => void; children: ReactNode }) {
  const [open, setOpen] = useState(start);
  useEffect(() => {
    const go = (e: Event) => (e as CustomEvent<string>).detail === anchor && setOpen(true);
    window.addEventListener(OPEN_ENTRY, go);
    return () => window.removeEventListener(OPEN_ENTRY, go);
  }, [anchor]);
  return (
    <>
      <div className="setting-head">
        <button className="policy-entry-title" aria-expanded={open} onClick={() => setOpen(!open)}>
          <ChevronDown size={16} aria-hidden="true" className={open ? undefined : "closed"} />
          {icon}
          <strong>{title}</strong>
        </button>
        {tags}
        <span className="policy-app-state">
          <EntryStatus state={state} version={version} />
        </span>
        <button className="icon-only" title={t("Remove this setting")} aria-label={t("Remove {name} from this policy", { name: title })} onClick={onRemove}>
          <Trash2 aria-hidden="true" />
        </button>
      </div>
      {open && children}
    </>
  );
}

/** Asks the row with this anchor to open, for the list beside the page. */
export const OPEN_ENTRY = "mydm-open-entry";

export interface Entry {
  s: Setting;
  i: number;
  anchor: string;
  title: string;
  icon: ReactNode;
  tags: ReactNode;
  platforms: string[];
}

export function PolicyList({
  policyId,
  settings,
  shown,
  published,
  version,
  catalog,
  err,
  apps: withApps,
  canPublish,
  canApprove,
  canElevate,
  unsaved,
  only,
  clean,
  opened,
  titleOf,
  actions,
  notes,
  form,
  children,
  edit,
  reload,
  onAdded,
}: {
  policyId: string;
  settings: Setting[];
  /** The settings shown: all, or one platform's. */
  shown: Entry[];
  /** The settings of the latest published version, and its number. */
  published: Setting[] | null;
  version?: number | null;
  catalog: CatalogApp[] | null;
  err: string | null;
  /** The policy takes apps from the catalog: not one that the Settings page keeps. */
  apps: boolean;
  canPublish: boolean;
  canApprove: boolean;
  /** May change which apps start as administrator without asking (policy.app_elevation). */
  canElevate?: boolean;
  /** The editor holds unpublished changes, which a new version made meanwhile would clash with. */
  unsaved: boolean;
  /** One platform's entries only. */
  only: string;
  clean: (s: Setting) => Setting;
  /** Settings added on this page start open. */
  opened: (i: number) => boolean;
  /** A setting's name in words. */
  titleOf: (s: Setting) => string;
  actions: ReactNode;
  notes: ReactNode;
  form: (e: Entry) => ReactNode;
  children: ReactNode;
  edit: (next: Setting[]) => void;
  reload: () => void;
  /** An approval may have published a new version. */
  onAdded: () => void;
}) {
  const [msg, setMsg] = useState<Flash>(null);
  const [ticked, setTicked] = useState<string[]>([]);
  const [changing, setChanging] = useState(false);
  const [open, setOpen] = useKeptFlag("policy.unpublished");
  const all = catalog ?? [];
  // An app's administrator rights are shown in its own row (crate docs/design/app-elevation.md).
  const rows = shown.filter((e) => !isElevation(e.s)).map((e) => ({ ...e, app: appOfSetting(e.s, all), state: entryState(e.s, published, all, clean) }));
  const waiting = withApps ? waitingApps(policyId, all, settings).filter((w) => !only || w.app.platform === only) : [];
  const gone = removedEntries(settings, published, all);
  const count = (x: EntryState) => settings.filter((s) => entryState(s, published, all, clean) === x).length;
  const [isNew, isChanged] = [count("new"), count("changed")];
  const pending = isNew + isChanged + gone.length;
  const shows = (state: EntryState) => !open || !pending || state !== "live";
  const apps = rows.filter((r) => r.app && shows(r.state));
  const others = rows.filter((r) => !r.app && shows(r.state));
  const goneApps = gone.filter((s) => appOfSetting(s, all));
  const goneOthers = gone.filter((s) => !appOfSetting(s, all));

  const can: Picked[] = [
    ...apps.filter((r) => modeOf(r.s) && modeOf(r.s) !== "remove").map((r) => ({ key: `${r.app!.id}#${r.i}`, app: r.app!, index: r.i })),
    ...(canPublish ? waiting.map((w) => ({ key: `w#${w.app.id}`, app: w.app, add: w.add })) : []),
  ];
  const picked = can.filter((p) => ticked.includes(p.key));
  const tick = (key: string, name: string) => (can.some((p) => p.key === key) ? <Tick on={ticked.includes(key)} name={name} onChange={(on) => setTicked(on ? [...ticked, key] : ticked.filter((k) => k !== key))} /> : <span className="row-tick" />);

  const act = async (what: () => Promise<Flash>): Promise<boolean> => {
    try {
      setMsg(await what());
      reload();
      return true;
    } catch (e) {
      setMsg(fail(e));
      return false;
    }
  };
  const approve = (app: CatalogApp, add: Waiting) => {
    const reason = add.version_status === "ready" ? "" : window.prompt(t("Approve before the quarantine ends or despite review notes: why?"));
    if (reason === null) return;
    void act(async () => {
      await api.post(`/app-updates/sources/${add.source_id}/versions/${encodeURIComponent(add.version!)}/approve`, { reason: reason || undefined });
      onAdded();
      return t("{name} {version} approved. It goes into a new version of this policy; then move the device groups to that version.", { name: app.name, version: add.version! });
    });
  };
  const cancel = (list: CatalogApp[]) =>
    void act(async () => {
      for (const app of list) await api.del(`/apps/${app.id}/waiting-policies/${policyId}`);
      return list.length === 1 ? t("{name} no longer waits for this policy.", { name: list[0].name }) : tn(list.length, "{n} app no longer waits for this policy.", "{n} apps no longer wait for this policy.");
    });
  const removeAt = (list: number[]) => {
    setTicked([]);
    edit(settings.filter((_, j) => !list.includes(j)));
  };
  const removePicked = () => {
    const wait = picked.filter((p) => p.add).map((p) => p.app);
    if (!confirm(tn(picked.length, "Take {n} app out of this policy? Devices keep it until you publish the next version.", "Take {n} apps out of this policy? Devices keep them until you publish the next version."))) return;
    const list = picked.filter((p) => !p.add).map((p) => p.index!);
    if (list.length) removeAt(list);
    setTicked([]);
    if (wait.length) cancel(wait);
  };
  const applyBulk = (a: BulkAnswer) => {
    setChanging(false);
    const here = new Map(picked.filter((p) => !p.add).map((p) => [p.index!, p.app.platform]));
    const next = settings.map((s, i) => (here.has(i) ? answered(s, a, here.get(i)!).next : s));
    if (here.size && canonical(next) !== canonical(settings)) edit(next);
    const wait = picked.filter((p) => p.add);
    setTicked([]);
    if (!wait.length) return;
    void act(async () => {
      for (const { app, add } of wait) {
        const { next: to } = answered(asSetting(app, add!), a, app.platform);
        const mode = choiceMode(to) ?? "install";
        await post(app, policyId, mode, !!add!.leave_manual_copies, chosen(add!, a, to));
      }
      return null;
    });
  };
  const menu = (app: CatalogApp, i: number): MenuItem[] => {
    const src = app.sources?.[0];
    const items: MenuItem[] = [];
    if (src) items.push({ label: t("Configure rollout"), icon: Users, title: t("Approval, quarantine and rollout per group"), run: () => (location.hash = `#/app/${app.id}`) });
    if (src && !src.halted_reason)
      items.push({
        label: t("Pause"),
        icon: Pause,
        title: t("Hold new versions: automatic approval and rollout stop; groups keep what they have"),
        run: () => {
          const reason = window.prompt(t("Pause automatic approval and rollout of {name}? Groups keep what they have. Reason (optional):", { name: app.name }));
          if (reason === null) return;
          void act(async () => {
            await api.post(`/app-updates/sources/${src.id}/pause`, { reason: reason || undefined });
            return t("Rollout of {name} paused.", { name: app.name });
          });
        },
      });
    if (src?.halted_reason)
      items.push({
        label: t("Resume"),
        icon: Play,
        run: () =>
          void act(async () => {
            await api.post(`/app-updates/sources/${src.id}/resume`, {});
            return t("Rollout of {name} resumed.", { name: app.name });
          }),
      });
    if (src?.approved_version)
      items.push({
        label: t("Urgent push"),
        icon: Zap,
        title: t("Move every group to the approved version now, skipping the remaining rollout waits"),
        run: () => {
          const reason = window.prompt(t("Urgent release of {name} {version}: every group that isn't pinned moves to it now, skipping the rollout waits. Reason:", { name: app.name, version: src.approved_version! }));
          if (!reason) return;
          void act(async () => {
            const r = await api.post<{ moved: unknown[]; skipped_pinned: unknown[] }>(`/app-updates/sources/${src.id}/versions/${encodeURIComponent(src.approved_version!)}/urgent`, { reason });
            return t("{moved} groups moved to {version}; {pinned} pinned groups left alone.", { moved: r.moved.length, version: src.approved_version!, pinned: r.skipped_pinned.length });
          });
        },
      });
    items.push({ label: t("Remove from this policy"), icon: Trash2, title: t("Remove from this policy (publish to apply)"), run: () => removeAt([i]) });
    return items;
  };
  const removedRow = (s: Setting) => {
    const app = appOfSetting(s, all);
    return (
      <div key={`gone-${s.type}#${s.id}`} className="setting removed">
        <div className="policy-app-row">
          {app && <span className="row-tick" />}
          {app ? <AppName app={app} /> : <strong className="policy-app-name">{titleOf(s)}</strong>}
          <span className="policy-app-does">{t("Still on devices with v{version}", { version: version ?? "" })}</span>
          <span className="policy-app-state">
            <EntryStatus state="removed" version={version} />
          </span>
          <span className="row policy-app-buttons">
            <button onClick={() => edit([...settings, s])}>
              <Undo2 size={16} aria-hidden="true" /> {t("Put back")}
            </button>
          </span>
        </div>
      </div>
    );
  };
  const appCount = settings.filter((s) => appOfSetting(s, all)).length;
  return (
    <div id="policy-apps" className="anchor">
      <Section title={withApps ? t("Apps and settings") : t("Settings")} icon={SlidersHorizontal} actions={actions}>
        <div className="policy-list-head">
          <span>{version ? (pending > 0 ? t("Version {version} is live. Version {next} isn't published yet:", { version, next: version + 1 }) : t("Version {version} is live. No unpublished changes.", { version })) : t("Nothing is published yet.")}</span>
          {isChanged > 0 && <span className="tag">{tn(isChanged, "{n} changed", "{n} changed")}</span>}
          {isNew > 0 && <span className="tag">{tn(isNew, "{n} new", "{n} new")}</span>}
          {gone.length > 0 && <span className="tag">{tn(gone.length, "{n} removed", "{n} removed")}</span>}
          {pending > 0 && (
            <label className="check">
              <input type="checkbox" checked={open} onChange={(e) => setOpen(e.target.checked)} /> {t("Only what isn't published yet")}
            </label>
          )}
        </div>
        {err && withApps && <Note tone="bad">{err}</Note>}
        {notes}
        {withApps && (
          <>
            <div className="policy-list-group">
              {can.length > 0 && <input type="checkbox" className="row-tick" aria-label={t("Select all apps")} checked={picked.length === can.length} ref={(el) => void (el && (el.indeterminate = picked.length > 0 && picked.length < can.length))} onChange={(e) => setTicked(e.target.checked ? can.map((p) => p.key) : [])} />}
              <h3>
                <AppWindow size={16} aria-hidden="true" /> {t("Apps")} <small>{appCount + waiting.length}</small>
              </h3>
              {waiting.length > 0 && (
                <span className="muted">
                  <Hourglass size={14} aria-hidden="true" /> {tn(waiting.length, "{n} waits for approval", "{n} wait for approval")}
                </span>
              )}
              {picked.length > 0 ? (
                <span className="row policy-list-tools">
                  <span>{tn(picked.length, "{n} selected", "{n} selected")}</span>
                  <button className="primary" onClick={() => setChanging(true)}>
                    <SlidersHorizontal size={16} aria-hidden="true" /> {t("Change what happens on devices…")}
                  </button>
                  <button onClick={removePicked}>
                    <Trash2 size={16} aria-hidden="true" /> {t("Remove")}
                  </button>
                </span>
              ) : (
                <a className="button policy-list-tools" href="#/apps">
                  <Plus size={16} aria-hidden="true" /> {t("Add from the catalog")}
                </a>
              )}
            </div>
            <Msg msg={msg} />
            {catalog && appCount + waiting.length + goneApps.length === 0 && <Empty icon={AppWindow}>{t("No catalog apps in this policy. Add them from the catalog with Add to policy.")}</Empty>}
          </>
        )}
        {apps.map((e) => (
          <div key={`${e.app!.id}#${e.i}`} id={e.anchor} className="setting anchor">
            <AppRow
              s={e.s}
              app={e.app!}
              platforms={e.platforms}
              state={e.state}
              version={version}
              tick={tick(`${e.app!.id}#${e.i}`, e.app!.name)}
              menu={menu(e.app!, e.i)}
              onChange={(next) => edit(settings.map((x, j) => (j === e.i ? next : x)))}
              elevation={elevationOf(settings, e.app!.id)}
              canElevate={canElevate}
              onElevation={(next) => edit(withElevation(settings, e.app!.id, next))}
            >
              {form(e)}
            </AppRow>
          </div>
        ))}
        {waiting.map(({ app, add }) => (
          <div key={`${app.id}#${JSON.stringify([add.mode, add.choices, add.leave_manual_copies])}`} id={`waiting-${app.id}`} className="setting anchor">
            <WaitingRow
              app={app}
              add={add}
              tick={tick(`w#${app.id}`, app.name)}
              approve={canApprove && add.version && add.status === "waiting" && add.version_status !== "needs_review" && !add.problem ? { run: () => approve(app, add), blocked: unsaved ? t("Publish or discard your changes to this policy first.") : undefined } : undefined}
              save={
                canPublish
                  ? (mode, leave, choices) =>
                      act(async () => {
                        await post(app, policyId, mode, leave, choices);
                        return t("{name}: kept for when a version is approved.", { name: app.name });
                      })
                  : undefined
              }
              remove={canPublish ? () => cancel([app]) : undefined}
            />
          </div>
        ))}
        {goneApps.map(removedRow)}
        {withApps && others.length + goneOthers.length > 0 && (
          <div className="policy-list-group">
            <h3>
              <SlidersHorizontal size={16} aria-hidden="true" /> {t("Other settings")} <small>{settings.length - appCount}</small>
            </h3>
          </div>
        )}
        {others.map((e) => (
          <div key={e.i} id={e.anchor} className="setting anchor">
            <OtherRow anchor={e.anchor} icon={e.icon} title={e.title} tags={e.tags} state={e.state} version={version} start={opened(e.i)} onRemove={() => removeAt([e.i])}>
              {form(e)}
            </OtherRow>
          </div>
        ))}
        {goneOthers.map(removedRow)}
        {children}
      </Section>
      {changing && picked.length > 0 && <BulkChange picked={picked} settings={settings} onApply={applyBulk} onClose={() => setChanging(false)} />}
    </div>
  );
}

/** A waiting app's choices with the answers it can take. */
function chosen(add: Waiting, a: BulkAnswer, to: Setting): Partial<AppChoices> {
  const platform = to.type.startsWith("android.") ? "android" : "";
  const { not } = answered(to, a, platform);
  const out: Partial<AppChoices> = { ...add.choices, ...madeChoices(to) };
  for (const k of ["when_older", "when_newer", "when_uninstalled"] as const) if (a.choices[k] && !not.includes(k)) Object.assign(out, { [k]: a.choices[k] });
  if (platform && out.when_newer === "restore" && a.choices.android_data_loss) out.android_data_loss = true;
  return out;
}
