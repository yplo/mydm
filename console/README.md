# MyDM web console

TypeScript + React, built with Vite. It talks only to the public admin API (`/api/v1`), like any
other client (AGENTS.md §3).

```sh
npm install
npm run dev        # http://localhost:5173, proxies /api to mdm-api on 127.0.0.1:8080 (MDM_DEV_API: another server)
npm run build      # type-check + build into dist/
npm test           # vitest: schema-driven forms against ../schema/settings, translation catalogs
```

Translations (`PLAN.md` "Languages and translations"): text is English in the source, wrapped in
`t()`, `tn()` or `tj()` from `src/i18n.ts`; catalogs are `src/locales/<tag>.json`. The console shows
the person's choice (picker in the side bar and on the sign-in page, saved on the account through
`PUT /api/v1/me/preferences`), else the browser language, else the server default `locale.default`,
else English.

```sh
node scripts/i18n-check.mjs            # English text not wrapped yet (npm test runs it)
node scripts/i18n-fix.mjs              # wrap it; then join split sentences with tj() by hand
node scripts/i18n-extract.mjs --write  # add new keys to every catalog as "", drop unused ones
```

In production (and in the lab containers) `mdm-api` serves `dist/` at `/` when
`MDM_CONSOLE_DIR` points at it.

The navigation is a tree (`src/navTree.ts`: areas, pages, parts, each with its address, icon, permission and
subtitle; `src/sidebar.tsx` draws it and, on narrow screens, the strip of neighbouring pages). Pages with many
sections use `TreeLayout` (`src/sideTree.tsx`): Settings, a device, Groups. A new page gets a node in its area.

| Page | What it does |
| --- | --- |
| Devices | List with group, mode, compliance, last check-in; detail with the device's per-setting report, signed commands (sync, lock, reboot, message, wipe, unenroll), offline unlock codes, command history, inventory |
| Groups | Create groups; assign policy versions with priorities; save signs the next group manifest (rollback = pick an older version) |
| Policies | Create, or start from a template (`GET /api/v1/policy-templates`: creates the policy and publishes its first version, unassigned); edit the next version with forms generated from the setting JSON Schemas (`GET /api/v1/setting-types`), a sidebar of the policy's settings with a per-platform filter, and per-setting platforms; publish (signed once); history; Excel/CSV export of the settings |
| Compare and merge (`#/policy-merge/<left>/<right>`, sides `p.<policy id>.<version>` or `t.<template id>`) | Two policy versions or templates side by side, per-setting left/right/leave out, saved as a new policy or the next version of one; Excel/CSV export of the comparison and the result (`policyCompare.tsx`, logic in `policyMerge.ts`, rows in `settingsExport.ts`, writer in `sheet.ts`) |
| Admin Templates | Import ADMX/ADML (folder picker, UTF-8 or UTF-16), browse policies in a folder tree like the Group Policy editor (Computer and User Configuration, folders with policy counts, the chosen folder's subfolders and policies, search inside a folder or everywhere; `PolicyBrowser`, `buildTree`) (`/api/v1/admx`, `src/admx.tsx`); schemas with `x-editor: admx` (`windows.admin_templates@1`) get the same browser to add policies instead of the generated form |
| Enrollment | Android QR (mode, optional Wi-Fi) and Windows/Linux one-liners, the browser's own platform first; tokens masked |
| Apps | Upload APKs to the catalog (returns a ready `android.applications@1` value); upload agent releases for QR provisioning |
| Keys | Signing keys; new policy/command keys; download the draft key manifest, upload it after offline signing; activate, retire, revoke |
| Settings sync | People who sync settings (storage, items, devices, last sync), totals against `user_sync.max_total_gb`, limits per device group, and the app definitions with upload and remove (`/api/v1/user-sync`, `/user-sync/apps`, `src/userSync.tsx`); a device user's page gets a **Settings sync** section (own limit, linked accounts, one-time link code, 30 days of activity, reset) and a device page the accounts linked on it (`EndUserSync`, `DeviceSyncLinks`). Nothing shows what a person syncs: the server holds only ciphertext |
| Access | API tokens with a role, optional device-group scope and expiry; revoke |
| Audit | Newest audit entries and whether the hash chain verifies |
| Settings | Server-wide settings generated from the registry the server sends (`GET /api/v1/settings`, `src/settings.tsx`): a tree of sections, each with one or more parts (`src/settingsTree.ts`; every configuration page lives here as a part, sections and parts are both addresses `#/settings/<id>`, old page addresses redirect through `settingsRedirect`), a card per category, saved per card with the version seen, locked values set by an environment variable, write-only secrets, reset to default, recent changes, and the read-only server configuration. Branding (`src/branding.ts`, public `GET /api/v1/auth/branding`) sets the product name, accent colour, sign-in message and helpdesk contact on every page, sign-in included |

Navigation shows only what the signed-in role may use (`GET /api/v1/me`); the server checks every request anyway.

## Look and feel

- **Icons** come from [lucide-react](https://lucide.dev) (ISC), bundled at build time, so the console
  needs no network for them. Platform glyphs (Android, Windows, Linux) are drawn in `src/ui.tsx`.
- **Shared pieces** live in `src/ui.tsx`: `PageHeader`, `Section` (card with icon and actions),
  `Status` (coloured pill for compliant, failed, pending…), `Note`, `Empty`, `Stat`, `Platforms`,
  `PlatformIcon`, `QrCode` and the theme switch. Use them rather than raw markup so pages stay alike.
  Results of an action go through `Msg` / `fail()` in `src/pages.tsx` (green for success, red for errors).
- **Never show raw JSON on its own.** `src/readable.tsx` turns API data into readable views:
  `Readable` / `KeyValues` (objects as key-value lists, nested), `DataTable` (lists of objects as tables,
  with search and pages once longer than 10 rows), `usePageSize` (rows per page, remembered
  under `mydm.pageSize.<list>`), and `JsonToggle` / `JsonSwitch` (**View as JSON** with
  **Copy JSON**). Field labels and formatting (sizes, dates, yes/no, wire enums) are chosen by field name
  in `labelFor` / `scalarText`; add a label there when a new field needs a better one than its wire name.
  `Inventory` renders a device's inventory by section.
- **Fields that name something the server knows** (a device group, a device, an account, an app, a time zone)
  are never typed: use `KnownPicker` / `KnownMultiPicker` (`src/knownPicker.tsx`) with a source, or `Picker` /
  `MultiPicker` (`src/picker.tsx`) with your own choices. In a generated form, put `x-pick` on the schema's
  property. They keep a saved value that is gone from the list and say so, and fall back to a text box when the
  role can't read the list.
- **Values people need elsewhere** (names, serial numbers, addresses, IDs, fingerprints, passwords and keys shown
  once) go in a `Copyable` (`src/copyField.tsx`): `value` is the whole value even when a short form is shown, `what`
  names it. In lists use `quiet`, so the button shows only under the mouse or the keyboard's focus, or
  `quiet="touch"` when the row's item has no page of its own. Commands and other blocks of text take a
  `CopyButton` (`src/copy.tsx`). Never call `navigator.clipboard` directly (a test finds it): it is missing without
  HTTPS and says nothing when it fails.
- **Paged lists** all use the one `Pager` (`src/pager.tsx`: Previous, Next, page numbers, rows per page; never
  build another). `usePaged(rows, list)` (`src/readable.tsx`) pages rows the page already holds;
  `useServerPage(path, list)` (`src/pages.tsx`) reads one page at a time from an endpoint that takes `limit`
  and `offset` and answers `{items, total}`. Use one of them on every list that can grow.
- **A page stays where the person was** after a refresh, Back or a copied link (`src/place.ts`). Page numbers, tabs,
  filters and sorting are kept in the address with `useKept`, `useKeptNumber`, `useKeptFlag` or `useKeptFilters`, never
  in a plain `useState`. A name has a dot and is used once (`games.page`): the router leaves such names out, so
  changing one never opens the page again or loses an edit. **What a person types goes in `useKeptText`**, which keeps
  it in the tab's history and out of the address, because it may be a name or a serial number. A value that no longer
  exists falls back to the default (pass the allowed ones), a page past the end to the last one. On a long page whose
  menu scrolls to its parts, give each part an `id` and the class `anchor` and call `useKeptPart` once (the policy
  page does). Pickers, dialogs and text that isn't saved yet are not kept. After `npm run build`,
  `node scripts/keep-place-test.mjs` tries it in a real browser with made-up answers (`BROWSER`; `WIDTH=390` for a phone).
- **A list with one entry per device grows with the fleet:** group devices that are alike on the server and page the
  devices of a group (`src/appProvenance.tsx`; `node scripts/app-paths-test.mjs` tries it like the script above).
- **Rows with several actions** show the main one as a button and the rest in a `RowMenu` (`src/rowMenu.tsx`),
  so that a row keeps one line of buttons.
- **Ticked rows** of a paged list are kept with `pickRows` and shown in the `SelectionBar` (`src/selection.tsx`):
  the selection survives a page change, and every action covers all of it, never only the rows on screen.
- **Unsaved changes** show in the `SaveBar` (`src/saveBar.tsx`): it goes into the `SaveDock` at the end of
  `<main>`, so it stays in sight while the page scrolls, and it holds the count, **Show changes**, Discard,
  the page's save buttons and the result message. The list comes from `src/changes.ts`: `formChanges` for a
  form (name each field; mark a secret `secret: true` so its value never shows), `policyChanges` for policy
  settings (labels, units and choices from the schema). A form that is always open uses it instead of a
  Save button of its own; one that is opened and closed again keeps **Save** and **Cancel**.
- **Process diagrams:** the info icon beside a page's title (`ProcessButton` in `src/processView.tsx`) shows the
  page's process from `src/processes*.ts` as a Mermaid flowchart, with what the signed-in person can and can't
  do. A new page gets a process or joins one's `routes`; `src/processes.test.ts` fails when a page has none or
  a step's permissions differ from the API's ([design](../docs/design/process-diagrams.md)).
- **Translations:** wrap new text in `t()` / `tn()` from `src/i18n.ts` (English text is the key).
  Until `feature/i18n` lands, `src/i18n.ts` on main is an English-only stand-in with the same functions.
- **Themes:** light and dark, following the system unless the user picks one (switch at the bottom
  of the navigation and on the sign-in page; kept in `localStorage` under `mydm.theme`). All colours
  are CSS variables in `src/style.css`; add new colours to both themes.
- **Durations** (owner, 30 Nov 2026): every time field is a number with a unit picker
  (`DurationInput` in `src/duration.tsx`: minutes, hours, days, weeks, months, years, from the
  field's own unit up to what its maximum allows). Schema fields get it from `x-unit`; the value is
  still sent in that unit. A month is 30 days and a year 365. Hints show limits the same way
  ("Allowed: 1 minute to 2 months").
- **QR codes** always sit on solid white with a quiet zone, dark mode included (owner's rule): show
  them only through `QrCode`, and never give `.qr-code` a theme colour.
- Navigation is grouped (Fleet, Configuration, Security); each page has an icon and a one-line
  subtitle in `NAV` in `src/main.tsx`. Below 860 px wide it is a drawer behind
  the top bar's menu button.
- **Narrow screens** (`src/narrow.tsx`, the last block of `src/style.css`): below 1100 px side lists fold
  (`NarrowFold`: closed until opened, at most 40% of the window high so the page's content stays in sight, and
  closed again by every move to another place, which `at` tells it), below 860 px forms are one column, below 700 px table rows are cards. Write tables
  as usual, with a `<thead>`: `useNarrowLayout` copies the headings onto the cells, the first cell with text
  names the card, and a table too wide for its place scrolls by itself. Check a new page with
  `node scripts/narrow-check.mjs <route>` (no route: every page; it lists pages that scroll sideways at
  390 px, `WIDTH=900` for another width, `SHOTS=<folder>` keeps pictures).
- An app from a feed shows its package and the feed's name through `PackageName` (`src/feedPackage.tsx`),
  never its `feed:<id>:<package>` identifier.

Screenshots for `docs/`: `node scripts/screenshots.mjs` (see the file header); `THEME=dark` shoots
the dark theme, `WIDTH=390 HEIGHT=844` a phone. Step-by-step pictures for GIFs: `node scripts/tour.mjs <tour>` and `../scripts/make-gif.py`.

Interim: sign-in is the bootstrap admin token (kept in `sessionStorage`); OIDC sign-in and role-aware
navigation replace it with RBAC (README phase 2).
