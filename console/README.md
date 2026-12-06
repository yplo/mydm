# MyDM web console

TypeScript + React, built with Vite. It talks only to the public admin API (`/api/v1`), like any
other client (AGENTS.md §3).

```sh
npm install
npm run dev        # http://localhost:5173, proxies /api to mdm-api on 127.0.0.1:8080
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

In production (and in `server/deploy/lab-run.sh`) `mdm-api` serves `dist/` at `/` when
`MDM_CONSOLE_DIR` points at it.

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
| Settings | Server-wide settings generated from the registry the server sends (`GET /api/v1/settings`, `src/settings.tsx`): a card per category, saved per card with the version seen, locked values set by an environment variable, write-only secrets, reset to default, recent changes, and the read-only server configuration. Branding (`src/branding.ts`, public `GET /api/v1/auth/branding`) sets the product name, accent colour, sign-in message and helpdesk contact on every page, sign-in included |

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
  with search and pages once longer than 10 rows), `Pager` and `usePageSize` (rows per page 10/25/50/100,
  remembered under `mydm.pageSize.<list>`; `usePaged(rows, list)` gives a hand-built table its page of rows and the pager to put under it: use it on every list that can grow), and `JsonToggle` / `JsonSwitch` (**View as JSON** with
  **Copy JSON**). Field labels and formatting (sizes, dates, yes/no, wire enums) are chosen by field name
  in `labelFor` / `scalarText`; add a label there when a new field needs a better one than its wire name.
  `Inventory` renders a device's inventory by section.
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
  subtitle in `NAV` in `src/main.tsx`. Below 860 px wide it becomes a top bar.

Screenshots for `docs/`: `node scripts/screenshots.mjs` (see the file header); `THEME=dark` shoots
the dark theme.

Interim: sign-in is the bootstrap admin token (kept in `sessionStorage`); OIDC sign-in and role-aware
navigation replace it with RBAC (README phase 2).
