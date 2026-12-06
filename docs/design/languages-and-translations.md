# Languages and translations

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Every app speaks the user's language (owner, 30 Nov 2026: "multiple language support across all apps", each app defaulting to the system language; users and admins pick their own). Priority languages (owner, 30 Nov 2026): US, UK and Singapore English, Simplified and Traditional Chinese, Japanese, Korean, Malay and Indonesian; German shipped first as the proof language and stays. Built on on main since 30 Nov 2026, from `feature/i18n`.

**Matching a system language to a shipped one** (the same rule in the console's `matchLanguage`, `mdm_ui_core::i18n::matched` and Android's resource folders): Chinese with script Hant or region TW, HK or MO is Traditional (`zh-TW`, Android `b+zh+Hant`), any other Chinese is Simplified (`zh-CN`, `b+zh+Hans`); English in GB, UK, IE, AU or NZ is `en-GB`, in SG or MY `en-SG`, otherwise US; `in` is the old code for Indonesian. English variants are overlays that hold only the strings that differ (spelling such as "enrolment", "catalogue", "organisation"); `en-SG` falls back to `en-GB`, then to the US source text. Chinese, Japanese, Korean, Malay and Indonesian have one plural form.

**Which language.** Each app follows the system language by default and falls back to English. People can override it for themselves:

| App | Default | Override | Fallback order |
| --- | --- | --- | --- |
| Web console | Browser language | Language picker on the sign-in page and in the side bar; saved in the browser and on the admin's account (`PUT /api/v1/me/preferences`, returned in `GET /api/v1/me` as `preferences.locale`), so it follows the person to other browsers | choice, browser language, server default (setting `locale.default`, public through `GET /api/v1/auth/branding`), English |
| Android agent | System language | Language on the status screen; on Android 13+ this is the platform's per-app language (also under Settings > Apps, via `res/xml/locales_config.xml`) | choice, system, English |
| Windows and Linux tray | Windows display language; `LC_ALL`, `LC_MESSAGES`, `LANG`, `LANGUAGE` on Linux | Language submenu, saved per user in `%APPDATA%\MyDM\tray.json` or `$XDG_CONFIG_HOME/mydm/tray.json` | choice, `MDM_LANG`, system, English |

**How text is written.** English text in the source is the key, so untranslated text shows in English and nothing breaks when a catalog lags behind.
- Console: `t("…")`, `tn(n, "{n} device", "{n} devices")` for counts, `tj("… {link} …", { link: <a/> })` for sentences with inline elements; catalogs `console/src/locales/<tag>.json`. `scripts/i18n-check.mjs` lists unwrapped text, `scripts/i18n-fix.mjs` wraps it, `scripts/i18n-extract.mjs --write` keeps the catalogs in step; `npm test` fails on unwrapped text, a missing or unused key, or a lost placeholder or plural form.
- Desktop: `mdm_ui_core::i18n::{tr, trf, trn}` with the same JSON format in `ui/mdm-ui-core/locales/<tag>.json` (embedded in the binary); a test fails when a string in `text.rs` or the tray has no translation.
- Android: string resources (`res/values/strings.xml`, `values-<tag>/`), plurals as `<plurals>`; `StringsTest` fails when a language misses a string or a placeholder.
- Dates and numbers use the language's format (`Intl` in the console, `chrono` local time on desktops, Android's formatters).

**Adding a language:** add `console/src/locales/<tag>.json` (import and `LANGUAGES` entry in `console/src/i18n.ts`, a rule in `matchLanguage` if needed), `ui/mdm-ui-core/locales/<tag>.json` (`catalogs!` and `LANGUAGES` in `i18n.rs`, `plural_forms` if it doesn't have English's two forms), and `android/app/src/main/res/values-<qualifier>/strings.xml` with its `res/xml/locales_config.xml` and `Lang.SUPPORTED` entries. `node scripts/i18n-extract.mjs --write` seeds the console catalog; the tests list every missing string.

**Not translated (yet):** text the server sends (API error messages, setting schema titles and descriptions shown in policy forms, audit details), the agent's command line and logs, and the install scripts. A later step can add `x-i18n` to the setting schemas and a language per device group (`locale.default` per group, or a new setting type such as `mdm.locale@1` so older agents report it `unsupported`), which needs the owner's spec approval.

**Older agents and consoles:** the preference field is additive; older consoles ignore `preferences`, and an older server without `/me/preferences` or `/auth/branding` leaves the console on the browser's language.
