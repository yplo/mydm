# Demo data per region

`regions.json` holds what demo mode (`MDM_DEMO=1`, `server/services/mdm-api/src/setup.rs`) puts on a new server for the organization's region (setting `locale.region`, or `MDM_REGION`): twelve people per region, of whom eight become device users at random, a few company names (one becomes `branding.organization`), and the IT helpdesk's name, phone number and opening hours in the region's usual style. `fallback` is used for a region without an entry.

Rules for adding or changing an entry:

- **Every name is made up.** People's names are common given names and surnames of the region, never a public figure; company names sound typical of the region (its place names, legal forms such as GmbH, Pte Ltd, 株式会社) but are not, and are not derived from, a real brand. Search a name before adding it.
- **Phone numbers never reach a real line.** Use the range the region's regulator reserves for drama and fiction (North America 555-0100 to 555-0199, UK 020 7946 0xxx, Ireland 020 910 xxxx, Australia 02 5550 xxxx, Germany 030 23125 xxx, France 01 99 00 xx xx, Sweden 031 390 06xx). Where a region has no such range, use the internal extension `4357` (HELP). The number must match `mdm.helpdesk@1`'s phone pattern.
- **Usernames** are lower-case ASCII `given.family` and unique within the region; display names may use the region's script.
- Addresses are always at `example.org` (RFC 2606); the server adds them.
- Each region of `mdm_db::settings::REGIONS` needs an entry with at least ten people and three companies; `mdm-api`'s test `every_region_has_demo_data` checks this, and `demo_settings_validate` checks every helpdesk against the setting schema.
