# Versioned APIs and backward compatibility

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Every interface between parts of the MDM carries a version, and every new release keeps talking to older peers. A device that has been in a drawer for a year, an agent two releases behind, or a script written against last year's API must keep working, or fail in a clear and recoverable way, never silently.

**What is versioned:**

| Interface | Version carried in | Supported range |
| --- | --- | --- |
| Admin REST API | Path (`/api/v1`, `/api/v2`) | Each major version for at least 12 months after the next one ships |
| Device API | Path (`/device/v1`, `/device/v2`) and the `Mdm-Agent-Version` header | Every version used by any agent the server still supports (current agent release and two older ones), and at least 18 months after a newer one ships |
| Enrollment, recovery and unenroll paths | Path, per device API version | Kept for every device API version ever released, until no device of that version remains in the registry, so an old device can always renew or unenroll |
| MQTT topics and payloads | Topic prefix (`mdm/v1/{tenant}/…`) and a `v` field in each payload | Broker serves every topic version in use; the server publishes to each version its connected devices understand |
| Signed envelope (policies, commands, approvals, manifests, bundles) | `format` field, plus `kid` naming the key | Agents accept every format they were built with; the server can still produce the oldest format any supported agent needs |
| Setting types | `type@major` (for example `password@2`) in each setting, declared per plugin | Agents report the majors they support in their capability list |
| Plugin manifests | `manifest_version` and the plugin's own semantic version | Server loads current and previous manifest versions |
| Local agent socket (UI apps, `mdm-agent` CLI) | Version in the handshake | Agent serves the current and previous version, so a UI package updated on its own still works |
| Webhooks | `api_version` set per subscription | Each subscription keeps its version until an admin moves it |
| Content bundles, upgrade bundles and backups | `bundle_format` / `backup_format` in the signed manifest | Import and restore accept every format released in the last 3 years |
| Database schema | Migration number | Expand-then-contract: a release only adds; removals wait until the previous release is out of support (see Backup, upgrade and rollback) |

**Rules within a version (additive change only):**

- New fields, endpoints, enum values, setting types, commands and event types may be added without a new major version. Nothing may be removed, renamed, re-typed or given a new meaning.
- **Must-ignore:** every reader ignores fields it doesn't know. Unknown enum values map to an explicit `unknown` case, never to an error or a default that changes behaviour.
- New optional request fields have defaults that keep the old behaviour.
- Signatures are computed over the exact bytes received (canonical JSON, RFC 8785), so adding a field never breaks verification for older readers.
- Contract tests in CI replay recorded requests and responses from every supported older agent and API client against the current server.
  - Device API: `mdm-device/tests/older_agents_flow.rs` replays the calls in `tests/older_agents/*.json` (one file per agent release, written from that release's source) and walks the version fallback below. For each release that changes what an agent sends, add a file; never change an older one. Agents have only device API v1 so far, so they don't carry the walk down to a lower path version yet: it must ship in an agent release before the server ever offers v2.

**How agents negotiate and fall back:**

1. **Discovery:** the agent calls `GET /device/discovery` (unversioned, mTLS), which returns the server's supported device API versions, MQTT topic versions, envelope formats and setting-type majors, as a signed document. Agents cache it.
2. **Pick the highest common version** for each interface. The agent sends its own supported list in the `Mdm-Agent-Version` header (`<agent semver>; device-api=2,1`) and in its capability report; every response names the version it was served with in an `Mdm-Api-Version` header.
3. **Fallback on mismatch:** if a call returns `404`, `410` or `426 Upgrade Required`, or the discovery document can't be fetched, the agent retries with the next lower version it supports, down to the version it enrolled with. Enrollment, recovery and unenroll are always tried on the version the agent was built for first, then the oldest.
4. **Upgrade path, not dead end:** if no common version exists (an agent older than the support window), the server still answers on that agent's recovery path with a signed agent-upgrade command pointing at a compatible agent build in the content store, so the device can update itself and carry on.
5. **Deprecation signals:** responses on an old version carry `Deprecation` and `Sunset` headers; the console's Upgrades page lists devices and API tokens still using deprecated versions, so admins see who will break before it happens.

**Settings across agent versions:**

- When a policy uses a newer setting-type major than a device supports, the server down-converts it to the older major when the conversion is lossless; the converted form is signed with the group version.
- If it can't be represented, the device reports `unsupported (needs agent ≥ x.y)` instead of failing, and the console flags the gap during preflight, before publishing.
- Agents never apply a setting major they don't know.

**Server-to-server and edge:**

- Edge caches, staging and cluster nodes exchange a version in the cluster and sync handshakes. During a rolling upgrade, nodes run mixed versions; the newer node speaks the older protocol until every node is upgraded and the leader raises the cluster's protocol level.
- An edge cache on an older release keeps serving content by hash; it only needs a newer release for new edge features.

**Where this is defined:** the versioning rules, the discovery document and the compatibility matrix are part of the phase 0 contracts, and every later contract change states which versions it affects.
