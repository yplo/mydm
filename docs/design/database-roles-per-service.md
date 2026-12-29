# A database login per service

Build spec of one sentence in [Rust-first server, fewer services](rust-first-server-fewer-services.md): "each service connects with its own PostgreSQL role, limited to the tables it needs". Security path: the owner reviews the code before it is merged.

<!-- toc:begin -->
**Contents**

- [Today](#today)
- [What changes](#what-changes)
- [What it does not protect](#what-it-does-not-protect)
- [Upgrading and rolling back](#upgrading-and-rolling-back)
- [Tests](#tests)
<!-- toc:end -->

## Today

`mdm-api`, `mdm-device` and `mdm-broker` all log in as the owner of the database. `mdm-staging` has a limited role only where the admin sets `MDM_STAGING_DB_PASSWORD`. So a fault in the service that answers every device on the network could read console accounts, sessions and API tokens, change policies or drop tables.

## What changes

| Service | Login | May |
| --- | --- | --- |
| `mdm-api` | the login of `MDM_DATABASE_URL`, as today | everything; it runs the migrations and sets up the other roles |
| `mdm-device` | `mdm_device` | write the tables devices report to, add audit rows, read what it sends to devices; nothing on console accounts, sessions, API tokens, single sign-on and the other tables it never uses |
| `mdm-broker` | `mdm_broker` | read devices, device certificates, certificate authorities and commands; write last contact and the public facts of the certificate it shows (`served_certs`); add command results to the ingest queue, which `mdm-device` works off (it can't read the queue, change a command or write the audit log) |
| `mdm-staging` in the same container | `mdm_staging` | as today, now without having to set a password |

A role belongs to the whole PostgreSQL server, so its name starts with the database's: `mdm_device` for the usual database `mdm`, `lab_device` for a second installation in a database `lab` on the same server.

None of them owns a table, so none can change the schema or skip row-level security.

**Every table is classified.** `mdm_db::roles` lists for each role what it writes, appends to and reads. A test fails when a table is in no list, including the list "not for `mdm-device`", so a migration that adds a table has to decide.

**Passwords.** Nothing to set. The supervisor derives each role's password from the password in `MDM_DATABASE_URL` with Argon2id and the role's name, and hands each service a URL with its own login only. The same database password gives the same result, so several containers on one database agree, and changing the database password changes them all at the next start. `MDM_STAGING_DB_PASSWORD` and `MDM_STAGING_DATABASE_URL` keep working and win. The supervisor also takes out of each service's environment what it doesn't need: the bootstrap admin tokens and setup code from everything but `mdm-api`, and `MDM_KEK` from `mdm-staging`.

**Start.**

```mermaid
sequenceDiagram
    participant S as mdm-supervisor
    participant A as mdm-api
    participant D as mdm-device, mdm-broker, mdm-staging
    S->>A: start with the owner's login
    A->>A: migrations, then roles, passwords and rights
    A-->>S: MDM-DB-ROLES ready or unavailable
    S->>D: start, each with its own login (ready) or the owner's (unavailable)
    D->>D: wait until the schema is complete
```

If `mdm-api` says nothing for two minutes, the others start with their own logins anyway: after the first start the roles exist, so devices are served even while `mdm-api` can't start.

**Where roles can't be made** (a managed PostgreSQL whose login has no `CREATEROLE`, or a URL without a password): everything uses the one login as today, and the log says so at each start.

## What it does not protect

`mdm-device` still holds `MDM_KEK` and reads the wrapped signing keys, because it signs enrollment answers and issues device certificates. All services still run as one Unix user, so code running inside `mdm-device` could read `mdm-api`'s environment. This step covers faults in queries and logic; taking over the process is covered only once the signer and the CA are services of their own with their own Unix users, which need the supervisor to start as root.

## Upgrading and rolling back

Runs by itself at the first start. The older release uses the owner's login again and ignores the roles. A service run on its own with `MDM_DATABASE_URL` (tests, the old database-connected edge) uses the login it is given and, when that login owns the schema, runs the migrations as before.

## Tests

- The `mdm-device` and agent end-to-end tests drive the device service as `mdm_device`, so a missing right fails a test.
- `mdm_device` can't read console accounts, sessions or API tokens, can't change a policy version and can't alter a table; `mdm_broker` can't read signing keys.
- Row-level security holds for the new logins inside a request.
- A changed database password, a second start, and a login without `CREATEROLE`.
