# BusyStack DAV Common

One Java 25 library for independent DAV servers. It has no web entry point,
automatic configuration or shared database. Use the pinned Maven wrapper
with Temurin 25 and Docker. Run `./mvnw clean verify` for PostgreSQL tests.

## Identity schema contract

Call `IdentityMigrations.migrate` explicitly before allowing requests. Pass
the application's data source, its legacy migration step and its domain
migration step. Use an empty legacy step for a fresh service. Keep enough
pool capacity for the coordinator, Flyway and any concurrent startup work.
The coordinator holds a dedicated transaction-scoped advisory lock in the
same database through all three steps. Each migration stream commits its
own history and can resume after failure. Use a database owner with CREATE
SCHEMA and DDL privileges on public.

The V1 contract in `src/main/resources/db/dav-common` defines the account,
principal, credential, session, OAuth, external identity, recovery, audit
and browser state in public. Only Flyway's history belongs to
`dav_common_migrations`. A transaction-local reference schema is created
from the same DDL used for fresh installation. V1 compares required object
names, column types, defaults, nullability, collations, keys, constraints,
indexes and common triggers. It preserves additional application hooks.
Drift aborts startup. Investigate the reported object and restore the
compatible schema from verified data before retrying. Never modify Flyway
history to force adoption. The name `dav_identity_reference` must be free.

The test-only legacy SQL is a snapshot of CalDAV V1–V19 at
`5d20fbd3a1378a3aeca27ad4a2d9e43b10d3987c`. No legacy migration is
packaged in this library. The fixture exercises database compatibility,
including the V9 membership hook. It does not qualify browser sessions.

## Staging

Run `./mvnw clean deploy -DaltDeploymentRepository=stage::file:///absolute/empty/directory`
with a fresh Maven cache. Use a new directory for each candidate. The CI
artifact contains Maven-layout files and a SHA-256 inventory. It is a
development candidate only. Promotion requires owner approval, verification
of the final source and a separately configured registry.
