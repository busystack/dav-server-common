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

## HTTP and DAV

`DavUris` checks the origin and decodes individual path segments. The application
must validate its mount point, name policy and length limits. Resolve each
`DavIf` resource under the same transaction as the protected mutation. Supply
all effective lock and synchronization tokens. Evaluate ordinary HTTP conditions
against the committed representation using `HttpConditions`. `DavXml` is bounded
and intended for control messages. Stream file bytes separately.

## Digest integration prototype

`DavDigest.install` explicitly attaches Tomcat's Digest authenticator and Realm
to an embedded context. Select only DAV routes. The connector must see HTTPS,
including behind a trusted proxy. Preserve the original path and query.
Call `authenticate` before Spring replaces the servlet principal. The preauthentication
result carries the credential UUID for a new policy check. Basic and Bearer
requests pass through to the application's filters.

Issue separate random credentials after recent MFA. Login is `dav-<credential UUID>`.
The verifier in public.dav_credentials is specific to SHA-256 and the BusyStack DAV
realm. Protect database access and backups as credentials. Changing the realm
requires new credentials. Only one serving instance is supported for Digest
because nonce state is local. Restart requires a new challenge.

`DavDigestIT` requires curl with Digest support, the JDK keytool, Docker and
loopback TLS. It checks Tomcat routing and servlet preauthentication. Its
downstream sentinel does not qualify Spring Basic, OAuth or reverse proxy behavior.

Applications importing IdentityConfiguration can set busystack.dav.digest-enabled=true
with server.ssl.enabled=true. A reverse proxy must use HTTPS to Tomcat and preserve
the raw path, configured context and query. The standard account page then offers
separate Digest issuance with a single-use intent and recent local MFA.
SpringDigestIT exercises this configuration with a TLS proxy and a local PKCE
grant seeded after the interactive step. Production browser sign-in and replicated
Digest require separate verification.
