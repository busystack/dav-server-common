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
During initial adoption of a logical PostgreSQL backup, the transactional
beforeEachMigrate callback checks three varchar IN constraints against an
independently deparsed and reparsed copy of their exact expected definitions.
If PostgreSQL changed the cast syntax on restore, the callback reinstates
and validates the original constraints. This takes table locks and reads
the affected rows. It changes neither row values nor migration history.
A different allowed value, missing constraint or invalid check still fails.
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

Use `PrincipalDirectory.memberMatch` for RFC 3744 §9.3 on a domain collection.
Traverse only the authorized descendants. Supply their ordinary property
renderer so matching sees the same hrefs as PROPFIND. A self match on a
group returns the group when the current account belongs to it. Matching
never fetches an external URL. The principal scope and member traversal
each reject more than 10,000 entries with 507.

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

## Promotion procedure

The selected release route is GitHub Packages at
`https://maven.pkg.github.com/busystack/dav-server-common`. No anonymous
Central publication is configured. GitHub Packages requires authenticated
Maven reads, including for public packages. Provide credentials for the
server ID `busystack-release` using a private Maven settings file, with
package read access for consumers and package write access only for the
release operator. See the [GitHub Maven registry guide](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-apache-maven-registry).
Use the same authorized release identity with gh to check existing versions.

In a clean checkout, run `python3 scripts/promote-common.py /absolute/stage`
to rehearse against a fresh private file repository. CI uses this mode.
It verifies the source, direct Maven coordinates, checksums and POM,
deploys the exact JAR, POM and CycloneDX attachment, and resolves them
through another empty Maven cache. Record the inventory digest and the
artifact archive digest with the source revision. No build lifecycle
runs during promotion.

After owner approval and integration, qualify the final revision and tag
that exact commit with its immutable version tag. If the revision or bytes
change, repeat acceptance. From that clean tagged checkout, append
`--publish-github --approved-inventory SHA256` to the rehearsal command,
substituting the separately approved SHA-256 of SHA256SUMS. To verify an
existing version without uploading, use `--verify-github` with the same
inventory option. Stop on any mismatch, including a partial upload. Never
replace an existing artifact. Unset BUSYSTACK_DAV_STAGE and independently
requalify each server against the registry before releasing any server.

## Protocol regression evidence

[Protocol requirements](docs/requirements.tsv) links specific obligations to
implementation paths and assertions. A unit row covers the named helper only.
Use the verification artifact from the same workflow run for executed test
results and the staged repository's SOURCE and SHA256SUMS for revision and
artifact identity. Server integration evidence is separate.

For DAV If, use `matchesStates` to evaluate the entire field. RFC 4918
§10.4.3 allows one matching list across resource tags. `matchesAll` is an
explicit conjunction helper. Check token submission and authorization
independently of the Boolean result. For XML commands, filter only direct
recognized instructions. A DAV:prop value or privilege name has its own
grammar and must never be stripped as an unknown command.

See [shared service security](docs/security.md) for password, session, gateway, audit and dependency response policy across the three consumers.
