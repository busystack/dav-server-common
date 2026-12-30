-- Run in one Flyway transaction with a separate history schema. Build a
-- disposable reference on this PostgreSQL server so generated expressions,
-- collation OIDs and index deparsing use exactly the server's dialect.
SET LOCAL search_path = pg_catalog;
CREATE SCHEMA dav_identity_reference;

CREATE FUNCTION dav_identity_reference.describe_contract(ns name)
RETURNS TABLE(kind text, object_name text, definition text)
LANGUAGE sql STABLE AS $catalog$
WITH relations AS (
    SELECT c.* FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid
    WHERE n.nspname=ns
)
SELECT 'relation', r.relname::text, concat_ws('|', r.relkind, r.relpersistence, r.relrowsecurity)
FROM relations r
UNION ALL
SELECT 'column', r.relname||'.'||a.attname,
       concat_ws('|',format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attidentity,
                 a.attgenerated,a.attcollation,pg_get_expr(d.adbin,d.adrelid))
FROM relations r JOIN pg_attribute a ON a.attrelid=r.oid
LEFT JOIN pg_attrdef d ON d.adrelid=r.oid AND d.adnum=a.attnum
WHERE r.relkind='r' AND a.attnum>0 AND NOT a.attisdropped
UNION ALL
SELECT 'constraint',r.relname||'.'||c.conname,
       replace(pg_get_constraintdef(c.oid),ns||'.','')||'|'||c.convalidated
FROM relations r JOIN pg_constraint c ON c.conrelid=r.oid
UNION ALL
SELECT 'index',r.relname::text,replace(pg_get_indexdef(r.oid),ns||'.','')||'|'||i.indisvalid||'|'||i.indisready
FROM relations r JOIN pg_index i ON i.indexrelid=r.oid
UNION ALL
SELECT 'trigger',r.relname||'.'||t.tgname,
       concat_ws('|',replace(pg_get_triggerdef(t.oid),ns||'.',''), t.tgenabled,
                 p.prosecdef,p.proconfig,p.prolang,replace(p.prosrc,ns||'.',''))
FROM relations r JOIN pg_trigger t ON t.tgrelid=r.oid JOIN pg_proc p ON p.oid=t.tgfoid
WHERE NOT t.tgisinternal
$catalog$;

DO $adopt$
DECLARE
    ddl CONSTANT text := $contract$
CREATE TABLE @data@.system_state (
    id integer PRIMARY KEY CHECK (id = 1),
    recovery_epoch uuid NOT NULL DEFAULT gen_random_uuid()
);
INSERT INTO @data@.system_state(id) VALUES (1);

CREATE TABLE @data@.accounts (
    id uuid PRIMARY KEY,
    username text NOT NULL UNIQUE CHECK (username ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$'),
    display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
    password_hash text,
    administrator boolean NOT NULL DEFAULT false,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE @data@.dav_credentials (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES @data@.accounts(id) ON DELETE CASCADE,
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
    verifier text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CHECK (expires_at > created_at)
);
CREATE INDEX dav_credentials_account ON @data@.dav_credentials(account_id);

-- Spent token verifiers remain available for replay detection for the family's lifetime.
-- These are SHA-256 digests of framework-generated high-entropy bearer tokens, never passwords.
CREATE TABLE @data@.oauth_refresh_families (
    authorization_id text PRIMARY KEY CHECK (length(authorization_id) BETWEEN 1 AND 200),
    account_id uuid NOT NULL REFERENCES @data@.accounts(id) ON DELETE CASCADE,
    client_id text NOT NULL CHECK (length(client_id) BETWEEN 1 AND 200),
    recovery_epoch uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CHECK (expires_at > created_at)
);
CREATE INDEX oauth_refresh_families_account ON @data@.oauth_refresh_families(account_id);

CREATE TABLE @data@.oauth_refresh_tokens (
    token_hash char(64) PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    authorization_id text NOT NULL REFERENCES @data@.oauth_refresh_families(authorization_id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz
);
CREATE INDEX oauth_refresh_tokens_family ON @data@.oauth_refresh_tokens(authorization_id);

-- Adapted from Spring Security 7.1.2 JDBC schemas (Apache-2.0).
-- PostgreSQL text/timestamptz substitutions follow the upstream schema instructions.

CREATE TABLE @data@.oauth2_registered_client (
    id varchar(100) NOT NULL,
    client_id varchar(100) NOT NULL,
    client_id_issued_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
    client_secret varchar(200) DEFAULT NULL,
    client_secret_expires_at timestamptz DEFAULT NULL,
    client_name varchar(200) NOT NULL,
    client_authentication_methods varchar(1000) NOT NULL,
    authorization_grant_types varchar(1000) NOT NULL,
    redirect_uris varchar(1000) DEFAULT NULL,
    post_logout_redirect_uris varchar(1000) DEFAULT NULL,
    scopes varchar(1000) NOT NULL,
    client_settings varchar(2000) NOT NULL,
    token_settings varchar(2000) NOT NULL,
    PRIMARY KEY (id)
);

CREATE TABLE @data@.oauth2_authorization (
    id varchar(100) NOT NULL,
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorization_grant_type varchar(100) NOT NULL,
    authorized_scopes varchar(1000) DEFAULT NULL,
    attributes text DEFAULT NULL,
    state varchar(500) DEFAULT NULL,
    authorization_code_value text DEFAULT NULL,
    authorization_code_issued_at timestamptz DEFAULT NULL,
    authorization_code_expires_at timestamptz DEFAULT NULL,
    authorization_code_metadata text DEFAULT NULL,
    access_token_value text DEFAULT NULL,
    access_token_issued_at timestamptz DEFAULT NULL,
    access_token_expires_at timestamptz DEFAULT NULL,
    access_token_metadata text DEFAULT NULL,
    access_token_type varchar(100) DEFAULT NULL,
    access_token_scopes varchar(1000) DEFAULT NULL,
    oidc_id_token_value text DEFAULT NULL,
    oidc_id_token_issued_at timestamptz DEFAULT NULL,
    oidc_id_token_expires_at timestamptz DEFAULT NULL,
    oidc_id_token_metadata text DEFAULT NULL,
    refresh_token_value text DEFAULT NULL,
    refresh_token_issued_at timestamptz DEFAULT NULL,
    refresh_token_expires_at timestamptz DEFAULT NULL,
    refresh_token_metadata text DEFAULT NULL,
    user_code_value text DEFAULT NULL,
    user_code_issued_at timestamptz DEFAULT NULL,
    user_code_expires_at timestamptz DEFAULT NULL,
    user_code_metadata text DEFAULT NULL,
    device_code_value text DEFAULT NULL,
    device_code_issued_at timestamptz DEFAULT NULL,
    device_code_expires_at timestamptz DEFAULT NULL,
    device_code_metadata text DEFAULT NULL,
    PRIMARY KEY (id)
);

CREATE TABLE @data@.oauth2_authorization_consent (
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorities varchar(1000) NOT NULL,
    PRIMARY KEY (registered_client_id, principal_name)
);

CREATE UNIQUE INDEX oauth2_registered_client_client_id ON @data@.oauth2_registered_client(client_id);
CREATE INDEX oauth2_authorization_principal ON @data@.oauth2_authorization(principal_name);
CREATE UNIQUE INDEX oauth2_authorization_code_value ON @data@.oauth2_authorization(authorization_code_value) WHERE authorization_code_value IS NOT NULL;
CREATE UNIQUE INDEX oauth2_authorization_access_token ON @data@.oauth2_authorization(access_token_value) WHERE access_token_value IS NOT NULL;
CREATE UNIQUE INDEX oauth2_authorization_refresh_token ON @data@.oauth2_authorization(refresh_token_value) WHERE refresh_token_value IS NOT NULL;

-- Columns consumed by Spring Security 7.1.2 JdbcUserCredentialRepository;
-- extra foreign keys and ownership metadata keep passkeys tied to stable account IDs.
CREATE TABLE @data@.user_entities (
  id varchar(1000) PRIMARY KEY,
  account_id uuid NOT NULL UNIQUE REFERENCES @data@.accounts(id) ON DELETE CASCADE,
  name varchar(200) NOT NULL,
  display_name varchar(200)
);
CREATE TABLE @data@.user_credentials (
  credential_id varchar(1000) PRIMARY KEY,
  user_entity_user_id varchar(1000) NOT NULL REFERENCES @data@.user_entities(id) ON DELETE CASCADE,
  public_key bytea NOT NULL,
  signature_count bigint CHECK (signature_count >= 0),
  uv_initialized boolean,
  backup_eligible boolean NOT NULL,
  authenticator_transports varchar(1000),
  public_key_credential_type varchar(100),
  backup_state boolean NOT NULL,
  attestation_object bytea,
  attestation_client_data_json bytea,
  created timestamp,
  last_used timestamp,
  label varchar(1000) NOT NULL
);
CREATE INDEX user_credentials_user ON @data@.user_credentials(user_entity_user_id);
-- Tombstones prevent an assertion read before removal from reinserting a deleted key.
CREATE TABLE @data@.passkey_revocations (
  credential_id varchar(1000) PRIMARY KEY,
  revoked_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE @data@.external_identities (
  issuer text COLLATE "C" NOT NULL CHECK (length(issuer) BETWEEN 1 AND 2048),
  subject text COLLATE "C" NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
  account_id uuid NOT NULL UNIQUE REFERENCES @data@.accounts(id) ON DELETE CASCADE,
  source text NOT NULL CHECK (source IN ('ALLOWLIST','LINKED')),
  last_verified_at timestamptz NOT NULL,
  linked_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (issuer,subject)
);

-- Standard Spring Session JDBC 4.1.1 PostgreSQL schema (Apache-2.0), managed by Flyway.
CREATE TABLE @data@.SPRING_SESSION (
    PRIMARY_ID CHAR(36) NOT NULL,
    SESSION_ID CHAR(36) NOT NULL,
    CREATION_TIME BIGINT NOT NULL,
    LAST_ACCESS_TIME BIGINT NOT NULL,
    MAX_INACTIVE_INTERVAL INT NOT NULL,
    EXPIRY_TIME BIGINT NOT NULL,
    PRINCIPAL_NAME VARCHAR(100),
    CONSTRAINT SPRING_SESSION_PK PRIMARY KEY (PRIMARY_ID)
);
CREATE UNIQUE INDEX SPRING_SESSION_IX1 ON @data@.SPRING_SESSION (SESSION_ID);
CREATE INDEX SPRING_SESSION_IX2 ON @data@.SPRING_SESSION (EXPIRY_TIME);
CREATE INDEX SPRING_SESSION_IX3 ON @data@.SPRING_SESSION (PRINCIPAL_NAME);
CREATE TABLE @data@.SPRING_SESSION_ATTRIBUTES (
    SESSION_PRIMARY_ID CHAR(36) NOT NULL,
    ATTRIBUTE_NAME VARCHAR(200) NOT NULL,
    ATTRIBUTE_BYTES BYTEA NOT NULL,
    CONSTRAINT SPRING_SESSION_ATTRIBUTES_PK PRIMARY KEY (SESSION_PRIMARY_ID, ATTRIBUTE_NAME),
    CONSTRAINT SPRING_SESSION_ATTRIBUTES_FK FOREIGN KEY (SESSION_PRIMARY_ID) REFERENCES @data@.SPRING_SESSION(PRIMARY_ID) ON DELETE CASCADE
);

-- Captured at credential lookup, so a login already validating an old credential cannot
-- create a valid session after disable/recovery changes this generation.
ALTER TABLE @data@.accounts ADD COLUMN security_epoch uuid NOT NULL DEFAULT gen_random_uuid();

CREATE TABLE @data@.account_recovery_codes (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES @data@.accounts(id) ON DELETE CASCADE,
    token_hash char(64) NOT NULL CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    recovery_epoch uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    revoked_at timestamptz,
    CHECK (expires_at > created_at)
);
CREATE INDEX account_recovery_codes_account ON @data@.account_recovery_codes(account_id);

CREATE TABLE @data@.webauthn_ceremonies (
    id uuid NOT NULL UNIQUE,
    session_id char(36) NOT NULL,
    purpose varchar(12) NOT NULL CHECK (purpose IN ('AUTHENTICATE','REGISTER')),
    account_id uuid REFERENCES @data@.accounts(id) ON DELETE CASCADE,
    security_epoch uuid,
    recovery_epoch uuid NOT NULL,
    challenge_hash char(64) NOT NULL CHECK (challenge_hash ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (session_id, purpose),
    CHECK ((account_id IS NULL) = (security_epoch IS NULL)),
    CHECK (expires_at > created_at)
);
CREATE INDEX webauthn_ceremonies_expiry ON @data@.webauthn_ceremonies(expires_at);

CREATE TABLE @data@.login_throttle (
    bucket_key char(64) PRIMARY KEY CHECK (bucket_key ~ '^[0-9a-f]{64}$'),
    window_started timestamptz NOT NULL,
    attempts integer NOT NULL CHECK (attempts BETWEEN 0 AND 1000),
    blocked_until timestamptz,
    expires_at timestamptz NOT NULL
);
CREATE INDEX login_throttle_expiry ON @data@.login_throttle(expires_at);

CREATE TABLE @data@.security_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    account_id uuid REFERENCES @data@.accounts(id) ON DELETE SET NULL,
    action varchar(40) NOT NULL,
    outcome varchar(12) NOT NULL CHECK (outcome IN ('SUCCESS','FAILURE','THROTTLED')),
    peer_hash char(64) CHECK (peer_hash IS NULL OR peer_hash ~ '^[0-9a-f]{64}$')
);
CREATE INDEX security_audit_time ON @data@.security_audit(occurred_at);

ALTER TABLE @data@.oauth2_registered_client
    ADD CONSTRAINT oauth2_registered_client_client_id_key
    UNIQUE USING INDEX oauth2_registered_client_client_id;
ALTER TABLE @data@.oauth2_authorization
    ADD CONSTRAINT oauth2_authorization_client_fk
    FOREIGN KEY (registered_client_id) REFERENCES @data@.oauth2_registered_client(id) ON DELETE CASCADE;
ALTER TABLE @data@.oauth2_authorization_consent
    ADD CONSTRAINT oauth2_authorization_consent_client_fk
    FOREIGN KEY (registered_client_id) REFERENCES @data@.oauth2_registered_client(id) ON DELETE CASCADE;
ALTER TABLE @data@.oauth_refresh_families
    ADD CONSTRAINT oauth_refresh_families_client_fk
    FOREIGN KEY (client_id) REFERENCES @data@.oauth2_registered_client(client_id) ON DELETE CASCADE;

-- Account and group principal IDs share one durable namespace; retired IDs are never recycled.
CREATE TABLE @data@.dav_principals (
    id uuid PRIMARY KEY,
    kind text NOT NULL CHECK(kind IN ('ACCOUNT','GROUP'))
);
CREATE FUNCTION @data@.dav_account_principal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO @data@.dav_principals(id,kind) VALUES(NEW.id,'ACCOUNT');
    RETURN NEW;
END $$;
CREATE TRIGGER dav_account_principal BEFORE INSERT ON @data@.accounts FOR EACH ROW EXECUTE FUNCTION @data@.dav_account_principal();
ALTER TABLE @data@.accounts ADD CONSTRAINT accounts_principal_fk FOREIGN KEY(id) REFERENCES @data@.dav_principals(id);

CREATE TABLE @data@.sharing_groups (
    id uuid PRIMARY KEY REFERENCES @data@.dav_principals(id),
    name text NOT NULL UNIQUE CHECK(length(name) BETWEEN 1 AND 200),
    created_by uuid NOT NULL REFERENCES @data@.accounts(id),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE FUNCTION @data@.dav_group_principal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO @data@.dav_principals(id,kind) VALUES(NEW.id,'GROUP');
    RETURN NEW;
END $$;
CREATE TRIGGER dav_group_principal BEFORE INSERT ON @data@.sharing_groups FOR EACH ROW EXECUTE FUNCTION @data@.dav_group_principal();
CREATE TABLE @data@.sharing_group_members (
    group_id uuid NOT NULL REFERENCES @data@.sharing_groups(id) ON DELETE CASCADE,
    account_id uuid NOT NULL REFERENCES @data@.accounts(id) ON DELETE CASCADE,
    PRIMARY KEY(group_id,account_id)
);
CREATE INDEX sharing_group_members_account ON @data@.sharing_group_members(account_id,group_id);

-- Opaque administrative targets survive deletion of the target resource. Historical rows
-- intentionally remain unclassified. No names, calendar metadata, secrets or free text.
ALTER TABLE @data@.security_audit
    ADD COLUMN target_type varchar(16),
    ADD COLUMN target_id uuid,
    ADD COLUMN related_account_id uuid,
    ADD CONSTRAINT security_audit_target CHECK (
        (target_type IS NULL AND target_id IS NULL AND related_account_id IS NULL)
        OR (target_type IS NOT NULL AND target_type IN ('ACCOUNT','GROUP') AND target_id IS NOT NULL
            AND (related_account_id IS NULL OR target_type='GROUP'))
    );

-- A singleton permanent latch. Existing installations, including disabled accounts,
-- are initialized. No account deletion or recovery can reopen this latch.
CREATE TABLE @data@.installation_state (
    id integer PRIMARY KEY CHECK (id = 1),
    initialized boolean NOT NULL,
    code_verifier bytea,
    expires_at timestamptz,
    failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    initial_administrator uuid,
    welcome_completed_at timestamptz,
    CHECK ((code_verifier IS NULL) = (expires_at IS NULL)),
    CHECK (NOT initialized OR code_verifier IS NULL)
);
INSERT INTO @data@.installation_state(id, initialized)
VALUES (1, EXISTS(SELECT 1 FROM @data@.accounts));

-- Also cover established offline bootstrap and closed OIDC provisioning. Serialize
-- against browser claims and code issuance even when another process inserts.
CREATE FUNCTION @data@.close_initialization() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE @data@.installation_state SET initialized=true, code_verifier=NULL, expires_at=NULL
    WHERE id=1 AND NOT initialized;
    RETURN NEW;
END;
$$;
CREATE TRIGGER close_initialization BEFORE INSERT ON @data@.accounts
FOR EACH ROW EXECUTE FUNCTION @data@.close_initialization();

ALTER TABLE @data@.accounts ADD COLUMN recovery_code_generation uuid;

CREATE TABLE @data@.browser_issuance_intents (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES @data@.accounts(id) ON DELETE CASCADE,
    security_epoch uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('APPLICATION_PASSWORD', 'RECOVERY_CODES')),
    context varchar(64) NOT NULL,
    expected_generation uuid,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    result_id uuid,
    CHECK (result_id IS NULL OR consumed_at IS NOT NULL)
);

CREATE INDEX browser_issuance_intents_expiry ON @data@.browser_issuance_intents (expires_at);
CREATE INDEX browser_issuance_intents_account_pending
    ON @data@.browser_issuance_intents (account_id) WHERE consumed_at IS NULL;

-- Short-lived browser flows share a stable scope through legitimate session rotation.
CREATE TABLE @data@.browser_flow_state (
    scope varchar(128) NOT NULL,
    section varchar(32) NOT NULL,
    payload text NOT NULL CHECK (octet_length(payload) <= 262144),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (scope, section)
);
CREATE INDEX browser_flow_state_expiry ON @data@.browser_flow_state(expires_at);

$contract$;
    drift text;
BEGIN
    EXECUTE replace(ddl,'@data@','dav_identity_reference');
    IF NOT EXISTS (
        SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='public' AND c.relname IN (
            SELECT object_name FROM dav_identity_reference.describe_contract('dav_identity_reference')
            WHERE kind='relation')
    ) AND NOT EXISTS (
        SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname='public' AND p.proname IN
            ('dav_account_principal','dav_group_principal','close_initialization')
    ) THEN
        EXECUTE replace(ddl,'@data@','public');
    END IF;

    -- Extra domain constraints and triggers are legitimate. Compare only
    -- required identities. No updates or deletes run against adopted tables.
    WITH required AS MATERIALIZED (
        SELECT * FROM dav_identity_reference.describe_contract('dav_identity_reference')
    ), actual AS MATERIALIZED (
        SELECT * FROM dav_identity_reference.describe_contract('public')
    )
    SELECT string_agg(r.kind||' '||r.object_name||
                 CASE WHEN a.kind IS NULL THEN ' missing' ELSE ' incompatible' END,
                 ', ' ORDER BY r.kind,r.object_name)
    INTO drift FROM required r LEFT JOIN actual a USING(kind,object_name)
    WHERE r.definition IS DISTINCT FROM a.definition;
    IF drift IS NOT NULL THEN
        RAISE EXCEPTION 'Identity schema drift in public: %', drift;
    END IF;
    IF NOT EXISTS (SELECT FROM public.system_state WHERE id=1)
       OR NOT EXISTS (SELECT FROM public.installation_state WHERE id=1)
       OR (EXISTS (SELECT FROM public.accounts) AND
           NOT (SELECT initialized FROM public.installation_state WHERE id=1)) THEN
        RAISE EXCEPTION 'Identity schema drift in public: missing or inconsistent singleton state';
    END IF;
END
$adopt$;

-- This schema was created above without IF NOT EXISTS. It cannot contain
-- pre-existing user objects. Nothing is moved between schemas.
DROP SCHEMA dav_identity_reference CASCADE;
