CREATE SEQUENCE ticket_seq AS bigint START WITH 1 INCREMENT BY 1 NO CYCLE;

CREATE TABLE roles (
    id   smallint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name varchar(40) NOT NULL UNIQUE
);

INSERT INTO roles (name) VALUES ('COMPLAINANT'), ('AGENT'), ('ADMIN');

CREATE TABLE departments (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    code        varchar(40) NOT NULL UNIQUE,
    name        varchar(120) NOT NULL,
    active      boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE users (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email                 varchar(254) NOT NULL,
    display_name          varchar(120) NOT NULL,
    password_hash         varchar(255) NOT NULL,
    department_id         uuid REFERENCES departments (id),
    enabled               boolean NOT NULL DEFAULT true,
    failed_login_attempts integer NOT NULL DEFAULT 0 CHECK (failed_login_attempts >= 0),
    locked_until          timestamptz,
    created_at            timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at            timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE UNIQUE INDEX users_email_ci_uk ON users (lower(email));
CREATE INDEX users_department_idx ON users (department_id) WHERE department_id IS NOT NULL;

CREATE TABLE user_roles (
    user_id uuid NOT NULL REFERENCES users (id),
    role_id smallint NOT NULL REFERENCES roles (id),
    PRIMARY KEY (user_id, role_id)
);

CREATE INDEX user_roles_role_idx ON user_roles (role_id, user_id);

CREATE TABLE refresh_tokens (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         uuid NOT NULL REFERENCES users (id),
    family_id       uuid NOT NULL,
    parent_token_id uuid UNIQUE,
    token_hash      bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    issued_at       timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at      timestamptz NOT NULL,
    consumed_at     timestamptz,
    revoked_at      timestamptz,
    CONSTRAINT refresh_tokens_valid_lifetime CHECK (expires_at > issued_at),
    CONSTRAINT refresh_tokens_lineage_uk UNIQUE (id, family_id, user_id),
    CONSTRAINT refresh_tokens_parent_fk FOREIGN KEY (parent_token_id, family_id, user_id)
        REFERENCES refresh_tokens (id, family_id, user_id),
    CONSTRAINT refresh_tokens_no_self_parent CHECK (parent_token_id <> id)
);

CREATE UNIQUE INDEX refresh_tokens_family_root_uk ON refresh_tokens (family_id)
    WHERE parent_token_id IS NULL;
CREATE INDEX refresh_tokens_family_idx ON refresh_tokens (family_id);
CREATE INDEX refresh_tokens_user_idx ON refresh_tokens (user_id);
CREATE INDEX refresh_tokens_expiry_idx ON refresh_tokens (expires_at);

CREATE TABLE complaint_categories (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    department_id uuid NOT NULL REFERENCES departments (id),
    code          varchar(40) NOT NULL,
    name          varchar(120) NOT NULL,
    description   varchar(1000),
    active        boolean NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (department_id, code)
);

CREATE TABLE sla_rules (
    category_id        uuid NOT NULL REFERENCES complaint_categories (id),
    priority           varchar(12) NOT NULL CHECK (priority IN ('LOW', 'NORMAL', 'HIGH', 'URGENT')),
    resolution_minutes integer NOT NULL CHECK (resolution_minutes > 0),
    created_at         timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at         timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (category_id, priority)
);

CREATE TABLE tickets (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    ticket_number   varchar(32) NOT NULL UNIQUE,
    version         bigint NOT NULL DEFAULT 0 CHECK (version >= 0),
    department_id   uuid NOT NULL REFERENCES departments (id),
    category_id     uuid NOT NULL REFERENCES complaint_categories (id),
    created_by      uuid NOT NULL REFERENCES users (id),
    assigned_to     uuid REFERENCES users (id),
    subject         varchar(200) NOT NULL,
    description     text NOT NULL,
    status          varchar(24) NOT NULL DEFAULT 'OPEN'
                    CHECK (status IN ('OPEN', 'IN_PROGRESS', 'WAITING_FOR_CUSTOMER', 'RESOLVED', 'CLOSED')),
    priority        varchar(12) NOT NULL DEFAULT 'NORMAL'
                    CHECK (priority IN ('LOW', 'NORMAL', 'HIGH', 'URGENT')),
    sla_due_at      timestamptz NOT NULL,
    sla_breached_at timestamptz,
    resolved_at     timestamptz,
    closed_at       timestamptz,
    archived_at     timestamptz,
    created_at      timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX tickets_queue_idx ON tickets (department_id, status, priority, created_at DESC, id DESC);
CREATE INDEX tickets_owner_idx ON tickets (created_by, created_at DESC, id DESC);
CREATE INDEX tickets_assignee_idx ON tickets (assigned_to, status, created_at DESC, id DESC)
    WHERE assigned_to IS NOT NULL;
CREATE INDEX tickets_category_idx ON tickets (category_id);
CREATE INDEX tickets_unassigned_idx ON tickets (department_id, created_at, id)
    WHERE assigned_to IS NULL AND status = 'OPEN' AND archived_at IS NULL;
CREATE INDEX tickets_sla_due_idx ON tickets (sla_due_at, id)
    WHERE sla_breached_at IS NULL AND archived_at IS NULL
        AND status IN ('OPEN', 'IN_PROGRESS', 'WAITING_FOR_CUSTOMER');

-- A creation transaction can reserve a key before inserting its ticket.
-- Keep the request fingerprint to distinguish a replay from another request using the same key.
CREATE TABLE ticket_idempotency_keys (
    created_by      uuid NOT NULL REFERENCES users (id),
    idempotency_key varchar(128) NOT NULL CHECK (length(btrim(idempotency_key)) > 0),
    request_hash    bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    ticket_id       uuid UNIQUE REFERENCES tickets (id),
    created_at      timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at      timestamptz NOT NULL,
    PRIMARY KEY (created_by, idempotency_key),
    CHECK (expires_at > created_at)
);

CREATE INDEX ticket_idempotency_expiry_idx ON ticket_idempotency_keys (expires_at);

CREATE TABLE ticket_comments (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    ticket_id   uuid NOT NULL REFERENCES tickets (id),
    created_by  uuid NOT NULL REFERENCES users (id),
    body        text NOT NULL CHECK (length(btrim(body)) > 0),
    is_internal boolean NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX ticket_comments_timeline_idx ON ticket_comments (ticket_id, created_at, id);
CREATE INDEX ticket_comments_public_idx ON ticket_comments (ticket_id, created_at, id)
    WHERE NOT is_internal;

CREATE TABLE ticket_attachments (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    ticket_id         uuid NOT NULL REFERENCES tickets (id),
    uploaded_by       uuid NOT NULL REFERENCES users (id),
    original_filename varchar(255) NOT NULL,
    object_key        varchar(512) NOT NULL UNIQUE,
    content_type      varchar(100) NOT NULL
                      CHECK (content_type IN ('application/pdf', 'image/png', 'image/jpeg', 'text/plain')),
    size_bytes        bigint NOT NULL CHECK (size_bytes > 0),
    created_at        timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX ticket_attachments_ticket_idx ON ticket_attachments (ticket_id, created_at, id);

CREATE TABLE ticket_audit_logs (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ticket_id   uuid NOT NULL REFERENCES tickets (id),
    actor_id    uuid REFERENCES users (id),
    action      varchar(64) NOT NULL,
    changes     jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(changes) = 'object'),
    trace_id    varchar(128),
    occurred_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX ticket_audit_logs_timeline_idx ON ticket_audit_logs (ticket_id, occurred_at, id);

CREATE FUNCTION reject_ticket_audit_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'ticket_audit_logs is append-only' USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER ticket_audit_logs_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON ticket_audit_logs
    FOR EACH STATEMENT EXECUTE FUNCTION reject_ticket_audit_mutation();

CREATE TABLE outbox_events (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    ticket_id        uuid NOT NULL REFERENCES tickets (id),
    event_type       varchar(64) NOT NULL,
    payload          jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    occurred_at      timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    available_at     timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    attempt_count    integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    lease_token      uuid,
    lease_expires_at timestamptz,
    published_at     timestamptz,
    last_error       varchar(2000),
    CHECK ((lease_token IS NULL) = (lease_expires_at IS NULL)),
    CHECK (published_at IS NULL OR lease_token IS NULL)
);

CREATE INDEX outbox_events_pending_idx ON outbox_events (available_at, id)
    WHERE published_at IS NULL;
CREATE INDEX outbox_events_ticket_idx ON outbox_events (ticket_id, occurred_at, id);

CREATE TABLE shedlock (
    name       varchar(64) PRIMARY KEY,
    lock_until timestamptz NOT NULL,
    locked_at  timestamptz NOT NULL,
    locked_by  varchar(255) NOT NULL
);
