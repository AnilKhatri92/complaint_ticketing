-- If the migration role cannot install extensions, a database administrator
-- must provision pgvector in this database before running Flyway.
CREATE EXTENSION IF NOT EXISTS vector;

ALTER TABLE complaint_categories ADD CONSTRAINT complaint_categories_id_department_uk
    UNIQUE (id, department_id);

CREATE TABLE ticket_ai_metadata (
    ticket_id               uuid PRIMARY KEY REFERENCES tickets (id) ON DELETE CASCADE,
    ai_summary              varchar(3000) NOT NULL,
    sentiment               varchar(12) NOT NULL
                            CHECK (sentiment IN ('POSITIVE', 'NEUTRAL', 'NEGATIVE', 'FRUSTRATED')),
    urgency_score           smallint NOT NULL CHECK (urgency_score BETWEEN 1 AND 10),
    suggested_category_id   uuid,
    suggested_department_id uuid REFERENCES departments (id),
    suggested_priority      varchar(10) NOT NULL
                            CHECK (suggested_priority IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    confidence_score        numeric NOT NULL CHECK (confidence_score BETWEEN 0 AND 1),
    applied_automatically   boolean NOT NULL DEFAULT false,
    model_version           varchar(255) NOT NULL,
    created_at              timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (suggested_category_id, suggested_department_id)
        REFERENCES complaint_categories (id, department_id),
    CHECK (suggested_category_id IS NULL OR suggested_department_id IS NOT NULL),
    CHECK (NOT applied_automatically OR
           (confidence_score >= 0.8500 AND suggested_category_id IS NOT NULL))
);

-- Search authorizes ticket vectors through the current tickets row, not a
-- captured department/assignee that could go stale when a ticket is moved.
CREATE TABLE ticket_embeddings (
    ticket_id         uuid PRIMARY KEY REFERENCES tickets (id) ON DELETE CASCADE,
    embedding_model   varchar(255) NOT NULL,
    embedding         vector(1536) NOT NULL CHECK (vector_norm(embedding) > 0),
    source_version    bigint NOT NULL CHECK (source_version >= 0),
    embedded_at       timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX ticket_embeddings_cosine_hnsw_idx ON ticket_embeddings
    USING hnsw (embedding vector_cosine_ops);

CREATE TABLE knowledge_base_docs (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    department_id     uuid REFERENCES departments (id),
    title             varchar(255) NOT NULL,
    source_uri        varchar(2048) NOT NULL,
    is_internal       boolean NOT NULL DEFAULT true,
    role_visibility   varchar(40)[] NOT NULL DEFAULT ARRAY['AGENT', 'ADMIN']::varchar(40)[],
    metadata          jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
    active            boolean NOT NULL DEFAULT true,
    created_at        timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at        timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (cardinality(role_visibility) > 0
           AND array_position(role_visibility, NULL) IS NULL
           AND role_visibility <@ ARRAY['COMPLAINANT', 'AGENT', 'ADMIN']::varchar(40)[]),
    CHECK (NOT is_internal OR NOT ('COMPLAINANT' = ANY (role_visibility)))
);

CREATE INDEX knowledge_base_docs_visibility_idx ON knowledge_base_docs (department_id, is_internal)
    WHERE active;
CREATE INDEX knowledge_base_docs_roles_idx ON knowledge_base_docs USING gin (role_visibility)
    WHERE active;

CREATE TABLE knowledge_base_chunks (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    doc_id            uuid NOT NULL REFERENCES knowledge_base_docs (id) ON DELETE CASCADE,
    chunk_index       integer NOT NULL CHECK (chunk_index >= 0),
    content           text NOT NULL CHECK (length(btrim(content)) > 0),
    metadata          jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
    embedding_model   varchar(255) NOT NULL,
    embedding         vector(1536) NOT NULL CHECK (vector_norm(embedding) > 0),
    embedded_at       timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (doc_id, chunk_index)
);

CREATE INDEX knowledge_base_chunks_cosine_hnsw_idx ON knowledge_base_chunks
    USING hnsw (embedding vector_cosine_ops);

CREATE TABLE ai_invocation_logs (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    ticket_id             uuid REFERENCES tickets (id) ON DELETE SET NULL,
    requested_by          uuid NOT NULL REFERENCES users (id),
    task_type             varchar(32) NOT NULL,
    model_name            varchar(255) NOT NULL,
    prompt_tokens         integer CHECK (prompt_tokens >= 0),
    completion_tokens     integer CHECK (completion_tokens >= 0),
    latency_ms            bigint CHECK (latency_ms >= 0),
    confidence_score      numeric(5,4) CHECK (confidence_score BETWEEN 0 AND 1),
    status                varchar(24) NOT NULL
                          CHECK (status IN ('STARTED', 'SUCCEEDED', 'FAILED', 'TIMED_OUT', 'INVALID_INPUT', 'INVALID_OUTPUT',
                                            'BUDGET_EXHAUSTED', 'CIRCUIT_OPEN', 'UNAVAILABLE')),
    was_accepted_by_human boolean,
    created_at            timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at          timestamptz,
    CHECK ((status = 'STARTED') = (completed_at IS NULL)),
    CHECK (was_accepted_by_human IS NULL OR status = 'SUCCEEDED')
);

CREATE INDEX ai_invocation_logs_ticket_idx ON ai_invocation_logs (ticket_id, created_at DESC)
    WHERE ticket_id IS NOT NULL;
CREATE INDEX ai_invocation_logs_user_idx ON ai_invocation_logs (requested_by, created_at DESC);
CREATE INDEX ai_invocation_logs_model_idx ON ai_invocation_logs (model_name, created_at DESC);
