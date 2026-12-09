-- Data model from spec §9, with fixes recorded in docs/adr/0001-phase0-decisions.md:
--  * policy_versions uniqueness uses NULLS NOT DISTINCT (global rows have tenant_id NULL).
--  * verdicts.verdict is constrained to the four verdict values; tenant_id has an FK.

CREATE TABLE tenants (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE api_keys (
  id            UUID PRIMARY KEY,
  tenant_id     TEXT NOT NULL REFERENCES tenants(id),
  prefix        TEXT NOT NULL UNIQUE,
  key_hash      BYTEA NOT NULL,
  scopes        TEXT[] NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at    TIMESTAMPTZ
);

CREATE TABLE policy_versions (
  id             BIGSERIAL PRIMARY KEY,
  profile        TEXT NOT NULL,
  tenant_id      TEXT REFERENCES tenants(id),        -- NULL = global
  version        INT NOT NULL,
  content_sha256 BYTEA NOT NULL,
  yaml           TEXT NOT NULL,
  created_by     TEXT NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE NULLS NOT DISTINCT (profile, tenant_id, version)
);

CREATE TYPE file_status AS ENUM
  ('AWAITING_UPLOAD','QUEUED','PROCESSING','CLEAN','SANITIZED','REJECTED','REVIEW','EXPIRED','REVOKED');

CREATE TABLE files (
  id              UUID PRIMARY KEY,
  tenant_id       TEXT NOT NULL REFERENCES tenants(id),
  profile         TEXT NOT NULL,
  status          file_status NOT NULL,
  declared_type   TEXT,
  declared_name   TEXT,                    -- truncated, audit only
  input_size      BIGINT,
  input_sha256    BYTEA,
  detected_type   TEXT,
  quarantine_key  TEXT NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ON files (tenant_id, created_at DESC);
CREATE INDEX ON files (tenant_id, input_sha256);

CREATE TABLE verdicts (
  id              BIGSERIAL PRIMARY KEY,
  file_id         UUID NOT NULL REFERENCES files(id),
  tenant_id       TEXT NOT NULL REFERENCES tenants(id),
  verdict         TEXT NOT NULL CHECK (verdict IN ('CLEAN','SANITIZED','REJECTED','REVIEW')),
  reasons         TEXT[] NOT NULL,
  removed         JSONB NOT NULL DEFAULT '[]',
  signals         JSONB NOT NULL DEFAULT '{}',
  stats           JSONB NOT NULL DEFAULT '{}',
  policy_version  INT NOT NULL,
  handler         TEXT NOT NULL,
  handler_version TEXT NOT NULL,
  output_key      TEXT,
  output_type     TEXT,
  output_sha256   BYTEA,
  envelope_key    TEXT,
  sandbox_stats   JSONB,                   -- peak mem, cpu ms, wall ms, kill reason
  reprocess_of    BIGINT REFERENCES verdicts(id),
  is_current      BOOLEAN NOT NULL DEFAULT true,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ON verdicts (file_id) WHERE is_current;

CREATE TABLE webhooks (
  id          UUID PRIMARY KEY,
  tenant_id   TEXT NOT NULL REFERENCES tenants(id),
  url         TEXT NOT NULL,
  secret_ref  TEXT NOT NULL,               -- reference to secret store, not the secret
  events      TEXT[] NOT NULL,
  active      BOOLEAN NOT NULL DEFAULT true
);

CREATE TABLE audit_log (
  id          BIGSERIAL PRIMARY KEY,
  ts          TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor       TEXT NOT NULL,
  action      TEXT NOT NULL,
  target      TEXT,
  details     JSONB NOT NULL,
  prev_hash   BYTEA NOT NULL,
  hash        BYTEA NOT NULL
);
