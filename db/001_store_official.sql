-- QuantStore & QuantOfficial PostgreSQL Schema (db/001_store_official.sql)
-- Standalone isolated schema `quant_store` (ADR-031, zero cross-schema FKs).
-- Mirrors the runtime SQLite WAL schema in services/store-registry/src/store.mjs.

CREATE SCHEMA IF NOT EXISTS quant_store;

-- 1. Registered Mini-App / MCP Skill Developers & Publisher Organizations
CREATE TABLE IF NOT EXISTS quant_store.developers (
  developer_id     TEXT PRIMARY KEY,
  quant_sub        TEXT NOT NULL UNIQUE,
  display_name     TEXT NOT NULL,
  email            TEXT NOT NULL,
  plan             TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'pro', 'enterprise')),
  trust_level      TEXT NOT NULL DEFAULT 'basic' CHECK (
    trust_level IN ('none', 'basic', 'enhanced', 'business', 'government')
  ),
  status           TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Pinned Ed25519 Signing Public Keys (JWKS served to quant-chat QuantMiniBroker)
CREATE TABLE IF NOT EXISTS quant_store.signing_keys (
  kid              TEXT PRIMARY KEY,
  developer_id     TEXT NOT NULL REFERENCES quant_store.developers(developer_id) ON DELETE CASCADE,
  kty              TEXT NOT NULL CHECK (kty = 'OKP'),
  crv              TEXT NOT NULL CHECK (crv = 'Ed25519'),
  x                TEXT NOT NULL,
  use              TEXT NOT NULL DEFAULT 'sig' CHECK (use = 'sig'),
  alg              TEXT NOT NULL DEFAULT 'EdDSA' CHECK (alg = 'EdDSA'),
  status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked')),
  created_at_epoch BIGINT NOT NULL,
  revoked_at       TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_store_keys_dev_status
  ON quant_store.signing_keys (developer_id, status);

-- 3. QuantOfficial Verified Business / Creator / Government / Media Accounts
CREATE TABLE IF NOT EXISTS quant_store.official_accounts (
  account_id          TEXT PRIMARY KEY,
  org_id              TEXT NOT NULL,
  developer_id        TEXT REFERENCES quant_store.developers(developer_id) ON DELETE SET NULL,
  handle              TEXT NOT NULL UNIQUE,
  display_name        TEXT NOT NULL,
  account_type        TEXT NOT NULL CHECK (account_type IN ('business', 'creator', 'government', 'media')),
  category            TEXT NOT NULL,
  description         TEXT NOT NULL DEFAULT '',
  quant_trust_status  TEXT NOT NULL DEFAULT 'pending' CHECK (
    quant_trust_status IN ('none', 'pending', 'basic', 'enhanced', 'business', 'government', 'failed')
  ),
  trust_score         DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (trust_score >= 0 AND trust_score <= 1),
  kyc_reference       TEXT,
  lifecycle_state     TEXT NOT NULL DEFAULT 'PENDING_KYC' CHECK (
    lifecycle_state IN ('PENDING_KYC', 'VERIFIED_OFFICIAL', 'SUSPENDED')
  ),
  badge_tier          TEXT NOT NULL DEFAULT 'UNVERIFIED',
  entitlements_json   JSONB NOT NULL DEFAULT '[]'::jsonb,
  suspension_reason   TEXT,
  verified_at         TIMESTAMPTZ,
  expires_at          TIMESTAMPTZ,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_store_official_dev_state
  ON quant_store.official_accounts (developer_id, lifecycle_state);

CREATE INDEX IF NOT EXISTS idx_quant_store_official_org
  ON quant_store.official_accounts (org_id, lifecycle_state);

-- 4. Mini-App & MCP Skill Submissions, Review State Machine & Published Catalogue
CREATE TABLE IF NOT EXISTS quant_store.miniapp_submissions (
  submission_id       TEXT PRIMARY KEY,
  app_id              TEXT NOT NULL,
  version             TEXT NOT NULL,
  build_id            TEXT NOT NULL,
  developer_id        TEXT NOT NULL REFERENCES quant_store.developers(developer_id) ON DELETE RESTRICT,
  official_account_id TEXT REFERENCES quant_store.official_accounts(account_id) ON DELETE SET NULL,
  listing_type        TEXT NOT NULL DEFAULT 'mini_app' CHECK (listing_type IN ('mini_app', 'mcp_skill')),
  manifest_json       JSONB NOT NULL,
  manifest_sha256     TEXT NOT NULL,
  build_tree_sha256   TEXT NOT NULL,
  bundle_sha256       TEXT NOT NULL,
  jws                 TEXT NOT NULL,
  kid                 TEXT NOT NULL REFERENCES quant_store.signing_keys(kid) ON DELETE RESTRICT,
  display_name        TEXT NOT NULL,
  tagline             TEXT NOT NULL DEFAULT '',
  category            TEXT NOT NULL DEFAULT 'utilities',
  age_rating          TEXT NOT NULL DEFAULT '12+',
  capabilities_json   JSONB NOT NULL DEFAULT '[]'::jsonb,
  domains_json        JSONB NOT NULL DEFAULT '[]'::jsonb,
  enforced_csp        TEXT NOT NULL,
  mcp_metadata_json   JSONB,
  install_deep_link   TEXT NOT NULL,
  state               TEXT NOT NULL DEFAULT 'SUBMITTED' CHECK (
    state IN ('SUBMITTED', 'AUTOMATED_SCAN', 'IN_REVIEW', 'APPROVED_PUBLISHED', 'REJECTED')
  ),
  scan_verdict        TEXT CHECK (scan_verdict IN ('PASS', 'WARN', 'FAIL')),
  scan_findings_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
  reviewer_id         TEXT,
  review_notes        TEXT,
  published_at        TIMESTAMPTZ,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (app_id, version),
  UNIQUE (app_id, build_id)
);

CREATE INDEX IF NOT EXISTS idx_quant_store_submissions_state_cat
  ON quant_store.miniapp_submissions (state, listing_type, category, published_at DESC);

CREATE INDEX IF NOT EXISTS idx_quant_store_submissions_app
  ON quant_store.miniapp_submissions (app_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_quant_store_submissions_dev
  ON quant_store.miniapp_submissions (developer_id, state);

-- 5. L1-L4 Certificate & Mini-App Revocation List (CRL Feed for quant-chat QuantMiniBroker)
CREATE TABLE IF NOT EXISTS quant_store.crl_revocations (
  seq                 BIGSERIAL PRIMARY KEY,
  revocation_id       TEXT NOT NULL UNIQUE,
  target_type         TEXT NOT NULL CHECK (target_type IN ('app_id', 'developer_id', 'kid', 'bundle_sha256')),
  target_id           TEXT NOT NULL,
  version             TEXT NOT NULL DEFAULT '*',
  level               TEXT NOT NULL CHECK (level IN ('L1_UNLIST', 'L2_SUSPEND', 'L3_KILL', 'L4_PURGE')),
  severity            INTEGER NOT NULL CHECK (severity BETWEEN 1 AND 4),
  reason              TEXT NOT NULL,
  evidence_ref        TEXT,
  operators_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
  revoked_at_epoch    BIGINT NOT NULL,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_store_crl_target
  ON quant_store.crl_revocations (target_type, target_id, severity DESC);

-- 6. Append-Only Audit Log
CREATE TABLE IF NOT EXISTS quant_store.audit_log (
  seq                 BIGSERIAL PRIMARY KEY,
  event_id            TEXT NOT NULL UNIQUE,
  event_type          TEXT NOT NULL,
  actor_id            TEXT NOT NULL,
  subject_type        TEXT NOT NULL,
  subject_id          TEXT NOT NULL,
  payload_json        JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_store_audit_subject
  ON quant_store.audit_log (subject_type, subject_id, seq DESC);
