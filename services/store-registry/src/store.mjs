/**
 * SQLite WAL persistence store (node:sqlite) for QuantStore `store-registry`.
 *
 * Mirrors `db/001_store_official.sql` table-for-table with WAL durability
 * (`journal_mode = WAL`, `synchronous = FULL`, `foreign_keys = ON`) and zero
 * external npm dependencies.
 */

import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS developers (
  developer_id     TEXT PRIMARY KEY,
  quant_sub        TEXT NOT NULL UNIQUE,
  display_name     TEXT NOT NULL,
  email            TEXT NOT NULL,
  plan             TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'pro', 'enterprise')),
  trust_level      TEXT NOT NULL DEFAULT 'basic' CHECK (
    trust_level IN ('none', 'basic', 'enhanced', 'business', 'government')
  ),
  status           TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
  created_at       TEXT NOT NULL,
  updated_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signing_keys (
  kid              TEXT PRIMARY KEY,
  developer_id     TEXT NOT NULL REFERENCES developers(developer_id) ON DELETE CASCADE,
  kty              TEXT NOT NULL CHECK (kty = 'OKP'),
  crv              TEXT NOT NULL CHECK (crv = 'Ed25519'),
  x                TEXT NOT NULL,
  use              TEXT NOT NULL DEFAULT 'sig' CHECK (use = 'sig'),
  alg              TEXT NOT NULL DEFAULT 'EdDSA' CHECK (alg = 'EdDSA'),
  status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked')),
  created_at_epoch INTEGER NOT NULL,
  revoked_at       TEXT,
  created_at       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_signing_keys_dev_status
  ON signing_keys (developer_id, status);

CREATE TABLE IF NOT EXISTS official_accounts (
  account_id          TEXT PRIMARY KEY,
  org_id              TEXT NOT NULL,
  developer_id        TEXT REFERENCES developers(developer_id) ON DELETE SET NULL,
  handle              TEXT NOT NULL UNIQUE,
  display_name        TEXT NOT NULL,
  account_type        TEXT NOT NULL CHECK (account_type IN ('business', 'creator', 'government', 'media')),
  category            TEXT NOT NULL,
  description         TEXT NOT NULL DEFAULT '',
  quant_trust_status  TEXT NOT NULL DEFAULT 'pending' CHECK (
    quant_trust_status IN ('none', 'pending', 'basic', 'enhanced', 'business', 'government', 'failed')
  ),
  trust_score         REAL NOT NULL DEFAULT 0 CHECK (trust_score >= 0 AND trust_score <= 1),
  kyc_reference       TEXT,
  lifecycle_state     TEXT NOT NULL DEFAULT 'PENDING_KYC' CHECK (
    lifecycle_state IN ('PENDING_KYC', 'VERIFIED_OFFICIAL', 'SUSPENDED')
  ),
  badge_tier          TEXT NOT NULL DEFAULT 'UNVERIFIED',
  entitlements_json   TEXT NOT NULL DEFAULT '[]',
  suspension_reason   TEXT,
  verified_at         TEXT,
  expires_at          TEXT,
  created_at          TEXT NOT NULL,
  updated_at          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_official_dev_state
  ON official_accounts (developer_id, lifecycle_state);

CREATE INDEX IF NOT EXISTS idx_official_org
  ON official_accounts (org_id, lifecycle_state);

CREATE TABLE IF NOT EXISTS miniapp_submissions (
  submission_id       TEXT PRIMARY KEY,
  app_id              TEXT NOT NULL,
  version             TEXT NOT NULL,
  build_id            TEXT NOT NULL,
  developer_id        TEXT NOT NULL REFERENCES developers(developer_id) ON DELETE RESTRICT,
  official_account_id TEXT REFERENCES official_accounts(account_id) ON DELETE SET NULL,
  listing_type        TEXT NOT NULL DEFAULT 'mini_app' CHECK (listing_type IN ('mini_app', 'mcp_skill')),
  manifest_json       TEXT NOT NULL,
  manifest_sha256     TEXT NOT NULL,
  build_tree_sha256   TEXT NOT NULL,
  bundle_sha256       TEXT NOT NULL,
  jws                 TEXT NOT NULL,
  kid                 TEXT NOT NULL REFERENCES signing_keys(kid) ON DELETE RESTRICT,
  display_name        TEXT NOT NULL,
  tagline             TEXT NOT NULL DEFAULT '',
  category            TEXT NOT NULL DEFAULT 'utilities',
  age_rating          TEXT NOT NULL DEFAULT '12+',
  capabilities_json   TEXT NOT NULL DEFAULT '[]',
  domains_json        TEXT NOT NULL DEFAULT '[]',
  enforced_csp        TEXT NOT NULL,
  mcp_metadata_json   TEXT,
  install_deep_link   TEXT NOT NULL,
  state               TEXT NOT NULL DEFAULT 'SUBMITTED' CHECK (
    state IN ('SUBMITTED', 'AUTOMATED_SCAN', 'IN_REVIEW', 'APPROVED_PUBLISHED', 'REJECTED')
  ),
  scan_verdict        TEXT CHECK (scan_verdict IS NULL OR scan_verdict IN ('PASS', 'WARN', 'FAIL')),
  scan_findings_json  TEXT NOT NULL DEFAULT '[]',
  reviewer_id         TEXT,
  review_notes        TEXT,
  published_at        TEXT,
  created_at          TEXT NOT NULL,
  updated_at          TEXT NOT NULL,
  UNIQUE (app_id, version),
  UNIQUE (app_id, build_id)
);

CREATE INDEX IF NOT EXISTS idx_submissions_state_cat
  ON miniapp_submissions (state, listing_type, category, published_at DESC);

CREATE INDEX IF NOT EXISTS idx_submissions_app
  ON miniapp_submissions (app_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_submissions_dev
  ON miniapp_submissions (developer_id, state);

CREATE TABLE IF NOT EXISTS crl_revocations (
  seq                 INTEGER PRIMARY KEY AUTOINCREMENT,
  revocation_id       TEXT NOT NULL UNIQUE,
  target_type         TEXT NOT NULL CHECK (target_type IN ('app_id', 'developer_id', 'kid', 'bundle_sha256')),
  target_id           TEXT NOT NULL,
  version             TEXT NOT NULL DEFAULT '*',
  level               TEXT NOT NULL CHECK (level IN ('L1_UNLIST', 'L2_SUSPEND', 'L3_KILL', 'L4_PURGE')),
  severity            INTEGER NOT NULL CHECK (severity BETWEEN 1 AND 4),
  reason              TEXT NOT NULL,
  evidence_ref        TEXT,
  operators_json      TEXT NOT NULL DEFAULT '[]',
  revoked_at_epoch    INTEGER NOT NULL,
  created_at          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_crl_target
  ON crl_revocations (target_type, target_id, severity DESC);

CREATE TABLE IF NOT EXISTS audit_log (
  seq                 INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id            TEXT NOT NULL UNIQUE,
  event_type          TEXT NOT NULL,
  actor_id            TEXT NOT NULL,
  subject_type        TEXT NOT NULL,
  subject_id          TEXT NOT NULL,
  payload_json        TEXT NOT NULL DEFAULT '{}',
  created_at          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_subject
  ON audit_log (subject_type, subject_id, seq DESC);
`;

function parseJsonSafe(raw, fallback) {
  if (raw === null || raw === undefined) return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

export class StoreRegistryStore {
  constructor(dbPath = ':memory:') {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = FULL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec(SCHEMA);
  }

  getJournalMode() {
    const row = this.db.prepare('PRAGMA journal_mode;').get();
    return row?.journal_mode ?? 'unknown';
  }

  close() {
    this.db.close();
  }

  // --- Developers ---

  insertDeveloper(dev) {
    this.db
      .prepare(
        `INSERT INTO developers (
          developer_id, quant_sub, display_name, email, plan, trust_level, status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        dev.developer_id,
        dev.quant_sub,
        dev.display_name,
        dev.email,
        dev.plan,
        dev.trust_level,
        dev.status,
        dev.created_at,
        dev.updated_at,
      );
    return this.getDeveloper(dev.developer_id);
  }

  getDeveloper(developerId) {
    return this.db.prepare('SELECT * FROM developers WHERE developer_id = ?').get(developerId) ?? null;
  }

  updateDeveloperTrustLevel(developerId, trustLevel, updatedAt) {
    this.db
      .prepare('UPDATE developers SET trust_level = ?, updated_at = ? WHERE developer_id = ?')
      .run(trustLevel, updatedAt, developerId);
    return this.getDeveloper(developerId);
  }

  // --- Signing Keys (JWKS) ---

  insertSigningKey(key) {
    this.db
      .prepare(
        `INSERT INTO signing_keys (
          kid, developer_id, kty, crv, x, use, alg, status, created_at_epoch, revoked_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        key.kid,
        key.developer_id,
        key.kty,
        key.crv,
        key.x,
        key.use,
        key.alg,
        key.status,
        key.created_at_epoch,
        key.revoked_at ?? null,
        key.created_at,
      );
    return this.getSigningKey(key.kid);
  }

  getSigningKey(kid) {
    return this.db.prepare('SELECT * FROM signing_keys WHERE kid = ?').get(kid) ?? null;
  }

  listSigningKeys({ developerId = null, includeRevoked = false } = {}) {
    const clauses = [];
    const params = [];
    if (developerId) {
      clauses.push('developer_id = ?');
      params.push(developerId);
    }
    if (!includeRevoked) {
      clauses.push("status = 'active'");
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    return this.db
      .prepare(`SELECT * FROM signing_keys ${where} ORDER BY created_at_epoch DESC`)
      .all(...params);
  }

  revokeSigningKey(kid, revokedAt) {
    this.db
      .prepare("UPDATE signing_keys SET status = 'revoked', revoked_at = ? WHERE kid = ?")
      .run(revokedAt, kid);
    return this.getSigningKey(kid);
  }

  // --- QuantOfficial Accounts ---

  #hydrateOfficial(row) {
    if (!row) return null;
    return {
      ...row,
      entitlements: parseJsonSafe(row.entitlements_json, []),
    };
  }

  insertOfficialAccount(account) {
    this.db
      .prepare(
        `INSERT INTO official_accounts (
          account_id, org_id, developer_id, handle, display_name, account_type,
          category, description, quant_trust_status, trust_score, kyc_reference,
          lifecycle_state, badge_tier, entitlements_json, suspension_reason,
          verified_at, expires_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        account.account_id,
        account.org_id,
        account.developer_id ?? null,
        account.handle,
        account.display_name,
        account.account_type,
        account.category,
        account.description,
        account.quant_trust_status,
        account.trust_score,
        account.kyc_reference ?? null,
        account.lifecycle_state,
        account.badge_tier,
        JSON.stringify(account.entitlements ?? []),
        account.suspension_reason ?? null,
        account.verified_at ?? null,
        account.expires_at ?? null,
        account.created_at,
        account.updated_at,
      );
    return this.getOfficialAccount(account.account_id);
  }

  getOfficialAccount(accountId) {
    const row = this.db.prepare('SELECT * FROM official_accounts WHERE account_id = ?').get(accountId);
    return this.#hydrateOfficial(row);
  }

  getOfficialAccountByDeveloper(developerId) {
    const row = this.db
      .prepare(
        `SELECT * FROM official_accounts
         WHERE developer_id = ?
         ORDER BY CASE lifecycle_state WHEN 'VERIFIED_OFFICIAL' THEN 0 WHEN 'PENDING_KYC' THEN 1 ELSE 2 END,
                  updated_at DESC
         LIMIT 1`,
      )
      .get(developerId);
    return this.#hydrateOfficial(row);
  }

  listOfficialAccounts({ lifecycleState = null } = {}) {
    const rows = lifecycleState
      ? this.db
          .prepare('SELECT * FROM official_accounts WHERE lifecycle_state = ? ORDER BY updated_at DESC')
          .all(lifecycleState)
      : this.db.prepare('SELECT * FROM official_accounts ORDER BY updated_at DESC').all();
    return rows.map((r) => this.#hydrateOfficial(r));
  }

  updateOfficialAccount(accountId, fields) {
    const current = this.getOfficialAccount(accountId);
    if (!current) return null;
    const next = {
      quant_trust_status: fields.quant_trust_status ?? current.quant_trust_status,
      trust_score: fields.trust_score ?? current.trust_score,
      kyc_reference: fields.kyc_reference !== undefined ? fields.kyc_reference : current.kyc_reference,
      lifecycle_state: fields.lifecycle_state ?? current.lifecycle_state,
      badge_tier: fields.badge_tier ?? current.badge_tier,
      entitlements_json: JSON.stringify(fields.entitlements ?? current.entitlements),
      suspension_reason:
        fields.suspension_reason !== undefined ? fields.suspension_reason : current.suspension_reason,
      verified_at: fields.verified_at !== undefined ? fields.verified_at : current.verified_at,
      expires_at: fields.expires_at !== undefined ? fields.expires_at : current.expires_at,
      updated_at: fields.updated_at,
    };
    this.db
      .prepare(
        `UPDATE official_accounts
         SET quant_trust_status = ?,
             trust_score = ?,
             kyc_reference = ?,
             lifecycle_state = ?,
             badge_tier = ?,
             entitlements_json = ?,
             suspension_reason = ?,
             verified_at = ?,
             expires_at = ?,
             updated_at = ?
         WHERE account_id = ?`,
      )
      .run(
        next.quant_trust_status,
        next.trust_score,
        next.kyc_reference,
        next.lifecycle_state,
        next.badge_tier,
        next.entitlements_json,
        next.suspension_reason,
        next.verified_at,
        next.expires_at,
        next.updated_at,
        accountId,
      );
    return this.getOfficialAccount(accountId);
  }

  // --- Submissions ---

  #hydrateSubmission(row) {
    if (!row) return null;
    return {
      ...row,
      manifest: parseJsonSafe(row.manifest_json, {}),
      capabilities: parseJsonSafe(row.capabilities_json, []),
      domains: parseJsonSafe(row.domains_json, []),
      mcp_metadata: parseJsonSafe(row.mcp_metadata_json, null),
      scan_findings: parseJsonSafe(row.scan_findings_json, []),
    };
  }

  insertSubmission(sub) {
    this.db
      .prepare(
        `INSERT INTO miniapp_submissions (
          submission_id, app_id, version, build_id, developer_id, official_account_id,
          listing_type, manifest_json, manifest_sha256, build_tree_sha256, bundle_sha256,
          jws, kid, display_name, tagline, category, age_rating, capabilities_json,
          domains_json, enforced_csp, mcp_metadata_json, install_deep_link, state,
          scan_verdict, scan_findings_json, reviewer_id, review_notes, published_at,
          created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        sub.submission_id,
        sub.app_id,
        sub.version,
        sub.build_id,
        sub.developer_id,
        sub.official_account_id ?? null,
        sub.listing_type,
        JSON.stringify(sub.manifest),
        sub.manifest_sha256,
        sub.build_tree_sha256,
        sub.bundle_sha256,
        sub.jws,
        sub.kid,
        sub.display_name,
        sub.tagline,
        sub.category,
        sub.age_rating,
        JSON.stringify(sub.capabilities),
        JSON.stringify(sub.domains),
        sub.enforced_csp,
        sub.mcp_metadata ? JSON.stringify(sub.mcp_metadata) : null,
        sub.install_deep_link,
        sub.state,
        sub.scan_verdict ?? null,
        JSON.stringify(sub.scan_findings ?? []),
        sub.reviewer_id ?? null,
        sub.review_notes ?? null,
        sub.published_at ?? null,
        sub.created_at,
        sub.updated_at,
      );
    return this.getSubmission(sub.submission_id);
  }

  getSubmission(submissionId) {
    const row = this.db
      .prepare('SELECT * FROM miniapp_submissions WHERE submission_id = ?')
      .get(submissionId);
    return this.#hydrateSubmission(row);
  }

  listSubmissionsByApp(appId) {
    return this.db
      .prepare('SELECT * FROM miniapp_submissions WHERE app_id = ? ORDER BY created_at DESC')
      .all(appId)
      .map((r) => this.#hydrateSubmission(r));
  }

  listSubmissions({ state = null, developerId = null, listingType = null, category = null } = {}) {
    const clauses = [];
    const params = [];
    if (state) {
      clauses.push('state = ?');
      params.push(state);
    }
    if (developerId) {
      clauses.push('developer_id = ?');
      params.push(developerId);
    }
    if (listingType) {
      clauses.push('listing_type = ?');
      params.push(listingType);
    }
    if (category) {
      clauses.push('category = ?');
      params.push(category);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    return this.db
      .prepare(`SELECT * FROM miniapp_submissions ${where} ORDER BY created_at DESC`)
      .all(...params)
      .map((r) => this.#hydrateSubmission(r));
  }

  updateSubmissionState(submissionId, fields) {
    const current = this.getSubmission(submissionId);
    if (!current) return null;
    this.db
      .prepare(
        `UPDATE miniapp_submissions
         SET state = ?,
             scan_verdict = ?,
             scan_findings_json = ?,
             reviewer_id = ?,
             review_notes = ?,
             published_at = ?,
             updated_at = ?
         WHERE submission_id = ?`,
      )
      .run(
        fields.state ?? current.state,
        fields.scan_verdict !== undefined ? fields.scan_verdict : current.scan_verdict,
        JSON.stringify(fields.scan_findings !== undefined ? fields.scan_findings : current.scan_findings),
        fields.reviewer_id !== undefined ? fields.reviewer_id : current.reviewer_id,
        fields.review_notes !== undefined ? fields.review_notes : current.review_notes,
        fields.published_at !== undefined ? fields.published_at : current.published_at,
        fields.updated_at,
        submissionId,
      );
    return this.getSubmission(submissionId);
  }

  // --- CRL Revocations ---

  #hydrateRevocation(row) {
    if (!row) return null;
    return {
      seq: row.seq,
      revocation_id: row.revocation_id,
      targetType: row.target_type,
      targetId: row.target_id,
      version: row.version,
      level: row.level,
      severity: row.severity,
      reason: row.reason,
      evidenceRef: row.evidence_ref,
      operators: parseJsonSafe(row.operators_json, []),
      revokedAt: row.revoked_at_epoch,
      created_at: row.created_at,
    };
  }

  insertRevocation(entry) {
    const info = this.db
      .prepare(
        `INSERT INTO crl_revocations (
          revocation_id, target_type, target_id, version, level, severity,
          reason, evidence_ref, operators_json, revoked_at_epoch, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        entry.revocation_id,
        entry.targetType,
        entry.targetId,
        entry.version,
        entry.level,
        entry.severity,
        entry.reason,
        entry.evidenceRef ?? null,
        JSON.stringify(entry.operators ?? []),
        entry.revokedAt,
        entry.created_at,
      );
    const row = this.db.prepare('SELECT * FROM crl_revocations WHERE seq = ?').get(info.lastInsertRowid);
    return this.#hydrateRevocation(row);
  }

  listRevocations({ sinceSeq = 0, level = null } = {}) {
    const clauses = ['seq > ?'];
    const params = [sinceSeq];
    if (level) {
      clauses.push('level = ?');
      params.push(level);
    }
    return this.db
      .prepare(`SELECT * FROM crl_revocations WHERE ${clauses.join(' AND ')} ORDER BY seq ASC`)
      .all(...params)
      .map((r) => this.#hydrateRevocation(r));
  }

  // --- Audit Log ---

  appendAudit({ event_id, event_type, actor_id, subject_type, subject_id, payload = {}, created_at }) {
    const info = this.db
      .prepare(
        `INSERT INTO audit_log (
          event_id, event_type, actor_id, subject_type, subject_id, payload_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(event_id, event_type, actor_id, subject_type, subject_id, JSON.stringify(payload), created_at);
    return info.lastInsertRowid;
  }

  listAudit({ subjectType = null, subjectId = null, limit = 100 } = {}) {
    const clauses = [];
    const params = [];
    if (subjectType) {
      clauses.push('subject_type = ?');
      params.push(subjectType);
    }
    if (subjectId) {
      clauses.push('subject_id = ?');
      params.push(subjectId);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    params.push(limit);
    return this.db
      .prepare(`SELECT * FROM audit_log ${where} ORDER BY seq DESC LIMIT ?`)
      .all(...params)
      .map((row) => ({
        seq: row.seq,
        event_id: row.event_id,
        event_type: row.event_type,
        actor_id: row.actor_id,
        subject_type: row.subject_type,
        subject_id: row.subject_id,
        payload: parseJsonSafe(row.payload_json, {}),
        created_at: row.created_at,
      }));
  }

  getStats() {
    const developers = this.db.prepare('SELECT COUNT(*) AS c FROM developers').get().c;
    const submissions = this.db.prepare('SELECT COUNT(*) AS c FROM miniapp_submissions').get().c;
    const published = this.db
      .prepare("SELECT COUNT(*) AS c FROM miniapp_submissions WHERE state = 'APPROVED_PUBLISHED'")
      .get().c;
    const revocations = this.db.prepare('SELECT COUNT(*) AS c FROM crl_revocations').get().c;
    const officialAccounts = this.db.prepare('SELECT COUNT(*) AS c FROM official_accounts').get().c;
    return { developers, submissions, published, revocations, officialAccounts };
  }
}
