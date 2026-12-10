/**
 * Core domain service for QuantStore & QuantOfficial (`store-registry`).
 *
 * Implements:
 * 1. Developer registration & pinned Ed25519 JWKS management
 * 2. Mini-App & MCP Skill submission, strict manifest v1 validation (100% compatible
 *    with quant-chat QuantMiniBroker), Ed25519 JWS signature verification, automated
 *    policy scan, and human review queue state machine:
 *    SUBMITTED -> AUTOMATED_SCAN -> IN_REVIEW -> APPROVED_PUBLISHED | REJECTED
 * 3. L1_UNLIST .. L4_PURGE revocation kill-switch & CRL feed (GET /v1/crl)
 * 4. QuantStore Discovery API (search, category/type filtering, versioned deep-links
 *    `quantchat://mini/<app_id>`)
 * 5. QuantOfficial Verified Accounts Registry (`PENDING_KYC -> VERIFIED_OFFICIAL -> SUSPENDED`)
 *    linked to QuantTrust status & fail-closed scoped messaging entitlements
 */

import crypto from 'node:crypto';
import {
  CAPABILITY_PLAIN_DESCRIPTIONS,
  compareSemver,
  validateManifestV1,
} from './manifest.mjs';
import {
  validateEd25519PublicJwk,
  verifyBundleEnvelope,
} from './crypto.mjs';
import { effectiveTrustLevel, runAutomatedPolicyScan } from './scanner.mjs';

export const SUBMISSION_STATES = {
  SUBMITTED: 'SUBMITTED',
  AUTOMATED_SCAN: 'AUTOMATED_SCAN',
  IN_REVIEW: 'IN_REVIEW',
  APPROVED_PUBLISHED: 'APPROVED_PUBLISHED',
  REJECTED: 'REJECTED',
};

export const REVOCATION_LEVELS = {
  L1_UNLIST: 'L1_UNLIST',
  L2_SUSPEND: 'L2_SUSPEND',
  L3_KILL: 'L3_KILL',
  L4_PURGE: 'L4_PURGE',
};

export const REVOCATION_SEVERITY = {
  L1_UNLIST: 1,
  L2_SUSPEND: 2,
  L3_KILL: 3,
  L4_PURGE: 4,
};

const VALID_CRL_TARGETS = new Set(['app_id', 'developer_id', 'kid', 'bundle_sha256']);

export const OFFICIAL_STATES = {
  PENDING_KYC: 'PENDING_KYC',
  VERIFIED_OFFICIAL: 'VERIFIED_OFFICIAL',
  SUSPENDED: 'SUSPENDED',
};

const OFFICIAL_ACCOUNT_TYPES = new Set(['business', 'creator', 'government', 'media']);
const QUANT_TRUST_STATUSES = new Set([
  'none',
  'pending',
  'basic',
  'enhanced',
  'business',
  'government',
  'failed',
]);

const MIN_TRUST_FOR_OFFICIAL_TYPE = {
  creator: new Set(['basic', 'enhanced', 'business', 'government']),
  media: new Set(['basic', 'enhanced', 'business', 'government']),
  business: new Set(['business', 'government']),
  government: new Set(['government']),
};

const SCOPED_ENTITLEMENTS_BY_TYPE = {
  creator: [
    'official.badge.display',
    'official.channel.broadcast',
    'official.profile.public',
  ],
  media: [
    'official.badge.display',
    'official.channel.broadcast',
    'official.profile.public',
    'official.feed.syndicate',
  ],
  business: [
    'official.badge.display',
    'official.channel.broadcast',
    'official.profile.public',
    'official.dm.customer_service',
    'official.miniapp.payment_inapp',
    'official.template.transactional',
  ],
  government: [
    'official.badge.display',
    'official.channel.broadcast',
    'official.profile.public',
    'official.dm.customer_service',
    'official.miniapp.payment_inapp',
    'official.template.transactional',
    'official.alert.public_service',
  ],
};

const BADGE_TIER_BY_TYPE = {
  creator: 'VERIFIED_CREATOR',
  media: 'VERIFIED_MEDIA',
  business: 'VERIFIED_BUSINESS',
  government: 'VERIFIED_GOVERNMENT',
};

const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;
const HANDLE_RE = /^[a-z][a-z0-9._-]{2,31}$/;

export class StoreRegistryError extends Error {
  constructor(code, message, status = 400, details = {}) {
    super(message);
    this.name = 'StoreRegistryError';
    this.code = code;
    this.status = status;
    this.details = details;
  }
}

function nowIso(nowEpochSeconds) {
  return new Date(nowEpochSeconds * 1000).toISOString();
}

export function buildInstallDeepLinks(appId, version) {
  const base = `quantchat://mini/${appId}`;
  return {
    install_deep_link: base,
    versioned_install_deep_link: `${base}?version=${encodeURIComponent(version)}`,
  };
}

export class StoreRegistryService {
  constructor(store, options = {}) {
    this.store = store;
    this.hostRuntimeVersion = options.hostRuntimeVersion ?? '1.0.0';
    this.minOfficialTrustScore = options.minOfficialTrustScore ?? 0.7;
    this.defaultBadgeTtlSeconds = options.defaultBadgeTtlSeconds ?? 365 * 86400;
  }

  #audit(eventType, actorId, subjectType, subjectId, payload, nowEpoch) {
    this.store.appendAudit({
      event_id: crypto.randomUUID(),
      event_type: eventType,
      actor_id: actorId,
      subject_type: subjectType,
      subject_id: subjectId,
      payload,
      created_at: nowIso(nowEpoch),
    });
  }

  // =========================================================================
  // 1. Developers & Pinned Ed25519 JWKS
  // =========================================================================

  registerDeveloper({
    developerId = `dev-${crypto.randomUUID().slice(0, 8)}`,
    quantSub,
    displayName,
    email,
    plan = 'free',
    trustLevel = 'basic',
    now = Math.floor(Date.now() / 1000),
  }) {
    if (typeof developerId !== 'string' || !/^[a-zA-Z0-9._-]{3,64}$/.test(developerId)) {
      throw new StoreRegistryError('DEV_INVALID_ID', 'developerId must match ^[a-zA-Z0-9._-]{3,64}$', 400);
    }
    if (typeof quantSub !== 'string' || quantSub.trim().length < 3) {
      throw new StoreRegistryError('DEV_INVALID_SUB', 'quantSub (QuantID subject) is required', 400);
    }
    if (typeof displayName !== 'string' || displayName.trim().length < 1 || displayName.length > 64) {
      throw new StoreRegistryError('DEV_INVALID_NAME', 'displayName must be 1..64 characters', 400);
    }
    if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      throw new StoreRegistryError('DEV_INVALID_EMAIL', 'Valid developer email is required', 400);
    }
    if (!['free', 'pro', 'enterprise'].includes(plan)) {
      throw new StoreRegistryError('DEV_INVALID_PLAN', `Unsupported plan "${plan}"`, 400);
    }
    if (!['none', 'basic', 'enhanced', 'business', 'government'].includes(trustLevel)) {
      throw new StoreRegistryError('DEV_INVALID_TRUST', `Unsupported trustLevel "${trustLevel}"`, 400);
    }
    if (this.store.getDeveloper(developerId)) {
      throw new StoreRegistryError('DEV_EXISTS', `Developer "${developerId}" already exists`, 409);
    }

    const ts = nowIso(now);
    const created = this.store.insertDeveloper({
      developer_id: developerId,
      quant_sub: quantSub.trim(),
      display_name: displayName.trim(),
      email: email.trim().toLowerCase(),
      plan,
      trust_level: trustLevel,
      status: 'ACTIVE',
      created_at: ts,
      updated_at: ts,
    });

    this.#audit('developer.registered', quantSub.trim(), 'developer', created.developer_id, {
      plan,
      trust_level: trustLevel,
    }, now);

    return created;
  }

  getDeveloper(developerId) {
    const dev = this.store.getDeveloper(developerId);
    if (!dev) {
      throw new StoreRegistryError('DEV_NOT_FOUND', `Developer "${developerId}" not found`, 404);
    }
    return dev;
  }

  registerSigningKey({
    developerId,
    kid,
    jwk,
    createdAt = Math.floor(Date.now() / 1000),
    now = Math.floor(Date.now() / 1000),
  }) {
    const dev = this.getDeveloper(developerId);
    if (dev.status !== 'ACTIVE') {
      throw new StoreRegistryError('DEV_INACTIVE', `Developer "${developerId}" is ${dev.status}`, 403);
    }
    if (typeof kid !== 'string' || !/^[a-zA-Z0-9._-]{3,128}$/.test(kid)) {
      throw new StoreRegistryError('KEY_INVALID_KID', 'kid must match ^[a-zA-Z0-9._-]{3,128}$', 400);
    }
    if (this.store.getSigningKey(kid)) {
      throw new StoreRegistryError('KEY_EXISTS', `Signing key "${kid}" already registered`, 409);
    }
    validateEd25519PublicJwk(jwk);

    const record = this.store.insertSigningKey({
      kid,
      developer_id: developerId,
      kty: 'OKP',
      crv: 'Ed25519',
      x: jwk.x,
      use: 'sig',
      alg: 'EdDSA',
      status: 'active',
      created_at_epoch: createdAt,
      revoked_at: null,
      created_at: nowIso(now),
    });

    this.#audit('signing_key.registered', dev.quant_sub, 'signing_key', kid, {
      developer_id: developerId,
    }, now);

    return this.#formatJwk(record);
  }

  #formatJwk(row) {
    return {
      kid: row.kid,
      kty: row.kty,
      crv: row.crv,
      x: row.x,
      use: row.use,
      alg: row.alg,
      createdAt: row.created_at_epoch,
      status: row.status,
      developer_id: row.developer_id,
    };
  }

  getJwks({ developerId = null, includeRevoked = false } = {}) {
    const rows = this.store.listSigningKeys({ developerId, includeRevoked });
    return {
      keys: rows.map((r) => this.#formatJwk(r)),
    };
  }

  // =========================================================================
  // 2. Mini-App & MCP Skill Submission + Review Queue State Machine
  // =========================================================================

  submitMiniApp({
    developerId,
    manifest,
    envelope,
    digests,
    listingType = 'mini_app',
    mcpMetadata = null,
    officialAccountId = null,
    now = Math.floor(Date.now() / 1000),
  }) {
    const dev = this.getDeveloper(developerId);
    if (dev.status !== 'ACTIVE') {
      throw new StoreRegistryError('DEV_INACTIVE', `Developer "${developerId}" cannot submit while ${dev.status}`, 403);
    }
    if (!['mini_app', 'mcp_skill'].includes(listingType)) {
      throw new StoreRegistryError('SUBMISSION_INVALID_TYPE', `Invalid listingType "${listingType}"`, 400);
    }

    // 1. Strict manifest.json v1 validation (100% compatible with QuantMiniBroker)
    const validated = validateManifestV1(manifest, {
      hostRuntimeVersion: this.hostRuntimeVersion,
    });

    const appId = validated.manifest.app_id;
    const version = validated.manifest.version;
    const buildId = validated.manifest.build_id;

    // 2. Check ownership, duplicate build_id, and SemVer monotonicity for app_id
    const existingForApp = this.store.listSubmissionsByApp(appId);
    for (const prev of existingForApp) {
      if (prev.developer_id !== developerId) {
        throw new StoreRegistryError(
          'APP_ID_OWNED_BY_OTHER',
          `app_id "${appId}" is already registered to another developer`,
          409,
        );
      }
      if (prev.build_id === buildId) {
        throw new StoreRegistryError(
          'BUILD_ID_DUPLICATE',
          `build_id "${buildId}" has already been submitted for "${appId}"`,
          409,
        );
      }
      if (compareSemver(version, prev.version) <= 0) {
        throw new StoreRegistryError(
          'VERSION_NOT_MONOTONIC',
          `version "${version}" must be strictly greater than existing version "${prev.version}"`,
          409,
        );
      }
    }

    // 3. Validate SHA-256 digests
    const manifestSha256 = String(digests?.manifestSha256 ?? digests?.manifest_sha256 ?? '').toLowerCase();
    const buildTreeSha256 = String(digests?.buildTreeSha256 ?? digests?.build_tree_sha256 ?? '').toLowerCase();
    const bundleSha256 = String(digests?.bundleSha256 ?? digests?.bundle_sha256 ?? '').toLowerCase();
    for (const [label, digest] of [
      ['manifestSha256', manifestSha256],
      ['buildTreeSha256', buildTreeSha256],
      ['bundleSha256', bundleSha256],
    ]) {
      if (!SHA256_HEX_RE.test(digest)) {
        throw new StoreRegistryError(
          'DIGEST_INVALID',
          `${label} must be a 64-character lowercase SHA-256 hex digest`,
          400,
        );
      }
    }

    // 4. Verify Ed25519 JWS signature against developer's pinned active JWKS
    const jwks = this.getJwks({ developerId, includeRevoked: false });
    const sigResult = verifyBundleEnvelope({
      jws: envelope?.jws,
      detachedJws: envelope?.detachedJws,
      expectedPayload: {
        app_id: appId,
        version,
        manifest_sha256: manifestSha256,
        build_tree_sha256: buildTreeSha256,
        bundle_sha256: bundleSha256,
      },
      jwks,
      now,
    });

    // 5. Reject immediately if developer, app_id, kid, or bundle_sha256 is on CRL
    const crlCheck = this.checkRevocation(
      {
        appId,
        version,
        developerId,
        kid: sigResult.kid,
        bundleSha256,
      },
      { mode: 'runtime' },
    );
    if (crlCheck.blocked) {
      throw new StoreRegistryError(
        `REVOKED_${crlCheck.level}`,
        `Submission blocked by active ${crlCheck.level} revocation: ${crlCheck.entry.reason}`,
        403,
        { crl: crlCheck },
      );
    }

    // 6. Validate optional linked QuantOfficial account belongs to developer
    let resolvedOfficialId = officialAccountId;
    if (resolvedOfficialId) {
      const official = this.store.getOfficialAccount(resolvedOfficialId);
      if (!official) {
        throw new StoreRegistryError('OFFICIAL_NOT_FOUND', `Official account "${resolvedOfficialId}" not found`, 404);
      }
      if (official.developer_id && official.developer_id !== developerId) {
        throw new StoreRegistryError(
          'OFFICIAL_OWNERSHIP_MISMATCH',
          `Official account "${resolvedOfficialId}" does not belong to developer "${developerId}"`,
          403,
        );
      }
    } else {
      const defaultOfficial = this.store.getOfficialAccountByDeveloper(developerId);
      if (defaultOfficial) {
        resolvedOfficialId = defaultOfficial.account_id;
      }
    }

    // 7. Validate MCP skill metadata if listingType === 'mcp_skill'
    let normalizedMcp = null;
    if (listingType === 'mcp_skill') {
      if (!mcpMetadata || typeof mcpMetadata !== 'object') {
        throw new StoreRegistryError(
          'MCP_METADATA_REQUIRED',
          'mcpMetadata (tools, scopes, ai_tier, example_prompts) is required for mcp_skill listings',
          400,
        );
      }
      const tools = Array.isArray(mcpMetadata.tools) ? mcpMetadata.tools.map(String) : [];
      const scopes = Array.isArray(mcpMetadata.scopes) ? mcpMetadata.scopes.map(String) : ['read'];
      const examplePrompts = Array.isArray(mcpMetadata.example_prompts)
        ? mcpMetadata.example_prompts.map(String)
        : [];
      const aiTier = mcpMetadata.ai_tier ?? 'Crust';
      if (tools.length === 0) {
        throw new StoreRegistryError('MCP_TOOLS_REQUIRED', 'mcpMetadata.tools must list at least one MCP tool', 400);
      }
      if (!['Crust', 'Mantle', 'Core'].includes(aiTier)) {
        throw new StoreRegistryError('MCP_INVALID_TIER', `Invalid ai_tier "${aiTier}"`, 400);
      }
      normalizedMcp = { tools, scopes, ai_tier: aiTier, example_prompts: examplePrompts };
    }

    const submissionId = `sub-${crypto.randomUUID()}`;
    const links = buildInstallDeepLinks(appId, version);
    const ts = nowIso(now);

    const saved = this.store.insertSubmission({
      submission_id: submissionId,
      app_id: appId,
      version,
      build_id: buildId,
      developer_id: developerId,
      official_account_id: resolvedOfficialId,
      listing_type: listingType,
      manifest: validated.manifest,
      manifest_sha256: manifestSha256,
      build_tree_sha256: buildTreeSha256,
      bundle_sha256: bundleSha256,
      jws: envelope.jws ?? envelope.detachedJws,
      kid: sigResult.kid,
      display_name: validated.manifest.display_name,
      tagline: validated.manifest.tagline ?? '',
      category: validated.manifest.category ?? 'utilities',
      age_rating: validated.manifest.age_rating ?? '12+',
      capabilities: validated.capabilities,
      domains: validated.domains,
      enforced_csp: validated.enforcedCsp,
      mcp_metadata: normalizedMcp,
      install_deep_link: links.install_deep_link,
      state: SUBMISSION_STATES.SUBMITTED,
      scan_verdict: null,
      scan_findings: [],
      reviewer_id: null,
      review_notes: null,
      published_at: null,
      created_at: ts,
      updated_at: ts,
    });

    this.#audit('submission.created', dev.quant_sub, 'submission', submissionId, {
      app_id: appId,
      version,
      build_id: buildId,
      kid: sigResult.kid,
      listing_type: listingType,
    }, now);

    return saved;
  }

  getSubmission(submissionId) {
    const sub = this.store.getSubmission(submissionId);
    if (!sub) {
      throw new StoreRegistryError('SUBMISSION_NOT_FOUND', `Submission "${submissionId}" not found`, 404);
    }
    return sub;
  }

  /**
   * Transition SUBMITTED -> AUTOMATED_SCAN and execute policy + static bundle scan.
   */
  runAutomatedScan(submissionId, { bundleFiles = null, now = Math.floor(Date.now() / 1000) } = {}) {
    const sub = this.getSubmission(submissionId);
    if (sub.state !== SUBMISSION_STATES.SUBMITTED) {
      throw new StoreRegistryError(
        'INVALID_STATE_TRANSITION',
        `Cannot run automated scan from state "${sub.state}" (expected "${SUBMISSION_STATES.SUBMITTED}")`,
        409,
      );
    }

    const developer = this.store.getDeveloper(sub.developer_id);
    const officialAccount = sub.official_account_id
      ? this.store.getOfficialAccount(sub.official_account_id)
      : this.store.getOfficialAccountByDeveloper(sub.developer_id);
    const verifiedOfficials = this.store.listOfficialAccounts({
      lifecycleState: OFFICIAL_STATES.VERIFIED_OFFICIAL,
    });

    const scanResult = runAutomatedPolicyScan({
      manifest: sub.manifest,
      developer,
      officialAccount,
      bundleFiles,
      conflictingOfficialAccounts: verifiedOfficials,
    });

    const updated = this.store.updateSubmissionState(submissionId, {
      state: SUBMISSION_STATES.AUTOMATED_SCAN,
      scan_verdict: scanResult.verdict,
      scan_findings: scanResult.findings,
      updated_at: nowIso(now),
    });

    this.#audit('submission.automated_scan', 'quant-store/scanner', 'submission', submissionId, {
      app_id: sub.app_id,
      version: sub.version,
      verdict: scanResult.verdict,
      finding_count: scanResult.findings.length,
    }, now);

    return updated;
  }

  /**
   * Transition AUTOMATED_SCAN -> IN_REVIEW (or REJECTED if scan verdict is FAIL).
   */
  enqueueForReview(submissionId, { actorId = 'quant-store/pipeline', now = Math.floor(Date.now() / 1000) } = {}) {
    const sub = this.getSubmission(submissionId);
    if (sub.state !== SUBMISSION_STATES.AUTOMATED_SCAN) {
      throw new StoreRegistryError(
        'INVALID_STATE_TRANSITION',
        `Cannot enqueue for review from state "${sub.state}" (expected "${SUBMISSION_STATES.AUTOMATED_SCAN}")`,
        409,
      );
    }

    if (sub.scan_verdict === 'FAIL') {
      const rejected = this.store.updateSubmissionState(submissionId, {
        state: SUBMISSION_STATES.REJECTED,
        reviewer_id: actorId,
        review_notes: 'Automated security/policy scan failed with blocking findings',
        updated_at: nowIso(now),
      });
      this.#audit('submission.auto_rejected', actorId, 'submission', submissionId, {
        app_id: sub.app_id,
        version: sub.version,
        findings: sub.scan_findings,
      }, now);
      return rejected;
    }

    const inReview = this.store.updateSubmissionState(submissionId, {
      state: SUBMISSION_STATES.IN_REVIEW,
      updated_at: nowIso(now),
    });

    this.#audit('submission.enqueued_review', actorId, 'submission', submissionId, {
      app_id: sub.app_id,
      version: sub.version,
      scan_verdict: sub.scan_verdict,
    }, now);

    return inReview;
  }

  /**
   * Human review decision: IN_REVIEW -> APPROVED_PUBLISHED | REJECTED.
   * Non-overridable policy gates are re-verified fail-closed before approval.
   */
  reviewSubmission(
    submissionId,
    { decision, reviewerId, notes, now = Math.floor(Date.now() / 1000) },
  ) {
    const sub = this.getSubmission(submissionId);
    if (sub.state !== SUBMISSION_STATES.IN_REVIEW) {
      throw new StoreRegistryError(
        'INVALID_STATE_TRANSITION',
        `Cannot review submission in state "${sub.state}" (must be "${SUBMISSION_STATES.IN_REVIEW}")`,
        409,
      );
    }
    if (!['APPROVE', 'REJECT'].includes(decision)) {
      throw new StoreRegistryError('REVIEW_INVALID_DECISION', 'decision must be "APPROVE" or "REJECT"', 400);
    }
    if (typeof reviewerId !== 'string' || reviewerId.trim().length < 2) {
      throw new StoreRegistryError('REVIEW_MISSING_REVIEWER', 'reviewerId is required', 400);
    }
    if (typeof notes !== 'string' || notes.trim().length < 10) {
      throw new StoreRegistryError('REVIEW_NOTES_REQUIRED', 'Review notes must be at least 10 characters', 400);
    }

    const ts = nowIso(now);

    if (decision === 'REJECT') {
      const rejected = this.store.updateSubmissionState(submissionId, {
        state: SUBMISSION_STATES.REJECTED,
        reviewer_id: reviewerId.trim(),
        review_notes: notes.trim(),
        updated_at: ts,
      });
      this.#audit('submission.rejected', reviewerId.trim(), 'submission', submissionId, {
        app_id: sub.app_id,
        version: sub.version,
        notes: notes.trim(),
      }, now);
      return rejected;
    }

    // Hard non-overridable gates on APPROVE
    if (sub.scan_verdict === 'FAIL') {
      throw new StoreRegistryError(
        'POLICY_GATE_BLOCKED',
        'Cannot approve submission with FAIL automated scan verdict',
        422,
      );
    }
    const developer = this.store.getDeveloper(sub.developer_id);
    const officialAccount = sub.official_account_id
      ? this.store.getOfficialAccount(sub.official_account_id)
      : this.store.getOfficialAccountByDeveloper(sub.developer_id);
    const trustLevel = effectiveTrustLevel(developer?.trust_level, officialAccount);
    if (sub.capabilities.includes('payment.inapp') && !['business', 'government'].includes(trustLevel)) {
      throw new StoreRegistryError(
        'POLICY_GATE_BLOCKED',
        'Hard gate: payment.inapp requires business or government QuantTrust level',
        422,
      );
    }
    const crlCheck = this.checkRevocation(
      {
        appId: sub.app_id,
        version: sub.version,
        developerId: sub.developer_id,
        kid: sub.kid,
        bundleSha256: sub.bundle_sha256,
      },
      { mode: 'discover' },
    );
    if (crlCheck.blocked) {
      throw new StoreRegistryError(
        `REVOKED_${crlCheck.level}`,
        `Cannot publish revoked Mini-App (${crlCheck.level}): ${crlCheck.entry.reason}`,
        403,
      );
    }

    const approved = this.store.updateSubmissionState(submissionId, {
      state: SUBMISSION_STATES.APPROVED_PUBLISHED,
      reviewer_id: reviewerId.trim(),
      review_notes: notes.trim(),
      published_at: ts,
      updated_at: ts,
    });

    this.#audit('submission.approved_published', reviewerId.trim(), 'submission', submissionId, {
      app_id: sub.app_id,
      version: sub.version,
      install_deep_link: sub.install_deep_link,
    }, now);

    return approved;
  }

  // =========================================================================
  // 3. L1_UNLIST .. L4_PURGE Revocation Kill-Switch & CRL Feed (GET /v1/crl)
  // =========================================================================

  revoke({
    targetType,
    targetId,
    version = '*',
    level,
    reason,
    evidenceRef = null,
    operators = [],
    revokedAt = Math.floor(Date.now() / 1000),
  }) {
    if (!VALID_CRL_TARGETS.has(targetType)) {
      throw new StoreRegistryError('CRL_INVALID_TARGET', `Invalid CRL targetType "${targetType}"`, 400);
    }
    if (typeof targetId !== 'string' || targetId.trim().length === 0) {
      throw new StoreRegistryError('CRL_INVALID_TARGET', 'targetId must be a non-empty string', 400);
    }
    if (!REVOCATION_SEVERITY[level]) {
      throw new StoreRegistryError('CRL_INVALID_LEVEL', `Invalid revocation level "${level}"`, 400);
    }
    if (typeof reason !== 'string' || reason.trim().length === 0) {
      throw new StoreRegistryError('CRL_MISSING_REASON', 'Revocation reason is required', 400);
    }

    const uniqueOperators = [...new Set((operators ?? []).map((o) => String(o).trim()).filter(Boolean))];
    if (
      (level === REVOCATION_LEVELS.L3_KILL || level === REVOCATION_LEVELS.L4_PURGE) &&
      uniqueOperators.length < 2
    ) {
      throw new StoreRegistryError(
        'CRL_DUAL_CONTROL_REQUIRED',
        `${level} requires dual-control (at least 2 distinct operators)`,
        403,
      );
    }

    const entry = this.store.insertRevocation({
      revocation_id: `crl-${crypto.randomUUID()}`,
      targetType,
      targetId: targetId.trim(),
      version: targetType === 'app_id' ? String(version || '*') : '*',
      level,
      severity: REVOCATION_SEVERITY[level],
      reason: reason.trim(),
      evidenceRef,
      operators: uniqueOperators,
      revokedAt,
      created_at: nowIso(revokedAt),
    });

    // If L3_KILL or L4_PURGE targets a signing key kid, immediately mark key revoked in JWKS
    if (
      targetType === 'kid' &&
      (level === REVOCATION_LEVELS.L3_KILL || level === REVOCATION_LEVELS.L4_PURGE)
    ) {
      this.store.revokeSigningKey(targetId.trim(), nowIso(revokedAt));
    }

    this.#audit('crl.revoked', uniqueOperators[0] ?? 'quant-trust/operator', 'crl', entry.revocation_id, {
      targetType: entry.targetType,
      targetId: entry.targetId,
      version: entry.version,
      level: entry.level,
      operators: uniqueOperators,
      reason: entry.reason,
    }, revokedAt);

    return entry;
  }

  getCrlFeed({ sinceSeq = 0, level = null, now = Math.floor(Date.now() / 1000) } = {}) {
    const entries = this.store.listRevocations({ sinceSeq, level });
    return {
      crl_version: 1,
      issuer: 'quant-store/store-registry',
      generated_at: nowIso(now),
      count: entries.length,
      entries,
    };
  }

  /**
   * 100% compatible with `quant-chat/services/mini-broker/src/revocation.mjs`.
   */
  checkRevocation({ appId, version, developerId, kid, bundleSha256 }, options = {}) {
    const mode = options.mode ?? 'runtime'; // 'runtime' | 'discover'
    const entries = this.store.listRevocations();
    let highest = null;

    for (const entry of entries) {
      let matched = false;
      if (entry.targetType === 'app_id' && appId && entry.targetId === appId) {
        matched = entry.version === '*' || (version && entry.version === version);
      } else if (entry.targetType === 'developer_id' && developerId && entry.targetId === developerId) {
        matched = true;
      } else if (entry.targetType === 'kid' && kid && entry.targetId === kid) {
        matched = true;
      } else if (
        entry.targetType === 'bundle_sha256' &&
        bundleSha256 &&
        entry.targetId === bundleSha256
      ) {
        matched = true;
      }

      if (matched && (!highest || entry.severity > highest.severity)) {
        highest = entry;
      }
    }

    if (!highest) {
      return { revoked: false, blocked: false, level: null, purgeStorage: false, entry: null };
    }

    const blocked =
      highest.level === REVOCATION_LEVELS.L3_KILL ||
      highest.level === REVOCATION_LEVELS.L4_PURGE ||
      highest.level === REVOCATION_LEVELS.L2_SUSPEND ||
      (mode === 'discover' && highest.level === REVOCATION_LEVELS.L1_UNLIST);

    return {
      revoked: true,
      blocked,
      level: highest.level,
      purgeStorage: highest.level === REVOCATION_LEVELS.L4_PURGE,
      entry: highest,
    };
  }

  // =========================================================================
  // 4. QuantStore Discovery API
  // =========================================================================

  #buildListingView(sub, now) {
    const developer = this.store.getDeveloper(sub.developer_id);
    const official = sub.official_account_id
      ? this.store.getOfficialAccount(sub.official_account_id)
      : this.store.getOfficialAccountByDeveloper(sub.developer_id);
    const officialBadge = this.#buildPublicBadge(official, now);
    const links = buildInstallDeepLinks(sub.app_id, sub.version);

    return {
      submission_id: sub.submission_id,
      app_id: sub.app_id,
      version: sub.version,
      build_id: sub.build_id,
      listing_type: sub.listing_type,
      display_name: sub.display_name,
      tagline: sub.tagline,
      category: sub.category,
      age_rating: sub.age_rating,
      capabilities: sub.capabilities,
      plain_permissions: sub.capabilities.map((cap) => ({
        capability: cap,
        description: CAPABILITY_PLAIN_DESCRIPTIONS[cap] ?? cap,
      })),
      domains: sub.domains,
      enforced_csp: sub.enforced_csp,
      privacy: sub.manifest.privacy ?? null,
      screenshots: sub.manifest.screenshots ?? [],
      changelog: sub.manifest.changelog ?? '',
      mcp_metadata: sub.mcp_metadata,
      install_deep_link: links.install_deep_link,
      versioned_install_deep_link: links.versioned_install_deep_link,
      bundle_signature: {
        kid: sub.kid,
        bundle_sha256: sub.bundle_sha256,
        manifest_sha256: sub.manifest_sha256,
        build_tree_sha256: sub.build_tree_sha256,
        jws: sub.jws,
      },
      publisher: {
        developer_id: sub.developer_id,
        display_name: developer?.display_name ?? sub.developer_id,
        official_badge: officialBadge,
      },
      published_at: sub.published_at,
    };
  }

  discoverListings({
    q = '',
    category = null,
    listingType = null,
    officialOnly = false,
    limit = 20,
    offset = 0,
    now = Math.floor(Date.now() / 1000),
  } = {}) {
    const published = this.store.listSubmissions({
      state: SUBMISSION_STATES.APPROVED_PUBLISHED,
      listingType,
      category,
    });

    // Keep latest non-revoked published version per app_id
    const latestByApp = new Map();
    for (const sub of published) {
      const crl = this.checkRevocation(
        {
          appId: sub.app_id,
          version: sub.version,
          developerId: sub.developer_id,
          kid: sub.kid,
          bundleSha256: sub.bundle_sha256,
        },
        { mode: 'discover' },
      );
      if (crl.blocked) {
        continue;
      }

      const prev = latestByApp.get(sub.app_id);
      if (!prev || compareSemver(sub.version, prev.version) > 0) {
        latestByApp.set(sub.app_id, sub);
      }
    }

    const queryLower = String(q ?? '').trim().toLowerCase();
    let results = [...latestByApp.values()].map((sub) => this.#buildListingView(sub, now));

    if (officialOnly) {
      results = results.filter((item) => item.publisher.official_badge.verified === true);
    }

    if (queryLower.length > 0) {
      results = results.filter((item) => {
        const haystack = [
          item.app_id,
          item.display_name,
          item.tagline,
          item.category,
          item.publisher.display_name,
          item.publisher.official_badge.handle ?? '',
          ...item.capabilities,
          ...(item.mcp_metadata?.tools ?? []),
          ...(item.mcp_metadata?.example_prompts ?? []),
        ]
          .join(' ')
          .toLowerCase();
        return haystack.includes(queryLower);
      });
    }

    results.sort((a, b) => {
      // Verified official publishers float above unverified on ties, then newest published_at
      if (a.publisher.official_badge.verified !== b.publisher.official_badge.verified) {
        return a.publisher.official_badge.verified ? -1 : 1;
      }
      return String(b.published_at ?? '').localeCompare(String(a.published_at ?? ''));
    });

    const total = results.length;
    const boundedLimit = Math.max(1, Math.min(100, Number(limit) || 20));
    const boundedOffset = Math.max(0, Number(offset) || 0);
    const items = results.slice(boundedOffset, boundedOffset + boundedLimit);

    return {
      total,
      limit: boundedLimit,
      offset: boundedOffset,
      items,
    };
  }

  getListingDetail(appId, { version = null, now = Math.floor(Date.now() / 1000) } = {}) {
    const subs = this.store
      .listSubmissionsByApp(appId)
      .filter((s) => s.state === SUBMISSION_STATES.APPROVED_PUBLISHED);

    if (subs.length === 0) {
      throw new StoreRegistryError('LISTING_NOT_FOUND', `No published listing found for "${appId}"`, 404);
    }

    const target = version
      ? subs.find((s) => s.version === version)
      : subs.sort((a, b) => compareSemver(b.version, a.version))[0];

    if (!target) {
      throw new StoreRegistryError(
        'LISTING_VERSION_NOT_FOUND',
        `Published version "${version}" not found for "${appId}"`,
        404,
      );
    }

    const crl = this.checkRevocation(
      {
        appId: target.app_id,
        version: target.version,
        developerId: target.developer_id,
        kid: target.kid,
        bundleSha256: target.bundle_sha256,
      },
      { mode: 'discover' },
    );
    if (crl.blocked) {
      throw new StoreRegistryError(
        `LISTING_${crl.level}`,
        `Listing "${appId}@${target.version}" is unavailable due to ${crl.level}`,
        410,
        { level: crl.level, reason: crl.entry.reason },
      );
    }

    return this.#buildListingView(target, now);
  }

  // =========================================================================
  // 5. QuantOfficial Verified Accounts Registry
  // =========================================================================

  #buildPublicBadge(account, now) {
    if (!account) {
      return {
        verified: false,
        account_id: null,
        handle: null,
        display_name: null,
        account_type: null,
        lifecycle_state: 'UNVERIFIED',
        badge_tier: 'UNVERIFIED',
        quant_trust_status: 'none',
        verified_at: null,
        expires_at: null,
        entitlements: [],
      };
    }

    const nowMs = now * 1000;
    const expiresMs = account.expires_at ? Date.parse(account.expires_at) : 0;
    const isExpired = account.lifecycle_state === OFFICIAL_STATES.VERIFIED_OFFICIAL && expiresMs > 0 && expiresMs <= nowMs;
    const isVerified = account.lifecycle_state === OFFICIAL_STATES.VERIFIED_OFFICIAL && !isExpired;

    // Fail-closed: NEVER return verified=true or messaging entitlements unless VERIFIED_OFFICIAL & unexpired
    return {
      verified: isVerified,
      account_id: account.account_id,
      org_id: account.org_id,
      handle: account.handle,
      display_name: account.display_name,
      account_type: account.account_type,
      category: account.category,
      description: account.description,
      lifecycle_state: isExpired ? 'EXPIRED' : account.lifecycle_state,
      badge_tier: isVerified ? account.badge_tier : 'UNVERIFIED',
      quant_trust_status: account.quant_trust_status,
      verified_at: isVerified ? account.verified_at : null,
      expires_at: account.expires_at,
      entitlements: isVerified ? [...account.entitlements] : [],
    };
  }

  applyOfficialAccount({
    accountId = `off-${crypto.randomUUID().slice(0, 8)}`,
    orgId,
    developerId = null,
    handle,
    displayName,
    accountType,
    category,
    description = '',
    kycReference = null,
    now = Math.floor(Date.now() / 1000),
  }) {
    if (typeof orgId !== 'string' || orgId.trim().length < 2) {
      throw new StoreRegistryError('OFFICIAL_INVALID_ORG', 'orgId is required', 400);
    }
    if (typeof handle !== 'string' || !HANDLE_RE.test(handle)) {
      throw new StoreRegistryError(
        'OFFICIAL_INVALID_HANDLE',
        `handle "${handle}" must match ^[a-z][a-z0-9._-]{2,31}$`,
        400,
      );
    }
    if (typeof displayName !== 'string' || displayName.trim().length < 1 || displayName.length > 64) {
      throw new StoreRegistryError('OFFICIAL_INVALID_NAME', 'displayName must be 1..64 characters', 400);
    }
    if (!OFFICIAL_ACCOUNT_TYPES.has(accountType)) {
      throw new StoreRegistryError(
        'OFFICIAL_INVALID_TYPE',
        `accountType must be one of: ${[...OFFICIAL_ACCOUNT_TYPES].join(', ')}`,
        400,
      );
    }
    if (typeof category !== 'string' || category.trim().length < 2) {
      throw new StoreRegistryError('OFFICIAL_INVALID_CATEGORY', 'category is required', 400);
    }
    if (developerId) {
      this.getDeveloper(developerId);
    }

    const ts = nowIso(now);
    let created;
    try {
      created = this.store.insertOfficialAccount({
        account_id: accountId,
        org_id: orgId.trim(),
        developer_id: developerId,
        handle: handle.trim().toLowerCase(),
        display_name: displayName.trim(),
        account_type: accountType,
        category: category.trim(),
        description: String(description ?? '').trim(),
        quant_trust_status: 'pending',
        trust_score: 0,
        kyc_reference: kycReference,
        lifecycle_state: OFFICIAL_STATES.PENDING_KYC,
        badge_tier: 'UNVERIFIED',
        entitlements: [],
        suspension_reason: null,
        verified_at: null,
        expires_at: null,
        created_at: ts,
        updated_at: ts,
      });
    } catch (err) {
      if (/UNIQUE/i.test(err.message)) {
        throw new StoreRegistryError('OFFICIAL_EXISTS', `Official account or handle "${handle}" already exists`, 409);
      }
      throw err;
    }

    this.#audit('official.applied', developerId ?? orgId.trim(), 'official_account', created.account_id, {
      handle: created.handle,
      account_type: accountType,
      lifecycle_state: OFFICIAL_STATES.PENDING_KYC,
    }, now);

    return this.#buildPublicBadge(created, now);
  }

  /**
   * Apply a QuantTrust KYC decision to an Official Account.
   * Fail-closed: promotes to VERIFIED_OFFICIAL ONLY when QuantTrust status satisfies
   * the accountType's minimum tier and trustScore >= minOfficialTrustScore.
   */
  syncQuantTrustDecision(
    accountId,
    {
      quantTrustStatus,
      trustScore = 0,
      kycReference = null,
      verifiedBy = 'quant-trust/kyc-engine',
      expiresAt = null,
      now = Math.floor(Date.now() / 1000),
    },
  ) {
    const account = this.store.getOfficialAccount(accountId);
    if (!account) {
      throw new StoreRegistryError('OFFICIAL_NOT_FOUND', `Official account "${accountId}" not found`, 404);
    }
    if (!QUANT_TRUST_STATUSES.has(quantTrustStatus)) {
      throw new StoreRegistryError(
        'OFFICIAL_INVALID_TRUST_STATUS',
        `Invalid quantTrustStatus "${quantTrustStatus}"`,
        400,
      );
    }
    if (typeof trustScore !== 'number' || Number.isNaN(trustScore) || trustScore < 0 || trustScore > 1) {
      throw new StoreRegistryError('OFFICIAL_INVALID_TRUST_SCORE', 'trustScore must be between 0 and 1', 400);
    }

    const allowedTiers = MIN_TRUST_FOR_OFFICIAL_TYPE[account.account_type];
    const meetsTier = allowedTiers.has(quantTrustStatus);
    const meetsScore = trustScore >= this.minOfficialTrustScore;
    const ts = nowIso(now);

    if (!meetsTier || !meetsScore) {
      const nextState =
        account.lifecycle_state === OFFICIAL_STATES.VERIFIED_OFFICIAL
          ? OFFICIAL_STATES.SUSPENDED
          : OFFICIAL_STATES.PENDING_KYC;
      const updated = this.store.updateOfficialAccount(accountId, {
        quant_trust_status: quantTrustStatus,
        trust_score: trustScore,
        kyc_reference: kycReference ?? account.kyc_reference,
        lifecycle_state: nextState,
        badge_tier: 'UNVERIFIED',
        entitlements: [],
        suspension_reason:
          nextState === OFFICIAL_STATES.SUSPENDED
            ? `QuantTrust downgrade (${quantTrustStatus}, score=${trustScore})`
            : null,
        updated_at: ts,
      });

      this.#audit('official.trust_gated', verifiedBy, 'official_account', accountId, {
        quant_trust_status: quantTrustStatus,
        trust_score: trustScore,
        lifecycle_state: nextState,
        promoted: false,
      }, now);

      return this.#buildPublicBadge(updated, now);
    }

    const expiryIso = expiresAt ?? nowIso(now + this.defaultBadgeTtlSeconds);
    const entitlements = [...SCOPED_ENTITLEMENTS_BY_TYPE[account.account_type]];
    const badgeTier = BADGE_TIER_BY_TYPE[account.account_type];

    const verified = this.store.updateOfficialAccount(accountId, {
      quant_trust_status: quantTrustStatus,
      trust_score: trustScore,
      kyc_reference: kycReference ?? account.kyc_reference,
      lifecycle_state: OFFICIAL_STATES.VERIFIED_OFFICIAL,
      badge_tier: badgeTier,
      entitlements,
      suspension_reason: null,
      verified_at: ts,
      expires_at: expiryIso,
      updated_at: ts,
    });

    // Propagate QuantTrust level to linked developer if higher
    if (verified.developer_id) {
      const dev = this.store.getDeveloper(verified.developer_id);
      if (dev) {
        const nextTrust = effectiveTrustLevel(dev.trust_level, verified);
        if (nextTrust !== dev.trust_level) {
          this.store.updateDeveloperTrustLevel(dev.developer_id, nextTrust, ts);
        }
      }
    }

    this.#audit('official.verified', verifiedBy, 'official_account', accountId, {
      quant_trust_status: quantTrustStatus,
      trust_score: trustScore,
      badge_tier: badgeTier,
      entitlements,
      expires_at: expiryIso,
    }, now);

    return this.#buildPublicBadge(verified, now);
  }

  suspendOfficialAccount(
    accountId,
    { reason, operatorId = 'quant-trust/operator', now = Math.floor(Date.now() / 1000) },
  ) {
    const account = this.store.getOfficialAccount(accountId);
    if (!account) {
      throw new StoreRegistryError('OFFICIAL_NOT_FOUND', `Official account "${accountId}" not found`, 404);
    }
    if (typeof reason !== 'string' || reason.trim().length < 3) {
      throw new StoreRegistryError('OFFICIAL_SUSPEND_REASON_REQUIRED', 'Suspension reason is required', 400);
    }

    const updated = this.store.updateOfficialAccount(accountId, {
      lifecycle_state: OFFICIAL_STATES.SUSPENDED,
      badge_tier: 'UNVERIFIED',
      entitlements: [],
      suspension_reason: reason.trim(),
      updated_at: nowIso(now),
    });

    this.#audit('official.suspended', operatorId, 'official_account', accountId, {
      reason: reason.trim(),
    }, now);

    return this.#buildPublicBadge(updated, now);
  }

  getOfficialPublicBadge(accountId, { now = Math.floor(Date.now() / 1000) } = {}) {
    const account = this.store.getOfficialAccount(accountId);
    if (!account) {
      throw new StoreRegistryError('OFFICIAL_NOT_FOUND', `Official account "${accountId}" not found`, 404);
    }
    return this.#buildPublicBadge(account, now);
  }

  listOfficialAccounts({
    lifecycleState = null,
    accountType = null,
    q = '',
    now = Math.floor(Date.now() / 1000),
  } = {}) {
    const rows = this.store.listOfficialAccounts({ lifecycleState });
    const queryLower = String(q ?? '').trim().toLowerCase();
    let items = rows.map((row) => this.#buildPublicBadge(row, now));

    if (accountType) {
      items = items.filter((item) => item.account_type === accountType);
    }

    if (queryLower.length > 0) {
      items = items.filter((item) => {
        const haystack = [
          item.account_id,
          item.handle,
          item.display_name,
          item.account_type,
          item.category,
          item.description,
          item.badge_tier,
          item.quant_trust_status,
        ]
          .join(' ')
          .toLowerCase();
        return haystack.includes(queryLower);
      });
    }

    items.sort((a, b) => {
      if (a.verified !== b.verified) return a.verified ? -1 : 1;
      return String(a.display_name ?? '').localeCompare(String(b.display_name ?? ''));
    });

    return {
      count: items.length,
      items,
    };
  }

  authorizeOfficialEntitlement(accountId, entitlement, { now = Math.floor(Date.now() / 1000) } = {}) {
    const account = this.store.getOfficialAccount(accountId);
    if (!account) {
      return {
        allowed: false,
        reason: 'OFFICIAL_NOT_FOUND',
        lifecycle_state: 'UNVERIFIED',
      };
    }
    const badge = this.#buildPublicBadge(account, now);
    if (!badge.verified) {
      return {
        allowed: false,
        reason: `ACCOUNT_${badge.lifecycle_state}`,
        lifecycle_state: badge.lifecycle_state,
      };
    }
    const allowed = badge.entitlements.includes(entitlement);
    return {
      allowed,
      reason: allowed ? 'ENTITLEMENT_GRANTED' : 'ENTITLEMENT_NOT_IN_SCOPE',
      lifecycle_state: badge.lifecycle_state,
      badge_tier: badge.badge_tier,
      entitlement,
    };
  }
}
