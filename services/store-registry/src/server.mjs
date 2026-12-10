/**
 * Zero-dependency Node 24 HTTP server for QuantStore & QuantOfficial (`store-registry`).
 */

import http from 'node:http';
import { existsSync, readFileSync } from 'node:fs';
import { extname, join, resolve } from 'node:path';
import { fileURLToPath, URL } from 'node:url';
import { ManifestValidationError } from './manifest.mjs';
import { CryptoSecurityError } from './crypto.mjs';
import { StoreRegistryError, StoreRegistryService } from './service.mjs';
import { StoreRegistryStore } from './store.mjs';

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB
const DEFAULT_WEB_ROOT = resolve(fileURLToPath(new URL('../../../apps/web', import.meta.url)));

const STATIC_ASSETS = new Map([
  ['/', 'index.html'],
  ['/index.html', 'index.html'],
  ['/styles.css', 'styles.css'],
  ['/app.mjs', 'app.mjs'],
  ['/favicon.svg', 'favicon.svg'],
]);

const MIME_TYPES = new Map([
  ['.html', 'text/html; charset=utf-8'],
  ['.css', 'text/css; charset=utf-8'],
  ['.mjs', 'application/javascript; charset=utf-8'],
  ['.js', 'application/javascript; charset=utf-8'],
  ['.svg', 'image/svg+xml; charset=utf-8'],
  ['.json', 'application/json; charset=utf-8'],
]);

function applySecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=(), payment=()');
  res.setHeader(
    'Content-Security-Policy',
    isHtml
      ? "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: https:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
      : "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  );
}

function sendJson(res, status, payload) {
  applySecurityHeaders(res, false);
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
  });
  res.end(body);
}

function sendStatic(res, filePath) {
  const ext = extname(filePath);
  const contentType = MIME_TYPES.get(ext) ?? 'application/octet-stream';
  const body = readFileSync(filePath);
  applySecurityHeaders(res, ext === '.html');
  res.writeHead(200, {
    'content-type': contentType,
    'content-length': body.length,
    'cache-control': 'no-cache',
  });
  res.end(body);
}

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      throw new StoreRegistryError('PAYLOAD_TOO_LARGE', 'Request body exceeds 2 MB ceiling', 413);
    }
    chunks.push(chunk);
  }
  if (chunks.length === 0) return {};
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw new StoreRegistryError('INVALID_JSON', 'Request body must be valid JSON', 400);
  }
}

function mapError(err) {
  if (err instanceof StoreRegistryError) {
    return { status: err.status, body: { error: err.code, message: err.message, details: err.details } };
  }
  if (err instanceof ManifestValidationError) {
    return { status: 400, body: { error: err.code, message: err.message } };
  }
  if (err instanceof CryptoSecurityError) {
    return { status: 400, body: { error: err.code, message: err.message } };
  }
  return { status: 500, body: { error: 'INTERNAL_ERROR', message: err?.message ?? 'Unexpected error' } };
}

export function createStoreRegistryServer({
  dbPath = ':memory:',
  hostRuntimeVersion = '1.0.0',
  webRoot = DEFAULT_WEB_ROOT,
} = {}) {
  const store = new StoreRegistryStore(dbPath);
  const service = new StoreRegistryService(store, { hostRuntimeVersion });
  const startedAt = Date.now();
  const resolvedWebRoot = resolve(webRoot);

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const pathname = url.pathname;
      const method = (req.method ?? 'GET').toUpperCase();

      // Static Web UI (`apps/web/`) via strict allowlist (prevents path traversal)
      if (method === 'GET' && STATIC_ASSETS.has(pathname)) {
        const assetFile = STATIC_ASSETS.get(pathname);
        const fullPath = resolve(join(resolvedWebRoot, assetFile));
        if (fullPath.startsWith(resolvedWebRoot) && existsSync(fullPath)) {
          return sendStatic(res, fullPath);
        }
      }

      // GET /healthz
      if (method === 'GET' && pathname === '/healthz') {
        return sendJson(res, 200, {
          ok: true,
          service: 'quant-store/store-registry',
          journal_mode: store.getJournalMode(),
          uptime_ms: Date.now() - startedAt,
          stats: store.getStats(),
        });
      }

      // GET /v1/jwks
      if (method === 'GET' && pathname === '/v1/jwks') {
        const developerId = url.searchParams.get('developer_id');
        const includeRevoked = url.searchParams.get('include_revoked') === 'true';
        return sendJson(res, 200, service.getJwks({ developerId, includeRevoked }));
      }

      // POST /v1/developers
      if (method === 'POST' && pathname === '/v1/developers') {
        const body = await readJsonBody(req);
        const created = service.registerDeveloper({
          developerId: body.developer_id ?? body.developerId,
          quantSub: body.quant_sub ?? body.quantSub,
          displayName: body.display_name ?? body.displayName,
          email: body.email,
          plan: body.plan,
          trustLevel: body.trust_level ?? body.trustLevel,
        });
        return sendJson(res, 201, created);
      }

      // GET /v1/developers/:developerId
      const devMatch = /^\/v1\/developers\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && devMatch) {
        return sendJson(res, 200, service.getDeveloper(decodeURIComponent(devMatch[1])));
      }

      // POST /v1/developers/:developerId/keys
      const devKeysMatch = /^\/v1\/developers\/([^/]+)\/keys$/.exec(pathname);
      if (method === 'POST' && devKeysMatch) {
        const body = await readJsonBody(req);
        const key = service.registerSigningKey({
          developerId: decodeURIComponent(devKeysMatch[1]),
          kid: body.kid,
          jwk: body.jwk,
          createdAt: body.created_at ?? body.createdAt,
        });
        return sendJson(res, 201, key);
      }

      // POST /v1/submissions
      if (method === 'POST' && pathname === '/v1/submissions') {
        const body = await readJsonBody(req);
        const created = service.submitMiniApp({
          developerId: body.developer_id ?? body.developerId,
          manifest: body.manifest,
          envelope: body.envelope,
          digests: body.digests,
          listingType: body.listing_type ?? body.listingType ?? 'mini_app',
          mcpMetadata: body.mcp_metadata ?? body.mcpMetadata ?? null,
          officialAccountId: body.official_account_id ?? body.officialAccountId ?? null,
        });
        return sendJson(res, 201, created);
      }

      // GET /v1/submissions
      if (method === 'GET' && pathname === '/v1/submissions') {
        const items = store.listSubmissions({
          state: url.searchParams.get('state'),
          developerId: url.searchParams.get('developer_id'),
          listingType: url.searchParams.get('listing_type'),
          category: url.searchParams.get('category'),
        });
        return sendJson(res, 200, { count: items.length, items });
      }

      // GET /v1/submissions/:submissionId
      const subMatch = /^\/v1\/submissions\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && subMatch) {
        return sendJson(res, 200, service.getSubmission(decodeURIComponent(subMatch[1])));
      }

      // POST /v1/submissions/:submissionId/scan
      const scanMatch = /^\/v1\/submissions\/([^/]+)\/scan$/.exec(pathname);
      if (method === 'POST' && scanMatch) {
        const body = await readJsonBody(req);
        const scanned = service.runAutomatedScan(decodeURIComponent(scanMatch[1]), {
          bundleFiles: body.bundle_files ?? body.bundleFiles ?? null,
        });
        return sendJson(res, 200, scanned);
      }

      // POST /v1/submissions/:submissionId/enqueue-review
      const enqueueMatch = /^\/v1\/submissions\/([^/]+)\/enqueue-review$/.exec(pathname);
      if (method === 'POST' && enqueueMatch) {
        const body = await readJsonBody(req);
        const next = service.enqueueForReview(decodeURIComponent(enqueueMatch[1]), {
          actorId: body.actor_id ?? body.actorId,
        });
        return sendJson(res, 200, next);
      }

      // POST /v1/submissions/:submissionId/review
      const reviewMatch = /^\/v1\/submissions\/([^/]+)\/review$/.exec(pathname);
      if (method === 'POST' && reviewMatch) {
        const body = await readJsonBody(req);
        const decided = service.reviewSubmission(decodeURIComponent(reviewMatch[1]), {
          decision: body.decision,
          reviewerId: body.reviewer_id ?? body.reviewerId,
          notes: body.notes,
        });
        return sendJson(res, 200, decided);
      }

      // GET /v1/crl
      if (method === 'GET' && pathname === '/v1/crl') {
        const sinceSeq = Number(url.searchParams.get('since_seq') ?? '0') || 0;
        const level = url.searchParams.get('level');
        return sendJson(res, 200, service.getCrlFeed({ sinceSeq, level }));
      }

      // POST /v1/revocations (alias POST /v1/crl)
      if (method === 'POST' && (pathname === '/v1/revocations' || pathname === '/v1/crl')) {
        const body = await readJsonBody(req);
        const entry = service.revoke({
          targetType: body.target_type ?? body.targetType,
          targetId: body.target_id ?? body.targetId,
          version: body.version ?? '*',
          level: body.level,
          reason: body.reason,
          evidenceRef: body.evidence_ref ?? body.evidenceRef ?? null,
          operators: body.operators ?? [],
        });
        return sendJson(res, 201, entry);
      }

      // GET /v1/store/listings
      if (method === 'GET' && pathname === '/v1/store/listings') {
        const results = service.discoverListings({
          q: url.searchParams.get('q') ?? '',
          category: url.searchParams.get('category'),
          listingType: url.searchParams.get('listing_type'),
          officialOnly: url.searchParams.get('official_only') === 'true',
          limit: Number(url.searchParams.get('limit') ?? '20'),
          offset: Number(url.searchParams.get('offset') ?? '0'),
        });
        return sendJson(res, 200, results);
      }

      // GET /v1/store/listings/:appId
      const listingMatch = /^\/v1\/store\/listings\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && listingMatch) {
        const detail = service.getListingDetail(decodeURIComponent(listingMatch[1]), {
          version: url.searchParams.get('version'),
        });
        return sendJson(res, 200, detail);
      }

      // GET /v1/official/accounts
      if (method === 'GET' && pathname === '/v1/official/accounts') {
        const results = service.listOfficialAccounts({
          lifecycleState: url.searchParams.get('lifecycle_state'),
          accountType: url.searchParams.get('account_type'),
          q: url.searchParams.get('q') ?? '',
        });
        return sendJson(res, 200, results);
      }

      // POST /v1/official/accounts
      if (method === 'POST' && pathname === '/v1/official/accounts') {
        const body = await readJsonBody(req);
        const created = service.applyOfficialAccount({
          accountId: body.account_id ?? body.accountId,
          orgId: body.org_id ?? body.orgId,
          developerId: body.developer_id ?? body.developerId ?? null,
          handle: body.handle,
          displayName: body.display_name ?? body.displayName,
          accountType: body.account_type ?? body.accountType,
          category: body.category,
          description: body.description,
          kycReference: body.kyc_reference ?? body.kycReference ?? null,
        });
        return sendJson(res, 201, created);
      }

      // GET /v1/official/accounts/:accountId
      const officialGetMatch = /^\/v1\/official\/accounts\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && officialGetMatch) {
        return sendJson(res, 200, service.getOfficialPublicBadge(decodeURIComponent(officialGetMatch[1])));
      }

      // POST /v1/official/accounts/:accountId/trust-sync
      const officialTrustMatch = /^\/v1\/official\/accounts\/([^/]+)\/trust-sync$/.exec(pathname);
      if (method === 'POST' && officialTrustMatch) {
        const body = await readJsonBody(req);
        const updated = service.syncQuantTrustDecision(decodeURIComponent(officialTrustMatch[1]), {
          quantTrustStatus: body.quant_trust_status ?? body.quantTrustStatus,
          trustScore: body.trust_score ?? body.trustScore,
          kycReference: body.kyc_reference ?? body.kycReference ?? null,
          verifiedBy: body.verified_by ?? body.verifiedBy,
          expiresAt: body.expires_at ?? body.expiresAt ?? null,
        });
        return sendJson(res, 200, updated);
      }

      // POST /v1/official/accounts/:accountId/suspend
      const officialSuspendMatch = /^\/v1\/official\/accounts\/([^/]+)\/suspend$/.exec(pathname);
      if (method === 'POST' && officialSuspendMatch) {
        const body = await readJsonBody(req);
        const suspended = service.suspendOfficialAccount(decodeURIComponent(officialSuspendMatch[1]), {
          reason: body.reason,
          operatorId: body.operator_id ?? body.operatorId,
        });
        return sendJson(res, 200, suspended);
      }

      // POST /v1/official/accounts/:accountId/entitlements/check
      const officialEntMatch = /^\/v1\/official\/accounts\/([^/]+)\/entitlements\/check$/.exec(pathname);
      if (method === 'POST' && officialEntMatch) {
        const body = await readJsonBody(req);
        const result = service.authorizeOfficialEntitlement(
          decodeURIComponent(officialEntMatch[1]),
          body.entitlement,
        );
        return sendJson(res, result.allowed ? 200 : 403, result);
      }

      // GET /v1/audit
      if (method === 'GET' && pathname === '/v1/audit') {
        const events = store.listAudit({
          subjectType: url.searchParams.get('subject_type'),
          subjectId: url.searchParams.get('subject_id'),
          limit: Number(url.searchParams.get('limit') ?? '100'),
        });
        return sendJson(res, 200, { count: events.length, events });
      }

      return sendJson(res, 404, { error: 'NOT_FOUND', message: `Route ${method} ${pathname} not found` });
    } catch (err) {
      const mapped = mapError(err);
      return sendJson(res, mapped.status, mapped.body);
    }
  });

  return {
    server,
    store,
    service,
    close() {
      return new Promise((resolve) => {
        server.close(() => {
          store.close();
          resolve();
        });
      });
    },
  };
}
