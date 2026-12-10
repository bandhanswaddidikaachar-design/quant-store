/**
 * Ed25519 JWS bundle signing & verification — 100% wire-compatible with
 * `quant-chat/services/mini-broker/src/crypto.mjs` (QuantMiniBroker).
 */

import crypto from 'node:crypto';

export const MAX_LEAF_KEY_AGE_SECONDS = 30 * 86400; // 30 days

export class CryptoSecurityError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'CryptoSecurityError';
    this.code = code;
  }
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buf.toString('base64url');
}

export function base64UrlDecode(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new CryptoSecurityError('CRYPTO_INVALID_B64URL', 'Malformed base64url segment');
  }
  return Buffer.from(str, 'base64url');
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function exportEd25519Jwk(
  publicKey,
  { kid, createdAt = Math.floor(Date.now() / 1000), status = 'active' },
) {
  const jwk = publicKey.export({ format: 'jwk' });
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || !jwk.x) {
    throw new CryptoSecurityError('CRYPTO_UNSUPPORTED_KEY', 'Only Ed25519 keys are supported');
  }
  return {
    kid,
    kty: 'OKP',
    crv: 'Ed25519',
    x: jwk.x,
    use: 'sig',
    alg: 'EdDSA',
    createdAt,
    status,
  };
}

export function validateEd25519PublicJwk(jwk) {
  if (
    !jwk ||
    typeof jwk !== 'object' ||
    jwk.kty !== 'OKP' ||
    jwk.crv !== 'Ed25519' ||
    typeof jwk.x !== 'string' ||
    !/^[A-Za-z0-9_-]{32,64}$/.test(jwk.x) ||
    jwk.d !== undefined
  ) {
    throw new CryptoSecurityError(
      'CRYPTO_INVALID_JWK',
      'Signing key must be a public Ed25519 JWK (kty=OKP, crv=Ed25519, public x only)',
    );
  }
  // Verify Node crypto can construct a valid Ed25519 public key from the JWK
  try {
    return crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      format: 'jwk',
    });
  } catch (err) {
    throw new CryptoSecurityError('CRYPTO_INVALID_JWK', `Invalid Ed25519 public key: ${err.message}`);
  }
}

function importVerifiedEd25519Jwk(jwkEntry, nowSeconds, maxKeyAgeSeconds) {
  if (!jwkEntry || jwkEntry.kty !== 'OKP' || jwkEntry.crv !== 'Ed25519' || !jwkEntry.x) {
    throw new CryptoSecurityError('CRYPTO_INVALID_JWK', 'Key entry is not a valid Ed25519 JWK');
  }
  if (jwkEntry.status !== 'active') {
    throw new CryptoSecurityError('CRYPTO_KEY_INACTIVE', `Signing key "${jwkEntry.kid}" is not active`);
  }
  if (
    typeof jwkEntry.createdAt !== 'number' ||
    nowSeconds < jwkEntry.createdAt ||
    nowSeconds - jwkEntry.createdAt > maxKeyAgeSeconds
  ) {
    throw new CryptoSecurityError(
      'CRYPTO_KEY_EXPIRED',
      `Signing key "${jwkEntry.kid}" exceeds max age (${maxKeyAgeSeconds}s)`,
    );
  }
  return crypto.createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: jwkEntry.x },
    format: 'jwk',
  });
}

/**
 * Sign a `.qminiapp` canonical digest payload as an Ed25519 JWS (RFC 8037).
 */
export function signBundleEnvelope({
  appId,
  version,
  manifestSha256,
  buildTreeSha256,
  bundleSha256,
  kid,
  privateKey,
  issuedAt = Math.floor(Date.now() / 1000),
}) {
  const header = { alg: 'EdDSA', typ: 'application/quantmini+jws', kid, iat: issuedAt };
  const payload = {
    app_id: appId,
    version,
    manifest_sha256: manifestSha256,
    build_tree_sha256: buildTreeSha256,
    bundle_sha256: bundleSha256,
  };
  const headerB64 = base64UrlEncode(canonicalJson(header));
  const payloadB64 = base64UrlEncode(canonicalJson(payload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), privateKey);
  const sigB64 = base64UrlEncode(sig);

  return {
    jws: `${signingInput}.${sigB64}`,
    detachedJws: `${headerB64}..${sigB64}`,
    kid,
    payload,
    bundleSha256,
  };
}

/**
 * Verify a `.qminiapp` Ed25519 JWS (compact or detached) against pinned JWKS.
 */
export function verifyBundleEnvelope({
  jws,
  detachedJws,
  expectedPayload,
  jwks,
  now = Math.floor(Date.now() / 1000),
  maxKeyAgeSeconds = MAX_LEAF_KEY_AGE_SECONDS,
}) {
  const token = jws ?? detachedJws;
  if (typeof token !== 'string' || token.length === 0) {
    throw new CryptoSecurityError('SIG_MISSING', 'Missing bundle Ed25519 JWS signature');
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new CryptoSecurityError('SIG_MALFORMED', 'JWS must have 3 dot-separated segments');
  }

  const [headerB64, rawPayloadB64, sigB64] = parts;
  let header;
  try {
    header = JSON.parse(base64UrlDecode(headerB64).toString('utf8'));
  } catch {
    throw new CryptoSecurityError('SIG_MALFORMED_HEADER', 'Invalid JWS header JSON');
  }

  if (header?.alg !== 'EdDSA') {
    throw new CryptoSecurityError(
      'SIG_UNSUPPORTED_ALG',
      `Only EdDSA (Ed25519) JWS is permitted (got "${header?.alg}")`,
    );
  }
  if (typeof header.kid !== 'string' || header.kid.length === 0) {
    throw new CryptoSecurityError('SIG_MISSING_KID', 'JWS header missing kid');
  }

  const jwkList = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const keyEntry = jwkList.find((k) => k.kid === header.kid);
  if (!keyEntry) {
    throw new CryptoSecurityError('SIG_UNKNOWN_KID', `Signing key "${header.kid}" is not in pinned JWKS`);
  }

  const publicKey = importVerifiedEd25519Jwk(keyEntry, now, maxKeyAgeSeconds);

  const payloadB64 =
    rawPayloadB64.length > 0 ? rawPayloadB64 : base64UrlEncode(canonicalJson(expectedPayload));

  let decodedPayload;
  try {
    decodedPayload = JSON.parse(base64UrlDecode(payloadB64).toString('utf8'));
  } catch {
    throw new CryptoSecurityError('SIG_MALFORMED_PAYLOAD', 'Invalid JWS payload JSON');
  }

  const sigBytes = base64UrlDecode(sigB64);
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
  const validSig = crypto.verify(null, signingInput, publicKey, sigBytes);

  if (!validSig) {
    throw new CryptoSecurityError('SIG_INVALID', 'Ed25519 bundle signature verification failed');
  }

  const fieldsToMatch = ['app_id', 'version', 'manifest_sha256', 'build_tree_sha256', 'bundle_sha256'];
  for (const field of fieldsToMatch) {
    const actual = String(decodedPayload?.[field] ?? '');
    const expected = String(expectedPayload?.[field] ?? '');
    if (actual.length === 0 || actual !== expected) {
      throw new CryptoSecurityError(
        'SIG_DIGEST_MISMATCH',
        `Signed bundle ${field} mismatch (expected "${expected}", got "${actual}")`,
      );
    }
  }

  return {
    verified: true,
    kid: header.kid,
    payload: decodedPayload,
  };
}
