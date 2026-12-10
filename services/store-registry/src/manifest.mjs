/**
 * Strict manifest.json v1 validator — 100% schema-compatible with
 * `quant-chat/services/mini-broker/src/manifest.mjs` (QuantMiniBroker).
 */

export const BASIC_CAPABILITIES = new Set([
  'profile.read',
  'profile.nickname',
  'avatar',
  'notify.push',
  'storage.local',
  'network.https_only',
  'contact.none',
]);

export const CONSENT_CAPABILITIES = new Set([
  'camera.capture',
  'location.city',
  'file.read',
  'album.pick',
  'payment.inapp',
]);

export const ALLOWED_CAPABILITIES_V1 = new Set([
  ...BASIC_CAPABILITIES,
  ...CONSENT_CAPABILITIES,
]);

export const BLOCKED_CAPABILITIES_V1 = new Set([
  'contact.read',
  'contacts.read',
  'contacts',
  'sms.read',
  'clipboard.read',
  'location.background',
  'filesystem.arbitrary',
  'camera.background',
  'microphone.background',
]);

export const RESERVED_APP_IDS = new Set([
  'quant',
  'quantchat',
  'quantid',
  'quantpay',
  'quantmini',
  'quantstore',
  'quantstudio',
  'quantofficial',
  'quanttrust',
  'quanti',
  'admin',
  'system',
  'root',
  'auth',
  'login',
  'pay',
]);

export const ALLOWED_CATEGORIES = new Set([
  'lifestyle',
  'tools',
  'productivity',
  'commerce',
  'travel',
  'finance',
  'education',
  'games',
  'utilities',
  'social',
]);

export const ALLOWED_AGE_RATINGS = new Set(['4+', '9+', '12+', '17+']);

export const CAPABILITY_PLAIN_DESCRIPTIONS = {
  'profile.read': 'Reads your basic QuantID profile identifier',
  'profile.nickname': 'Reads your display nickname',
  avatar: 'Reads your profile avatar image',
  'notify.push': 'Sends push notifications inside QuantChat',
  'storage.local': 'Stores private Mini-App data locally (sandboxed)',
  'network.https_only': 'Communicates only over HTTPS with declared domains',
  'contact.none': 'Explicitly declares zero access to your contacts',
  'camera.capture': 'Captures photos or scans codes when you activate the camera',
  'location.city': 'Reads your approximate city, never your precise GPS location',
  'file.read': 'Reads only files you explicitly pick through the OS file picker',
  'album.pick': 'Accesses only photos you explicitly select from your gallery',
  'payment.inapp': 'Initiates in-app purchases verified through QuantPay Core',
};

const APP_ID_RE = /^[a-z][a-z0-9-]{2,31}$/;
const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
const BUILD_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const ENTRY_RE = /^build\/[A-Za-z0-9._/-]+\.(?:js|mjs)$/;
const HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

const ROOT_ALLOWED_KEYS = new Set([
  'manifest_version',
  'app_id',
  'version',
  'build_id',
  'display_name',
  'tagline',
  'category',
  'capabilities',
  'network',
  'csp',
  'storage',
  'entry',
  'min_runtime',
  'age_rating',
  'privacy',
  'screenshots',
  'changelog',
  'declarations',
]);

const NETWORK_ALLOWED_KEYS = new Set(['https_only', 'domains', 'allowed_origins']);
const STORAGE_ALLOWED_KEYS = new Set(['quota_mb']);
const PRIVACY_ALLOWED_KEYS = new Set(['collects_pii', 'shares_with_third_parties', 'policy_url']);
const DECLARATIONS_ALLOWED_KEYS = new Set([
  'no_background_location',
  'no_ads_sdk',
  'no_external_analytics',
]);

export class ManifestValidationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ManifestValidationError';
    this.code = code;
  }
}

function isPlainObject(val) {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function assertNoUnknownKeys(obj, allowedKeys, context) {
  for (const key of Object.keys(obj)) {
    if (!allowedKeys.has(key)) {
      throw new ManifestValidationError(
        'MANIFEST_UNKNOWN_KEY',
        `Unknown property "${key}" in ${context} (additionalProperties: false)`,
      );
    }
  }
}

export function compareSemver(a, b) {
  const ma = SEMVER_RE.exec(a);
  const mb = SEMVER_RE.exec(b);
  if (!ma || !mb) {
    throw new ManifestValidationError('MANIFEST_INVALID_SEMVER', `Invalid semver comparison: "${a}" vs "${b}"`);
  }
  for (let i = 1; i <= 3; i += 1) {
    const na = Number(ma[i]);
    const nb = Number(mb[i]);
    if (na !== nb) return na < nb ? -1 : 1;
  }
  if (!ma[4] && mb[4]) return 1;
  if (ma[4] && !mb[4]) return -1;
  if (!ma[4] && !mb[4]) return 0;
  return ma[4] < mb[4] ? -1 : ma[4] > mb[4] ? 1 : 0;
}

function isPrivateOrBlockedHost(hostname) {
  const lower = hostname.toLowerCase();
  if (
    lower === 'localhost' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.localhost')
  ) {
    return true;
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(lower) || lower.includes(':')) {
    return true;
  }
  return false;
}

function validateHttpsDomain(domain) {
  if (typeof domain !== 'string') {
    throw new ManifestValidationError('MANIFEST_INVALID_DOMAIN', 'Network domain must be a string');
  }
  const normalized = domain.trim().toLowerCase();
  if (normalized.includes('*') || normalized.includes('/') || normalized.includes(':')) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_DOMAIN',
      `Network domain "${domain}" must be an exact hostname without scheme, port, path, or wildcard`,
    );
  }
  if (isPrivateOrBlockedHost(normalized) || !HOSTNAME_RE.test(normalized)) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_DOMAIN',
      `Network domain "${domain}" is not a valid public hostname`,
    );
  }
  return normalized;
}

function validateAllowedOrigin(origin) {
  if (typeof origin !== 'string' || origin.includes('*')) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_ORIGIN',
      `Allowed origin "${origin}" must be an exact https:// origin without wildcards`,
    );
  }
  let parsed;
  try {
    parsed = new URL(origin);
  } catch {
    throw new ManifestValidationError('MANIFEST_INVALID_ORIGIN', `Malformed allowed origin "${origin}"`);
  }
  if (parsed.protocol !== 'https:' || parsed.pathname !== '/' || parsed.search || parsed.hash) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_ORIGIN',
      `Allowed origin "${origin}" must be strict https://host[:port] with no path/query/hash`,
    );
  }
  if (parsed.username || parsed.password || isPrivateOrBlockedHost(parsed.hostname)) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_ORIGIN',
      `Allowed origin "${origin}" points to a blocked/private host`,
    );
  }
  return parsed.origin.toLowerCase();
}

function validateAndBuildCsp(rawCsp, allowedOrigins) {
  const connectSrc = allowedOrigins.length > 0 ? allowedOrigins.join(' ') : "'none'";
  const canonicalCsp = [
    "default-src 'none'",
    "script-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "style-src 'self'",
    "img-src 'self' https: data:",
    `connect-src ${connectSrc}`,
  ].join('; ');

  if (rawCsp === undefined) {
    return canonicalCsp;
  }

  let cspText = '';
  if (typeof rawCsp === 'string') {
    cspText = rawCsp.trim();
  } else if (isPlainObject(rawCsp)) {
    cspText = Object.entries(rawCsp)
      .map(([dir, val]) => `${dir} ${Array.isArray(val) ? val.join(' ') : String(val)}`)
      .join('; ');
  } else {
    throw new ManifestValidationError('MANIFEST_INVALID_CSP', 'manifest.csp must be a string or directive map');
  }

  if (!cspText) {
    throw new ManifestValidationError('MANIFEST_INVALID_CSP', 'manifest.csp cannot be empty');
  }

  const forbiddenTokens = [
    /'unsafe-eval'/i,
    /'unsafe-inline'/i,
    /\*/i,
    /\bhttp:/i,
    /\bws:/i,
    /\bdata:\s*[^;]*script/i,
    /\bblob:/i,
  ];
  for (const pat of forbiddenTokens) {
    if (pat.test(cspText)) {
      throw new ManifestValidationError(
        'MANIFEST_UNSAFE_CSP',
        `manifest.csp contains forbidden directive/source matching ${pat}`,
      );
    }
  }

  const directives = cspText
    .split(';')
    .map((d) => d.trim())
    .filter(Boolean);
  const allowedDirs = new Set([
    'default-src',
    'script-src',
    'style-src',
    'img-src',
    'connect-src',
    'font-src',
    'object-src',
    'base-uri',
    'frame-ancestors',
  ]);

  for (const directive of directives) {
    const [dirName, ...sources] = directive.split(/\s+/);
    const lowerDir = dirName.toLowerCase();
    if (!allowedDirs.has(lowerDir)) {
      throw new ManifestValidationError('MANIFEST_UNSAFE_CSP', `Unsupported CSP directive "${dirName}"`);
    }
    if (lowerDir === 'script-src') {
      const joined = sources.join(' ').toLowerCase();
      if (joined !== "'self'" && joined !== "'none'") {
        throw new ManifestValidationError(
          'MANIFEST_UNSAFE_CSP',
          `script-src must strictly be 'self' or 'none' (got "${sources.join(' ')}")`,
        );
      }
    }
    if (lowerDir === 'connect-src') {
      for (const src of sources) {
        if (src === "'none'") continue;
        const normalized = validateAllowedOrigin(src);
        if (!allowedOrigins.includes(normalized)) {
          throw new ManifestValidationError(
            'MANIFEST_CSP_ORIGIN_MISMATCH',
            `CSP connect-src "${src}" is not declared in manifest.network`,
          );
        }
      }
    }
  }

  return canonicalCsp;
}

/**
 * Strict manifest.json v1 validator (additionalProperties: false).
 */
export function validateManifestV1(manifest, options = {}) {
  const hostRuntimeVersion = options.hostRuntimeVersion ?? '1.0.0';

  if (!isPlainObject(manifest)) {
    throw new ManifestValidationError('MANIFEST_NOT_OBJECT', 'manifest.json must be a JSON object');
  }
  assertNoUnknownKeys(manifest, ROOT_ALLOWED_KEYS, 'manifest');

  if (manifest.manifest_version !== 1) {
    throw new ManifestValidationError(
      'MANIFEST_VERSION_UNSUPPORTED',
      `manifest_version must be 1 (got ${manifest.manifest_version})`,
    );
  }

  if (typeof manifest.app_id !== 'string' || !APP_ID_RE.test(manifest.app_id)) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_APP_ID',
      `app_id "${manifest.app_id}" must match ^[a-z][a-z0-9-]{2,31}$`,
    );
  }
  if (RESERVED_APP_IDS.has(manifest.app_id)) {
    throw new ManifestValidationError(
      'MANIFEST_RESERVED_APP_ID',
      `app_id "${manifest.app_id}" is reserved`,
    );
  }

  if (typeof manifest.version !== 'string' || !SEMVER_RE.test(manifest.version)) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_SEMVER',
      `version "${manifest.version}" must be strict SemVer`,
    );
  }

  if (typeof manifest.build_id !== 'string' || !BUILD_ID_RE.test(manifest.build_id)) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_BUILD_ID',
      `build_id "${manifest.build_id}" is required and must match ^[A-Za-z0-9._-]{1,64}$`,
    );
  }

  if (
    typeof manifest.display_name !== 'string' ||
    manifest.display_name.trim().length < 1 ||
    manifest.display_name.length > 30
  ) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_DISPLAY_NAME',
      'display_name must be 1..30 characters',
    );
  }

  if (typeof manifest.entry !== 'string' || !ENTRY_RE.test(manifest.entry) || manifest.entry.includes('..')) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_ENTRY',
      `entry "${manifest.entry}" must point to build/<name>.js or .mjs without traversal`,
    );
  }

  if (typeof manifest.min_runtime !== 'string' || !SEMVER_RE.test(manifest.min_runtime)) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_MIN_RUNTIME',
      `min_runtime "${manifest.min_runtime}" must be strict SemVer`,
    );
  }
  if (compareSemver(manifest.min_runtime, hostRuntimeVersion) > 0) {
    throw new ManifestValidationError(
      'MANIFEST_RUNTIME_TOO_OLD',
      `min_runtime ${manifest.min_runtime} exceeds host runtime ${hostRuntimeVersion}`,
    );
  }

  if (!Array.isArray(manifest.capabilities) || manifest.capabilities.length === 0) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_CAPABILITIES',
      'capabilities must be a non-empty array',
    );
  }
  const capabilitySet = new Set();
  for (const cap of manifest.capabilities) {
    if (typeof cap !== 'string') {
      throw new ManifestValidationError('MANIFEST_INVALID_CAPABILITIES', 'Capability entries must be strings');
    }
    if (BLOCKED_CAPABILITIES_V1.has(cap)) {
      throw new ManifestValidationError(
        'MANIFEST_BLOCKED_CAPABILITY',
        `Capability "${cap}" is explicitly blocked in QuantMini v1`,
      );
    }
    if (!ALLOWED_CAPABILITIES_V1.has(cap)) {
      throw new ManifestValidationError(
        'MANIFEST_UNKNOWN_CAPABILITY',
        `Capability "${cap}" is not in the closed v1 capability vocabulary`,
      );
    }
    if (capabilitySet.has(cap)) {
      throw new ManifestValidationError(
        'MANIFEST_DUPLICATE_CAPABILITY',
        `Duplicate capability "${cap}" in manifest`,
      );
    }
    capabilitySet.add(cap);
  }

  if (!isPlainObject(manifest.network)) {
    throw new ManifestValidationError('MANIFEST_MISSING_NETWORK', 'manifest.network object is required');
  }
  assertNoUnknownKeys(manifest.network, NETWORK_ALLOWED_KEYS, 'manifest.network');
  if (manifest.network.https_only !== true) {
    throw new ManifestValidationError(
      'MANIFEST_HTTPS_REQUIRED',
      'manifest.network.https_only must be strictly true',
    );
  }
  if (!Array.isArray(manifest.network.domains)) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_DOMAINS',
      'manifest.network.domains must be an array',
    );
  }
  const normalizedDomains = [...new Set(manifest.network.domains.map(validateHttpsDomain))];
  let allowedOrigins = normalizedDomains.map((d) => `https://${d}`);

  if (manifest.network.allowed_origins !== undefined) {
    if (!Array.isArray(manifest.network.allowed_origins)) {
      throw new ManifestValidationError(
        'MANIFEST_INVALID_ORIGIN',
        'manifest.network.allowed_origins must be an array',
      );
    }
    const explicitOrigins = [...new Set(manifest.network.allowed_origins.map(validateAllowedOrigin))];
    for (const origin of explicitOrigins) {
      const host = new URL(origin).hostname.toLowerCase();
      if (!normalizedDomains.includes(host)) {
        throw new ManifestValidationError(
          'MANIFEST_ORIGIN_NOT_IN_DOMAINS',
          `allowed_origin "${origin}" hostname is not listed in network.domains`,
        );
      }
    }
    allowedOrigins = explicitOrigins;
  }

  let storageQuotaMb = 0;
  if (manifest.storage !== undefined) {
    if (!isPlainObject(manifest.storage)) {
      throw new ManifestValidationError('MANIFEST_INVALID_STORAGE', 'manifest.storage must be an object');
    }
    assertNoUnknownKeys(manifest.storage, STORAGE_ALLOWED_KEYS, 'manifest.storage');
    if (
      !Number.isInteger(manifest.storage.quota_mb) ||
      manifest.storage.quota_mb < 0 ||
      manifest.storage.quota_mb > 20
    ) {
      throw new ManifestValidationError(
        'MANIFEST_STORAGE_QUOTA_EXCEEDED',
        'manifest.storage.quota_mb must be an integer between 0 and 20 MB',
      );
    }
    storageQuotaMb = manifest.storage.quota_mb;
  }

  if (manifest.category !== undefined && !ALLOWED_CATEGORIES.has(manifest.category)) {
    throw new ManifestValidationError(
      'MANIFEST_INVALID_CATEGORY',
      `category "${manifest.category}" is not in allowed enum`,
    );
  }

  if (manifest.age_rating !== undefined) {
    if (!ALLOWED_AGE_RATINGS.has(manifest.age_rating)) {
      throw new ManifestValidationError(
        'MANIFEST_INVALID_AGE_RATING',
        `age_rating "${manifest.age_rating}" must be one of 4+, 9+, 12+, 17+`,
      );
    }
    if (capabilitySet.has('payment.inapp') && manifest.age_rating === '4+') {
      throw new ManifestValidationError(
        'MANIFEST_AGE_RATING_POLICY',
        'payment.inapp is forbidden on age_rating 4+ Mini-Apps',
      );
    }
  }

  if (manifest.privacy !== undefined) {
    if (!isPlainObject(manifest.privacy)) {
      throw new ManifestValidationError('MANIFEST_INVALID_PRIVACY', 'manifest.privacy must be an object');
    }
    assertNoUnknownKeys(manifest.privacy, PRIVACY_ALLOWED_KEYS, 'manifest.privacy');
    if (
      typeof manifest.privacy.collects_pii !== 'boolean' ||
      typeof manifest.privacy.shares_with_third_parties !== 'boolean'
    ) {
      throw new ManifestValidationError(
        'MANIFEST_INVALID_PRIVACY',
        'manifest.privacy.collects_pii and shares_with_third_parties must be booleans',
      );
    }
    if (manifest.privacy.policy_url !== undefined) {
      let parsedPolicy;
      try {
        parsedPolicy = new URL(manifest.privacy.policy_url);
      } catch {
        throw new ManifestValidationError(
          'MANIFEST_INVALID_PRIVACY',
          `Invalid privacy.policy_url "${manifest.privacy.policy_url}"`,
        );
      }
      validateAllowedOrigin(parsedPolicy.origin);
    }
  }

  if (manifest.declarations !== undefined) {
    if (!isPlainObject(manifest.declarations)) {
      throw new ManifestValidationError(
        'MANIFEST_INVALID_DECLARATIONS',
        'manifest.declarations must be an object',
      );
    }
    assertNoUnknownKeys(manifest.declarations, DECLARATIONS_ALLOWED_KEYS, 'manifest.declarations');
    for (const flag of DECLARATIONS_ALLOWED_KEYS) {
      if (manifest.declarations[flag] !== true) {
        throw new ManifestValidationError(
          'MANIFEST_DECLARATION_REQUIRED',
          `manifest.declarations.${flag} must be strictly true`,
        );
      }
    }
  }

  if (manifest.screenshots !== undefined) {
    if (!Array.isArray(manifest.screenshots) || manifest.screenshots.length > 10) {
      throw new ManifestValidationError(
        'MANIFEST_INVALID_SCREENSHOTS',
        'manifest.screenshots must be an array of at most 10 HTTPS URLs',
      );
    }
    for (const urlStr of manifest.screenshots) {
      let parsed;
      try {
        parsed = new URL(urlStr);
      } catch {
        throw new ManifestValidationError('MANIFEST_INVALID_SCREENSHOTS', `Invalid screenshot URL "${urlStr}"`);
      }
      if (parsed.protocol !== 'https:' || isPrivateOrBlockedHost(parsed.hostname)) {
        throw new ManifestValidationError(
          'MANIFEST_INVALID_SCREENSHOTS',
          `Screenshot URL "${urlStr}" must use public HTTPS`,
        );
      }
    }
  }

  if (manifest.tagline !== undefined && (typeof manifest.tagline !== 'string' || manifest.tagline.length > 100)) {
    throw new ManifestValidationError('MANIFEST_INVALID_TAGLINE', 'tagline must be <= 100 chars');
  }
  if (
    manifest.changelog !== undefined &&
    (typeof manifest.changelog !== 'string' || manifest.changelog.length > 1000)
  ) {
    throw new ManifestValidationError('MANIFEST_INVALID_CHANGELOG', 'changelog must be <= 1000 chars');
  }

  const enforcedCsp = validateAndBuildCsp(manifest.csp, allowedOrigins);

  return {
    valid: true,
    manifest,
    capabilities: [...capabilitySet],
    domains: normalizedDomains,
    allowedOrigins,
    storageQuotaMb,
    enforcedCsp,
  };
}
