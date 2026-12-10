/**
 * Automated security, policy & static bundle scanner for QuantStore submissions.
 * Enforces non-overridable policy gates from DESIGN_STUDIO_STORE_OFFICIAL §2.4 & §2.5.
 */

const SECRET_PATTERNS = [
  { code: 'SCAN_SECRET_AWS_KEY', label: 'AWS Access Key ID', pattern: /\bAKIA[0-9A-Z]{16}\b/ },
  { code: 'SCAN_SECRET_LIVE_KEY', label: 'Live Secret Key', pattern: /\bsk_live_[0-9A-Za-z]{16,}\b/ },
  { code: 'SCAN_SECRET_PRIVATE_KEY', label: 'PEM Private Key', pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
];

const BANNED_LICENSE_OR_SDK_PATTERNS = [
  { code: 'SCAN_BANNED_AGPL_SDK', label: 'openim-sdk-core (AGPL-3.0)', pattern: /openimsdk\/openim-sdk-core|openim-sdk-core/i },
  { code: 'SCAN_UNSAFE_DYNAMIC_EVAL', label: 'Dynamic eval/Function execution', pattern: /\b(?:eval\s*\(|new\s+Function\s*\()/ },
];

const URL_RE = /\bhttps?:\/\/([a-zA-Z0-9.-]+)(?::\d+)?(?:\/[^\s"'`)]*)?/g;

const TRUST_LEVEL_RANK = {
  none: 0,
  pending: 0,
  failed: 0,
  basic: 1,
  enhanced: 2,
  business: 3,
  government: 4,
};

export function effectiveTrustLevel(developerTrustLevel, officialAccount) {
  let best = developerTrustLevel ?? 'none';
  if (officialAccount && officialAccount.lifecycle_state === 'VERIFIED_OFFICIAL') {
    const officialLevel = officialAccount.quant_trust_status ?? 'none';
    if ((TRUST_LEVEL_RANK[officialLevel] ?? 0) > (TRUST_LEVEL_RANK[best] ?? 0)) {
      best = officialLevel;
    }
  }
  return best;
}

/**
 * Execute deterministic automated policy & static bundle scan.
 *
 * Returns `{ verdict: 'PASS' | 'WARN' | 'FAIL', findings: [...] }`.
 */
export function runAutomatedPolicyScan({
  manifest,
  developer,
  officialAccount = null,
  bundleFiles = null,
  conflictingOfficialAccounts = [],
}) {
  const findings = [];
  const capabilities = Array.isArray(manifest.capabilities) ? manifest.capabilities : [];
  const declaredDomains = new Set(
    (manifest.network?.domains ?? []).map((d) => String(d).trim().toLowerCase()),
  );

  // 1. Privacy policy URL required when PII is collected or always recommended
  if (!manifest.privacy?.policy_url) {
    if (manifest.privacy?.collects_pii) {
      findings.push({
        severity: 'blocker',
        code: 'POLICY_MISSING_PRIVACY_URL',
        message: 'privacy.policy_url is mandatory when privacy.collects_pii is true',
      });
    } else {
      findings.push({
        severity: 'warning',
        code: 'POLICY_RECOMMEND_PRIVACY_URL',
        message: 'privacy.policy_url is recommended for all QuantStore listings',
      });
    }
  }

  // 2. Mandatory manifest declarations
  if (!manifest.declarations) {
    findings.push({
      severity: 'blocker',
      code: 'POLICY_MISSING_DECLARATIONS',
      message: 'manifest.declarations (no_background_location, no_ads_sdk, no_external_analytics) is required',
    });
  }

  // 3. Trust-level gates (DESIGN_STUDIO_STORE_OFFICIAL §1.4 & §2.5)
  const trustLevel = effectiveTrustLevel(developer?.trust_level, officialAccount);
  if ((TRUST_LEVEL_RANK[trustLevel] ?? 0) < TRUST_LEVEL_RANK.basic) {
    findings.push({
      severity: 'blocker',
      code: 'POLICY_PUBLISHER_TRUST_INSUFFICIENT',
      message: `Publisher trust_level "${trustLevel}" must be at least "basic" to publish`,
    });
  }

  if (capabilities.includes('payment.inapp') && (TRUST_LEVEL_RANK[trustLevel] ?? 0) < TRUST_LEVEL_RANK.business) {
    findings.push({
      severity: 'blocker',
      code: 'POLICY_PAYMENT_REQUIRES_BUSINESS_TRUST',
      message: 'payment.inapp capability requires verified "business" or "government" QuantTrust level',
    });
  }

  // 4. Trademark collision check against verified QuantOfficial accounts owned by another developer
  const normalizedName = String(manifest.display_name ?? '').trim().toLowerCase();
  const normalizedAppId = String(manifest.app_id ?? '').trim().toLowerCase();
  for (const official of conflictingOfficialAccounts) {
    if (official.lifecycle_state !== 'VERIFIED_OFFICIAL') continue;
    if (official.developer_id && official.developer_id === developer?.developer_id) continue;
    const officialName = String(official.display_name ?? '').trim().toLowerCase();
    const officialHandle = String(official.handle ?? '').trim().toLowerCase();
    if (
      (officialName && officialName === normalizedName) ||
      (officialHandle && officialHandle === normalizedAppId)
    ) {
      findings.push({
        severity: 'blocker',
        code: 'POLICY_TRADEMARK_COLLISION',
        message: `Listing collides with verified QuantOfficial account "${official.display_name}" (@${official.handle})`,
      });
    }
  }

  // 5. Static inspection of submitted bundle source files (when provided)
  if (bundleFiles && typeof bundleFiles === 'object') {
    for (const [filePath, rawContent] of Object.entries(bundleFiles)) {
      const content = typeof rawContent === 'string' ? rawContent : String(rawContent ?? '');

      for (const rule of SECRET_PATTERNS) {
        if (rule.pattern.test(content)) {
          findings.push({
            severity: 'blocker',
            code: rule.code,
            file: filePath,
            message: `${rule.label} detected in ${filePath}`,
          });
        }
      }

      for (const rule of BANNED_LICENSE_OR_SDK_PATTERNS) {
        if (rule.pattern.test(content)) {
          findings.push({
            severity: 'blocker',
            code: rule.code,
            file: filePath,
            message: `${rule.label} detected in ${filePath}`,
          });
        }
      }

      // Check hardcoded network egress URLs against declared manifest.network.domains
      URL_RE.lastIndex = 0;
      let match;
      while ((match = URL_RE.exec(content)) !== null) {
        const fullUrl = match[0];
        const host = match[1].toLowerCase();
        if (fullUrl.startsWith('http://')) {
          findings.push({
            severity: 'blocker',
            code: 'SCAN_INSECURE_HTTP_EGRESS',
            file: filePath,
            message: `Plaintext http:// egress "${fullUrl}" is forbidden in ${filePath}`,
          });
          continue;
        }
        if (!declaredDomains.has(host)) {
          findings.push({
            severity: 'blocker',
            code: 'SCAN_UNDECLARED_EGRESS_DOMAIN',
            file: filePath,
            message: `Egress host "${host}" in ${filePath} is not declared in manifest.network.domains`,
          });
        }
      }
    }
  }

  const hasBlocker = findings.some((f) => f.severity === 'blocker');
  const hasWarning = findings.some((f) => f.severity === 'warning');
  const verdict = hasBlocker ? 'FAIL' : hasWarning ? 'WARN' : 'PASS';

  return { verdict, findings };
}
