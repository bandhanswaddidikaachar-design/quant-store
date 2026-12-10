/**
 * QuantStore Mini-App Marketplace & QuantOfficial Portal Web UI (`apps/web/app.mjs`).
 *
 * Strictly zero external dependencies, zero inline styles, zero Unicode emojis,
 * and fail-closed live integration with `store-registry` HTTP APIs.
 */

const CATEGORIES = [
  { id: '', label: 'All Categories' },
  { id: 'lifestyle', label: 'Lifestyle' },
  { id: 'tools', label: 'Tools' },
  { id: 'productivity', label: 'Productivity' },
  { id: 'commerce', label: 'Commerce' },
  { id: 'travel', label: 'Travel' },
  { id: 'finance', label: 'Finance' },
  { id: 'education', label: 'Education' },
  { id: 'games', label: 'Games' },
  { id: 'utilities', label: 'Utilities' },
  { id: 'social', label: 'Social' },
];

const SENSITIVE_CAPABILITIES = new Set([
  'camera.capture',
  'location.city',
  'file.read',
  'album.pick',
  'payment.inapp',
]);

const ICON_SVG = {
  shieldCheck: '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2L20 5.5V11.5C20 16.8 16.5 20.8 12 22C7.5 20.8 4 16.8 4 11.5V5.5L12 2Z"/><path d="M8.5 12.2L10.8 14.5L15.8 9.5"/></svg>',
  badgeCheck: '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.85 8.62a4 4 0 0 1 4.78-4.77 4 4 0 0 1 6.74 0 4 4 0 0 1 4.78 4.78 4 4 0 0 1 0 6.74 4 4 0 0 1-4.77 4.78 4 4 0 0 1-6.75 0 4 4 0 0 1-4.78-4.77 4 4 0 0 1 0-6.76Z"/><path d="M9 12l2 2 4-4"/></svg>',
  alertTriangle: '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z"/><path d="M12 9v4M12 17h.01"/></svg>',
  ban: '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M4.93 4.93l14.14 14.14"/></svg>',
  externalLink: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 3h6v6M10 14L21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
  lock: '<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
  key: '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7.5" cy="15.5" r="4.5"/><path d="M21 2l-9.6 9.6M15.5 7.5l3 3"/></svg>',
  cpu: '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/></svg>',
  box: '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><path d="M3.27 6.96L12 12.01l8.73-5.05M12 22.08V12"/></svg>',
  copy: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
};

const state = {
  activeTab: 'discover',
  discover: {
    q: '',
    category: '',
    listingType: '',
    officialOnly: false,
    items: [],
    total: 0,
  },
  official: {
    q: '',
    accountType: '',
    lifecycleState: '',
    items: [],
  },
  ops: {
    stageFilter: '',
    crlLevel: '',
    submissions: [],
    crlEntries: [],
    jwks: [],
    audit: [],
  },
  palette: {
    open: false,
    query: '',
    index: 0,
    items: [],
    previousFocus: null,
  },
};

function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function initials(label) {
  const clean = String(label ?? '').trim();
  if (!clean) return 'QS';
  const parts = clean.split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return clean.slice(0, 2).toUpperCase();
}

function shortHash(hex, len = 12) {
  if (!hex) return '-';
  return String(hex).slice(0, len);
}

function formatDate(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

function showToast(message, { error = false } = {}) {
  const region = document.getElementById('toast-region');
  if (!region) return;
  const el = document.createElement('div');
  el.className = error ? 'toast is-error' : 'toast';
  el.textContent = message;
  region.appendChild(el);
  window.setTimeout(() => {
    el.remove();
  }, 4200);
}

async function apiRequest(path, { method = 'GET', body = null } = {}) {
  const opts = {
    method,
    headers: { Accept: 'application/json' },
  };
  if (body !== null) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.message || `HTTP ${res.status}`);
    err.code = data.error || 'HTTP_ERROR';
    err.status = res.status;
    throw err;
  }
  return data;
}

/* =========================================================================
 * Theme Management (Light / Dark)
 * ========================================================================= */

function initTheme() {
  let saved = null;
  try {
    saved = window.localStorage.getItem('quant-store-theme');
  } catch {
    saved = null;
  }
  const prefersDark =
    typeof window.matchMedia === 'function' && window.matchMedia('(prefers-color-scheme: dark)').matches;
  const initial = saved === 'dark' || saved === 'light' ? saved : prefersDark ? 'dark' : 'light';
  applyTheme(initial, false);

  const isMac = /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent || '');
  const hint = document.getElementById('cmdk-shortcut-hint');
  if (hint) {
    hint.textContent = isMac ? 'Cmd K' : 'Ctrl K';
  }
}

function applyTheme(theme, persist = true) {
  document.documentElement.setAttribute('data-theme', theme);
  if (persist) {
    try {
      window.localStorage.setItem('quant-store-theme', theme);
    } catch {
      // Ignore storage denial
    }
  }
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
  const next = current === 'dark' ? 'light' : 'dark';
  applyTheme(next, true);
  showToast(`Switched to ${next} mode`);
}

/* =========================================================================
 * Tab Routing
 * ========================================================================= */

function setActiveTab(tab) {
  if (!['discover', 'official', 'ops'].includes(tab)) return;
  state.activeTab = tab;

  for (const viewId of ['discover', 'official', 'ops']) {
    const section = document.getElementById(`view-${viewId}`);
    if (!section) continue;
    const active = viewId === tab;
    section.hidden = !active;
    section.classList.toggle('is-active', active);
  }

  document.querySelectorAll('[data-tab]').forEach((btn) => {
    const active = btn.getAttribute('data-tab') === tab;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', String(active));
  });

  if (tab === 'discover') {
    loadListings();
  } else if (tab === 'official') {
    loadOfficialAccounts();
  } else if (tab === 'ops') {
    loadOpsData();
  }
}

/* =========================================================================
 * Health & Telemetry Strip
 * ========================================================================= */

async function loadHealth() {
  const dot = document.getElementById('health-dot');
  const label = document.getElementById('health-label');
  const journal = document.getElementById('health-journal');

  try {
    const data = await apiRequest('/healthz');
    dot.classList.add('is-ok');
    dot.classList.remove('is-err');
    label.textContent = `${data.service || 'store-registry'} online`;
    journal.textContent = `SQLite ${String(data.journal_mode || 'wal').toUpperCase()}`;

    const stats = data.stats || {};
    document.getElementById('stat-published').textContent = String(stats.published ?? 0);
    document.getElementById('stat-official').textContent = String(stats.officialAccounts ?? 0);
    document.getElementById('stat-submissions').textContent = String(stats.submissions ?? 0);
    document.getElementById('stat-crl').textContent = String(stats.revocations ?? 0);
  } catch (err) {
    dot.classList.add('is-err');
    dot.classList.remove('is-ok');
    label.textContent = `Registry unreachable (${err.message})`;
  }
}

/* =========================================================================
 * TAB 1: QuantStore Discovery Gallery
 * ========================================================================= */

function renderCategoryRail() {
  const rail = document.getElementById('category-rail');
  if (!rail) return;
  rail.innerHTML = CATEGORIES.map((cat) => {
    const active = state.discover.category === cat.id;
    return `<button type="button" class="cat-chip${active ? ' is-active' : ''}" role="tab" aria-selected="${active}" data-category="${esc(cat.id)}">${esc(cat.label)}</button>`;
  }).join('');
}

async function loadListings() {
  const params = new URLSearchParams();
  if (state.discover.q.trim()) params.set('q', state.discover.q.trim());
  if (state.discover.category) params.set('category', state.discover.category);
  if (state.discover.listingType) params.set('listing_type', state.discover.listingType);
  if (state.discover.officialOnly) params.set('official_only', 'true');
  params.set('limit', '60');

  try {
    const data = await apiRequest(`/v1/store/listings?${params.toString()}`);
    state.discover.items = data.items || [];
    state.discover.total = data.total ?? state.discover.items.length;
    renderListings();
  } catch (err) {
    showToast(`Failed to load store listings: ${err.message}`, { error: true });
  }
}

function renderOfficialBadgePill(badge) {
  if (badge && badge.verified) {
    const tierLabel = String(badge.badge_tier || 'VERIFIED_OFFICIAL').replace(/_/g, ' ');
    return `<span class="badge badge-verified">${ICON_SVG.badgeCheck}<span>${esc(tierLabel)}</span></span>`;
  }
  const fallbackState = badge?.lifecycle_state || 'UNVERIFIED';
  return `<span class="badge badge-neutral"><span>${esc(fallbackState)}</span></span>`;
}

function renderListings() {
  const grid = document.getElementById('listings-grid');
  const countEl = document.getElementById('discover-count');
  if (!grid || !countEl) return;

  const items = state.discover.items;
  countEl.textContent = `${state.discover.total} verified ${state.discover.total === 1 ? 'listing' : 'listings'}`;

  if (items.length === 0) {
    grid.innerHTML = `
      <div class="empty-state">
        <span class="empty-icon">${ICON_SVG.box}</span>
        <h3>No matching verified listings</h3>
        <p>Only Ed25519-signed Mini-Apps and MCP Skills in <code>APPROVED_PUBLISHED</code> state (and clear of L1–L4 CRL revocations) appear in QuantStore discovery.</p>
      </div>
    `;
    return;
  }

  grid.innerHTML = items
    .map((item) => {
      const isMcp = item.listing_type === 'mcp_skill';
      const kid = item.bundle_signature?.kid || 'ed25519';
      const caps = Array.isArray(item.capabilities) ? item.capabilities : [];
      const officialBadge = item.publisher?.official_badge;

      const capBadges = caps
        .map((cap) => {
          const sensitive = SENSITIVE_CAPABILITIES.has(cap);
          return `<span class="perm-badge${sensitive ? ' is-sensitive' : ''}">${sensitive ? ICON_SVG.lock : ''}${esc(cap)}</span>`;
        })
        .join('');

      const mcpTierPill =
        isMcp && item.mcp_metadata?.ai_tier
          ? `<span class="badge badge-info">${ICON_SVG.cpu}<span>MCP · ${esc(item.mcp_metadata.ai_tier)}</span></span>`
          : `<span class="badge badge-indigo"><span>${isMcp ? 'MCP Skill' : 'Mini-App'}</span></span>`;

      return `
        <article class="app-card" data-app-id="${esc(item.app_id)}">
          <div class="app-card-head">
            <div class="app-icon-tile${isMcp ? ' is-mcp' : ''}" aria-hidden="true">${esc(initials(item.display_name))}</div>
            <div class="app-head-meta">
              <div class="app-title-row">
                <h3 class="app-title">${esc(item.display_name)}</h3>
                <span class="version-tag tabular-nums">v${esc(item.version)}</span>
              </div>
              <div class="app-sub-row">
                <span class="mono">${esc(item.app_id)}</span>
                <span aria-hidden="true">·</span>
                <span>${esc(item.category)}</span>
                <span aria-hidden="true">·</span>
                <span class="tabular-nums">${esc(item.age_rating || '12+')}</span>
              </div>
            </div>
          </div>

          <p class="app-tagline">${esc(item.tagline || 'Verified QuantMini package with declared sandbox permissions.')}</p>

          <div class="badge-row">
            <span class="badge badge-verified" title="Signed with Ed25519 key ${esc(kid)}">
              ${ICON_SVG.shieldCheck}
              <span>Ed25519 Signature Verified</span>
            </span>
            ${mcpTierPill}
          </div>

          <div class="perm-list" aria-label="Declared permissions">
            ${capBadges}
          </div>

          <div class="publisher-strip">
            <span class="publisher-name">${esc(item.publisher?.display_name || item.publisher?.developer_id || 'Publisher')}</span>
            ${renderOfficialBadgePill(officialBadge)}
          </div>

          <div class="card-footer">
            <button type="button" class="btn btn-secondary" data-action="inspect-listing" data-app-id="${esc(item.app_id)}">Inspect Manifest</button>
            <button type="button" class="btn btn-primary" data-action="launch-listing" data-app-id="${esc(item.app_id)}">
              ${ICON_SVG.externalLink}
              <span>Launch</span>
            </button>
          </div>
        </article>
      `;
    })
    .join('');
}

async function openListingDetail(appId) {
  const modal = document.getElementById('detail-modal');
  const titleEl = document.getElementById('detail-title');
  const bodyEl = document.getElementById('detail-body');
  if (!modal || !bodyEl) return;

  try {
    const item = await apiRequest(`/v1/store/listings/${encodeURIComponent(appId)}`);
    titleEl.textContent = `${item.display_name} · v${item.version}`;

    const permRows = (item.plain_permissions || [])
      .map((entry) => {
        const sensitive = SENSITIVE_CAPABILITIES.has(entry.capability);
        return `
          <li class="perm-explain-item${sensitive ? ' is-sensitive' : ''}">
            <div class="badge-row">
              <span class="mono">${esc(entry.capability)}</span>
              ${sensitive ? '<span class="badge badge-warning">Explicit Consent</span>' : '<span class="badge badge-neutral">Standard</span>'}
            </div>
            <span class="perm-explain-desc">${esc(entry.description)}</span>
          </li>
        `;
      })
      .join('');

    const mcpSection = item.mcp_metadata
      ? `
        <div class="detail-section">
          <span class="detail-section-title">MCP Skill Capabilities (Quanti AI)</span>
          <div class="kv-box">
            <div class="kv-row"><span class="kv-key">AI Tier</span><span class="kv-val">${esc(item.mcp_metadata.ai_tier)}</span></div>
            <div class="kv-row"><span class="kv-key">Tools</span><span class="kv-val mono">${esc((item.mcp_metadata.tools || []).join(', '))}</span></div>
            <div class="kv-row"><span class="kv-key">Scopes</span><span class="kv-val mono">${esc((item.mcp_metadata.scopes || []).join(', '))}</span></div>
            <div class="kv-row"><span class="kv-key">Sample Prompts</span><span class="kv-val">${esc((item.mcp_metadata.example_prompts || []).join(' / ') || '-')}</span></div>
          </div>
        </div>
      `
      : '';

    const privacy = item.privacy || {};
    bodyEl.innerHTML = `
      <div class="badge-row">
        <span class="badge badge-verified">${ICON_SVG.shieldCheck}<span>Ed25519 Signature Verified</span></span>
        ${renderOfficialBadgePill(item.publisher?.official_badge)}
        <span class="badge badge-neutral">${esc(item.category)} · ${esc(item.age_rating)}</span>
      </div>

      <p class="form-note">${esc(item.tagline || '')}</p>

      <div class="detail-section">
        <span class="detail-section-title">QuantChat Launch Deep-Link</span>
        <pre class="code-block">${esc(item.install_deep_link)}&#10;${esc(item.versioned_install_deep_link)}</pre>
      </div>

      <div class="detail-section">
        <span class="detail-section-title">Declared Capabilities (${(item.plain_permissions || []).length})</span>
        <ul class="perm-explain-list">${permRows}</ul>
      </div>

      ${mcpSection}

      <div class="detail-section">
        <span class="detail-section-title">Cryptographic Attestation &amp; Network Sandbox</span>
        <div class="kv-box tabular-nums">
          <div class="kv-row"><span class="kv-key">Signing Key (kid)</span><span class="kv-val mono">${esc(item.bundle_signature?.kid || '-')}</span></div>
          <div class="kv-row"><span class="kv-key">Bundle SHA-256</span><span class="kv-val mono">${esc(item.bundle_signature?.bundle_sha256 || '-')}</span></div>
          <div class="kv-row"><span class="kv-key">Manifest SHA-256</span><span class="kv-val mono">${esc(item.bundle_signature?.manifest_sha256 || '-')}</span></div>
          <div class="kv-row"><span class="kv-key">Allowed HTTPS Domains</span><span class="kv-val mono">${esc((item.domains || []).join(', ') || 'None')}</span></div>
          <div class="kv-row"><span class="kv-key">Collects PII / 3rd Party</span><span class="kv-val">${privacy.collects_pii ? 'Collects PII' : 'No PII'} · ${privacy.shares_with_third_parties ? 'Shares' : 'No 3rd-party sharing'}</span></div>
          <div class="kv-row"><span class="kv-key">Published</span><span class="kv-val">${esc(formatDate(item.published_at))}</span></div>
        </div>
      </div>

      <div class="detail-section">
        <span class="detail-section-title">Enforced Runtime CSP</span>
        <pre class="code-block">${esc(item.enforced_csp || '')}</pre>
      </div>

      <div class="modal-actions">
        <button type="button" class="btn btn-secondary" data-close-modal="detail-modal">Close</button>
        <button type="button" class="btn btn-primary" data-action="launch-from-detail" data-app-id="${esc(item.app_id)}">
          ${ICON_SVG.externalLink}
          <span>Launch quantchat://mini/${esc(item.app_id)}</span>
        </button>
      </div>
    `;

    openModal('detail-modal');
  } catch (err) {
    showToast(`Could not load listing detail: ${err.message}`, { error: true });
  }
}

async function openLaunchConsent(appId) {
  const modal = document.getElementById('consent-modal');
  const titleEl = document.getElementById('consent-title');
  const bodyEl = document.getElementById('consent-body');
  if (!modal || !bodyEl) return;

  try {
    const item = await apiRequest(`/v1/store/listings/${encodeURIComponent(appId)}`);
    titleEl.textContent = `Launch ${item.display_name} in QuantChat`;

    const permRows = (item.plain_permissions || [])
      .map((entry) => {
        const sensitive = SENSITIVE_CAPABILITIES.has(entry.capability);
        return `
          <li class="perm-explain-item${sensitive ? ' is-sensitive' : ''}">
            <span class="mono">${esc(entry.capability)}</span>
            <span class="perm-explain-desc">${esc(entry.description)}</span>
          </li>
        `;
      })
      .join('');

    bodyEl.innerHTML = `
      <div class="kv-box">
        <div class="kv-row"><span class="kv-key">Mini-App Package</span><span class="kv-val mono">${esc(item.app_id)}@${esc(item.version)}</span></div>
        <div class="kv-row"><span class="kv-key">Publisher</span><span class="kv-val">${esc(item.publisher?.display_name || item.publisher?.developer_id)}</span></div>
        <div class="kv-row"><span class="kv-key">QuantOfficial Status</span><span class="kv-val">${renderOfficialBadgePill(item.publisher?.official_badge)}</span></div>
        <div class="kv-row"><span class="kv-key">Ed25519 Key ID</span><span class="kv-val mono">${esc(item.bundle_signature?.kid || '-')}</span></div>
        <div class="kv-row"><span class="kv-key">HTTPS Egress</span><span class="kv-val mono">${esc((item.domains || []).join(', ') || 'None')}</span></div>
      </div>

      <div class="detail-section">
        <span class="detail-section-title">Requested Sandbox Permissions</span>
        <ul class="perm-explain-list">${permRows}</ul>
      </div>

      <div class="detail-section">
        <span class="detail-section-title">Deep-Link URI</span>
        <pre class="code-block" id="consent-deeplink-text">${esc(item.install_deep_link)}</pre>
      </div>

      <div class="consent-actions">
        <button type="button" class="btn btn-secondary" data-close-modal="consent-modal">Deny</button>
        <a class="btn btn-verified" href="${esc(item.install_deep_link)}" data-action="confirm-deeplink" data-deeplink="${esc(item.install_deep_link)}">
          ${ICON_SVG.externalLink}
          <span>Launch in QuantChat</span>
        </a>
      </div>
      <button type="button" class="btn btn-ghost btn-sm" data-action="copy-deeplink" data-deeplink="${esc(item.install_deep_link)}">
        ${ICON_SVG.copy}
        <span>Copy quantchat://mini/${esc(item.app_id)}</span>
      </button>
    `;

    openModal('consent-modal');
  } catch (err) {
    showToast(`Launch blocked: ${err.message}`, { error: true });
  }
}

/* =========================================================================
 * TAB 2: QuantOfficial Directory
 * ========================================================================= */

async function loadOfficialAccounts() {
  const params = new URLSearchParams();
  if (state.official.q.trim()) params.set('q', state.official.q.trim());
  if (state.official.accountType) params.set('account_type', state.official.accountType);
  if (state.official.lifecycleState) params.set('lifecycle_state', state.official.lifecycleState);

  try {
    const data = await apiRequest(`/v1/official/accounts?${params.toString()}`);
    state.official.items = data.items || [];
    renderOfficialAccounts();
  } catch (err) {
    showToast(`Failed to load QuantOfficial directory: ${err.message}`, { error: true });
  }
}

function renderOfficialAccounts() {
  const grid = document.getElementById('official-grid');
  const countEl = document.getElementById('official-count');
  if (!grid || !countEl) return;

  const items = state.official.items;
  countEl.textContent = `${items.length} official ${items.length === 1 ? 'account' : 'accounts'}`;

  if (items.length === 0) {
    grid.innerHTML = `
      <div class="empty-state">
        <span class="empty-icon">${ICON_SVG.badgeCheck}</span>
        <h3>No QuantOfficial accounts found</h3>
        <p>Apply for a Business, Creator, Media, or Government Official Account. Verification is gated fail-closed by QuantTrust KYC status.</p>
      </div>
    `;
    return;
  }

  grid.innerHTML = items
    .map((acc) => {
      const verified = acc.verified === true;
      const stateBadgeClass = verified
        ? 'badge-verified'
        : acc.lifecycle_state === 'SUSPENDED' || acc.lifecycle_state === 'EXPIRED'
          ? 'badge-danger'
          : 'badge-warning';

      const entChips =
        Array.isArray(acc.entitlements) && acc.entitlements.length > 0
          ? acc.entitlements.map((e) => `<span class="perm-badge">${esc(e)}</span>`).join('')
          : '<span class="badge badge-neutral">Zero entitlements (fail-closed)</span>';

      const targetTrustTier = acc.account_type === 'government' ? 'government' : acc.account_type === 'business' ? 'business' : 'basic';

      return `
        <article class="official-card" data-official-id="${esc(acc.account_id)}">
          <div class="official-card-top">
            <div class="official-identity">
              <div class="official-avatar${verified ? '' : ' is-unverified'}" aria-hidden="true">${esc(initials(acc.display_name))}</div>
              <div>
                <h3 class="app-title">${esc(acc.display_name)}</h3>
                <div class="official-handle">@${esc(acc.handle)} · ${esc(acc.account_type)} · ${esc(acc.category)}</div>
              </div>
            </div>
            <span class="badge ${stateBadgeClass}">
              ${verified ? ICON_SVG.badgeCheck : ICON_SVG.alertTriangle}
              <span>${esc(verified ? acc.badge_tier.replace(/_/g, ' ') : acc.lifecycle_state)}</span>
            </span>
          </div>

          <p class="app-tagline">${esc(acc.description || 'Registered QuantOfficial entity backed by QuantTrust KYC.')}</p>

          <div class="official-meta-grid tabular-nums">
            <div>
              <span class="meta-cell-label">QuantTrust KYC</span>
              <span class="meta-cell-value mono">${esc(acc.quant_trust_status || 'none')}</span>
            </div>
            <div>
              <span class="meta-cell-label">Verified At</span>
              <span class="meta-cell-value">${esc(formatDate(acc.verified_at))}</span>
            </div>
            <div>
              <span class="meta-cell-label">Badge Expiry</span>
              <span class="meta-cell-value">${esc(formatDate(acc.expires_at))}</span>
            </div>
          </div>

          <div class="detail-section">
            <span class="detail-section-title">Scoped Messaging &amp; Payment Entitlements</span>
            <div class="perm-list">${entChips}</div>
          </div>

          <div class="official-actions">
            ${
              !verified
                ? `<button type="button" class="btn btn-verified btn-sm" data-action="sync-trust" data-account-id="${esc(acc.account_id)}" data-trust-tier="${esc(targetTrustTier)}">Sync QuantTrust KYC (${esc(targetTrustTier)})</button>`
                : `<button type="button" class="btn btn-danger btn-sm" data-action="suspend-official" data-account-id="${esc(acc.account_id)}">Suspend Account</button>`
            }
            <button type="button" class="btn btn-secondary btn-sm" data-action="check-entitlement" data-account-id="${esc(acc.account_id)}">Check DM Entitlement</button>
          </div>
        </article>
      `;
    })
    .join('');
}

/* =========================================================================
 * TAB 3: Review & Trust Ops (Pipeline + L1-L4 CRL + JWKS + Audit)
 * ========================================================================= */

async function loadOpsData() {
  try {
    const crlQuery = state.ops.crlLevel ? `?level=${encodeURIComponent(state.ops.crlLevel)}` : '';
    const [subsData, crlData, jwksData, auditData] = await Promise.all([
      apiRequest('/v1/submissions'),
      apiRequest(`/v1/crl${crlQuery}`),
      apiRequest('/v1/jwks?include_revoked=true'),
      apiRequest('/v1/audit?limit=30'),
    ]);

    state.ops.submissions = subsData.items || [];
    state.ops.crlEntries = crlData.entries || [];
    state.ops.jwks = jwksData.keys || [];
    state.ops.audit = auditData.events || [];

    renderPipeline();
    renderCrl();
    renderJwks();
    renderAudit();
  } catch (err) {
    showToast(`Failed to load Trust Ops data: ${err.message}`, { error: true });
  }
}

function renderPipeline() {
  const counts = {
    SUBMITTED: 0,
    AUTOMATED_SCAN: 0,
    IN_REVIEW: 0,
    APPROVED_PUBLISHED: 0,
    REJECTED: 0,
  };

  for (const sub of state.ops.submissions) {
    if (sub.state in counts) counts[sub.state] += 1;
  }

  for (const [stage, count] of Object.entries(counts)) {
    const el = document.getElementById(`stage-count-${stage}`);
    if (el) el.textContent = String(count);
  }

  document.querySelectorAll('.stage-node').forEach((node) => {
    node.classList.toggle('is-selected', node.getAttribute('data-stage') === state.ops.stageFilter);
  });

  const listEl = document.getElementById('submissions-list');
  if (!listEl) return;

  const filtered = state.ops.stageFilter
    ? state.ops.submissions.filter((s) => s.state === state.ops.stageFilter)
    : state.ops.submissions;

  if (filtered.length === 0) {
    listEl.innerHTML = `
      <div class="empty-state">
        <span class="empty-icon">${ICON_SVG.shieldCheck}</span>
        <h3>No submissions in ${esc(state.ops.stageFilter || 'pipeline')}</h3>
        <p>Submit signed Mini-App or MCP Skill packages via <code>POST /v1/submissions</code> to track them through automated policy scanning and human review.</p>
      </div>
    `;
    return;
  }

  listEl.innerHTML = filtered
    .map((sub) => {
      const stateClass =
        sub.state === 'APPROVED_PUBLISHED'
          ? 'badge-verified'
          : sub.state === 'REJECTED'
            ? 'badge-danger'
            : sub.state === 'IN_REVIEW'
              ? 'badge-indigo'
              : 'badge-warning';

      const verdictClass =
        sub.scan_verdict === 'PASS'
          ? 'badge-verified'
          : sub.scan_verdict === 'FAIL'
            ? 'badge-danger'
            : sub.scan_verdict === 'WARN'
              ? 'badge-warning'
              : 'badge-neutral';

      const findingsHtml =
        Array.isArray(sub.scan_findings) && sub.scan_findings.length > 0
          ? `<div class="sub-findings">${sub.scan_findings
              .map(
                (f) =>
                  `<div class="finding-item"><span class="badge ${f.severity === 'blocker' ? 'badge-danger' : 'badge-warning'}">${esc(f.severity || 'info')}</span><span class="mono">${esc(f.code)}</span><span>${esc(f.message)}</span></div>`,
              )
              .join('')}</div>`
          : '';

      let actionsHtml = '';
      if (sub.state === 'SUBMITTED') {
        actionsHtml = `<button type="button" class="btn btn-primary btn-sm" data-action="run-scan" data-sub-id="${esc(sub.submission_id)}">Run Automated Scan</button>`;
      } else if (sub.state === 'AUTOMATED_SCAN') {
        actionsHtml = `<button type="button" class="btn btn-primary btn-sm" data-action="enqueue-review" data-sub-id="${esc(sub.submission_id)}">Enqueue for Review</button>`;
      } else if (sub.state === 'IN_REVIEW') {
        actionsHtml = `
          <button type="button" class="btn btn-verified btn-sm" data-action="open-review" data-decision="APPROVE" data-sub-id="${esc(sub.submission_id)}" data-app-id="${esc(sub.app_id)}">Approve &amp; Publish</button>
          <button type="button" class="btn btn-danger btn-sm" data-action="open-review" data-decision="REJECT" data-sub-id="${esc(sub.submission_id)}" data-app-id="${esc(sub.app_id)}">Reject</button>
        `;
      } else if (sub.state === 'APPROVED_PUBLISHED') {
        actionsHtml = `<button type="button" class="btn btn-secondary btn-sm" data-action="launch-listing" data-app-id="${esc(sub.app_id)}">${ICON_SVG.externalLink}<span>Launch</span></button>`;
      }

      return `
        <article class="sub-row">
          <div class="sub-row-head">
            <div>
              <div class="app-title-row">
                <strong>${esc(sub.display_name)}</strong>
                <span class="version-tag tabular-nums">v${esc(sub.version)}</span>
                <span class="mono-pill">${esc(sub.app_id)}</span>
              </div>
              <div class="sub-row-meta tabular-nums">
                <span>Build: <code class="mono">${esc(sub.build_id)}</code></span>
                <span>Key: <code class="mono">${esc(sub.kid)}</code></span>
                <span>Type: ${esc(sub.listing_type)}</span>
                <span>Updated: ${esc(formatDate(sub.updated_at))}</span>
              </div>
            </div>
            <div class="badge-row">
              <span class="badge ${stateClass}">${esc(sub.state)}</span>
              ${sub.scan_verdict ? `<span class="badge ${verdictClass}">Scan: ${esc(sub.scan_verdict)}</span>` : ''}
            </div>
          </div>

          ${sub.review_notes ? `<div class="form-note"><strong>Reviewer (${esc(sub.reviewer_id || 'pipeline')}):</strong> ${esc(sub.review_notes)}</div>` : ''}
          ${findingsHtml}

          <div class="sub-actions">
            ${actionsHtml}
          </div>
        </article>
      `;
    })
    .join('');
}

function renderCrl() {
  const listEl = document.getElementById('crl-list');
  if (!listEl) return;

  document.querySelectorAll('[data-crl-level]').forEach((btn) => {
    btn.classList.toggle('is-active', btn.getAttribute('data-crl-level') === state.ops.crlLevel);
  });

  const entries = state.ops.crlEntries;
  if (entries.length === 0) {
    listEl.innerHTML = `
      <div class="empty-state">
        <span class="empty-icon">${ICON_SVG.shieldCheck}</span>
        <h3>No active CRL revocations${state.ops.crlLevel ? ` at ${esc(state.ops.crlLevel)}` : ''}</h3>
        <p>All published Mini-Apps and pinned Ed25519 signing keys are currently clear of L1–L4 revocation blocks.</p>
      </div>
    `;
    return;
  }

  listEl.innerHTML = entries
    .map((entry) => {
      const levelLower = String(entry.level || 'L1_UNLIST').slice(0, 2).toLowerCase();
      const dualControl = entry.level === 'L3_KILL' || entry.level === 'L4_PURGE';
      const operators = Array.isArray(entry.operators) ? entry.operators : [];
      return `
        <article class="crl-row">
          <div class="crl-row-head">
            <div class="badge-row">
              <span class="mono-pill tabular-nums">seq #${esc(entry.seq)}</span>
              <span class="badge badge-${esc(levelLower)}">${dualControl ? ICON_SVG.ban : ICON_SVG.alertTriangle}<span>${esc(entry.level)}</span></span>
              <span class="mono-pill">${esc(entry.targetType)}: ${esc(entry.targetId)}</span>
              ${entry.version ? `<span class="version-tag tabular-nums">ver: ${esc(entry.version)}</span>` : ''}
            </div>
            <span class="mono-pill tabular-nums">${esc(formatDate(entry.created_at))}</span>
          </div>
          <div class="form-note">${esc(entry.reason)}</div>
          <div class="sub-row-meta">
            <span>Operators: <code class="mono">${esc(operators.join(', ') || 'system')}</code></span>
            ${dualControl ? '<span class="badge badge-danger">Dual-Control Verified</span>' : ''}
            ${entry.evidenceRef ? `<span>Evidence: <code class="mono">${esc(entry.evidenceRef)}</code></span>` : ''}
          </div>
        </article>
      `;
    })
    .join('');
}

function renderJwks() {
  const listEl = document.getElementById('jwks-list');
  const countEl = document.getElementById('jwks-count');
  if (!listEl || !countEl) return;

  countEl.textContent = `${state.ops.jwks.length} ${state.ops.jwks.length === 1 ? 'key' : 'keys'}`;
  if (state.ops.jwks.length === 0) {
    listEl.innerHTML = '<p class="form-note">No developer Ed25519 signing keys registered yet.</p>';
    return;
  }

  listEl.innerHTML = state.ops.jwks
    .map((key) => {
      const active = key.status === 'active';
      return `
        <div class="compact-item">
          <div class="compact-item-top">
            <span class="mono">${ICON_SVG.key} ${esc(key.kid)}</span>
            <span class="badge ${active ? 'badge-verified' : 'badge-danger'}">${esc(key.status)}</span>
          </div>
          <div class="sub-row-meta tabular-nums">
            <span>Dev: <code class="mono">${esc(key.developer_id)}</code></span>
            <span>Alg: ${esc(key.alg)} (${esc(key.crv)})</span>
            <span>x: <code class="mono">${esc(shortHash(key.x, 16))}...</code></span>
          </div>
        </div>
      `;
    })
    .join('');
}

function renderAudit() {
  const listEl = document.getElementById('audit-list');
  const countEl = document.getElementById('audit-count');
  if (!listEl || !countEl) return;

  countEl.textContent = `${state.ops.audit.length} events`;
  if (state.ops.audit.length === 0) {
    listEl.innerHTML = '<p class="form-note">No governance audit events recorded yet.</p>';
    return;
  }

  listEl.innerHTML = state.ops.audit
    .slice(0, 12)
    .map(
      (ev) => `
        <div class="compact-item">
          <div class="compact-item-top">
            <span class="mono">${esc(ev.event_type)}</span>
            <span class="mono-pill tabular-nums">#${esc(ev.seq)}</span>
          </div>
          <div class="sub-row-meta tabular-nums">
            <span>Actor: <code class="mono">${esc(ev.actor_id)}</code></span>
            <span>Subject: <code class="mono">${esc(ev.subject_type)}:${esc(shortHash(ev.subject_id, 18))}</code></span>
            <span>${esc(formatDate(ev.created_at))}</span>
          </div>
        </div>
      `,
    )
    .join('');
}

/* =========================================================================
 * Modals & Cmd+K Command Palette
 * ========================================================================= */

function openModal(id) {
  const modal = document.getElementById(id);
  if (!modal) return;
  modal.hidden = false;
  const focusTarget = modal.querySelector('input:not([type="hidden"]), select, textarea, button');
  if (focusTarget) focusTarget.focus();
}

function closeModal(id) {
  const modal = document.getElementById(id);
  if (!modal) return;
  modal.hidden = true;
}

function closeAllModals() {
  for (const id of [
    'cmdk-modal',
    'detail-modal',
    'consent-modal',
    'official-apply-modal',
    'revoke-modal',
    'review-modal',
  ]) {
    closeModal(id);
  }
  if (state.palette.open) {
    state.palette.open = false;
    if (state.palette.previousFocus && typeof state.palette.previousFocus.focus === 'function') {
      state.palette.previousFocus.focus();
    }
    state.palette.previousFocus = null;
  }
}

function buildPaletteItems(query) {
  const q = String(query ?? '').trim().toLowerCase();
  const baseCommands = [
    { type: 'nav', title: 'Go to QuantStore Discovery', sub: 'Browse verified Mini-Apps and MCP Skills', badge: 'Tab', run: () => setActiveTab('discover') },
    { type: 'nav', title: 'Go to QuantOfficial Directory', sub: 'Inspect QuantTrust KYC verified accounts', badge: 'Tab', run: () => setActiveTab('official') },
    { type: 'nav', title: 'Go to Review & Trust Ops', sub: 'Submission pipeline and L1-L4 CRL viewer', badge: 'Tab', run: () => setActiveTab('ops') },
    { type: 'cmd', title: 'Toggle Light / Dark Theme', sub: 'Switch QuantUI canvas polarity', badge: 'Theme', run: () => toggleTheme() },
    { type: 'cmd', title: 'Apply for QuantOfficial Account', sub: 'Submit new business or creator KYC application', badge: 'Action', run: () => { setActiveTab('official'); openModal('official-apply-modal'); } },
    { type: 'cmd', title: 'Issue L1–L4 CRL Revocation', sub: 'Emergency kill-switch or key revocation', badge: 'Trust Ops', run: () => { setActiveTab('ops'); openModal('revoke-modal'); } },
  ];

  const listingEntries = state.discover.items.map((item) => ({
    type: 'listing',
    title: `${item.display_name} (v${item.version})`,
    sub: `${item.app_id} · ${item.category} · ${item.install_deep_link}`,
    badge: item.listing_type === 'mcp_skill' ? 'MCP Skill' : 'Mini-App',
    run: () => openListingDetail(item.app_id),
  }));

  const officialEntries = state.official.items.map((acc) => ({
    type: 'official',
    title: `${acc.display_name} (@${acc.handle})`,
    sub: `${acc.account_type} · ${acc.badge_tier} · QuantTrust: ${acc.quant_trust_status}`,
    badge: acc.verified ? 'Verified' : acc.lifecycle_state,
    run: () => {
      setActiveTab('official');
      const searchEl = document.getElementById('official-search');
      if (searchEl) {
        searchEl.value = acc.handle;
        state.official.q = acc.handle;
        loadOfficialAccounts();
      }
    },
  }));

  const all = [...listingEntries, ...officialEntries, ...baseCommands];
  if (!q) return all.slice(0, 12);
  return all
    .filter((entry) => `${entry.title} ${entry.sub} ${entry.badge}`.toLowerCase().includes(q))
    .slice(0, 14);
}

function renderPalette() {
  const listEl = document.getElementById('cmdk-results');
  if (!listEl) return;

  state.palette.items = buildPaletteItems(state.palette.query);
  if (state.palette.index >= state.palette.items.length) {
    state.palette.index = 0;
  }

  if (state.palette.items.length === 0) {
    listEl.innerHTML = '<div class="palette-item"><span class="palette-item-sub">No matching commands, apps, or official accounts.</span></div>';
    return;
  }

  listEl.innerHTML = state.palette.items
    .map(
      (item, idx) => `
        <button type="button" class="palette-item${idx === state.palette.index ? ' is-highlighted' : ''}" role="option" aria-selected="${idx === state.palette.index}" data-palette-idx="${idx}">
          <span class="palette-item-main">
            <span class="palette-item-title">${esc(item.title)}</span>
            <span class="palette-item-sub">${esc(item.sub)}</span>
          </span>
          <span class="badge badge-neutral">${esc(item.badge)}</span>
        </button>
      `,
    )
    .join('');
}

function openPalette() {
  state.palette.previousFocus = document.activeElement;
  state.palette.open = true;
  state.palette.query = '';
  state.palette.index = 0;

  const input = document.getElementById('cmdk-input');
  if (input) input.value = '';
  renderPalette();
  openModal('cmdk-modal');
  if (input) input.focus();
}

function executePaletteItem(index) {
  const item = state.palette.items[index];
  if (!item) return;
  closeAllModals();
  item.run();
}

/* =========================================================================
 * Event Wiring
 * ========================================================================= */

async function refreshAll() {
  await Promise.all([loadHealth(), loadListings(), loadOfficialAccounts(), loadOpsData()]);
}

function wireEvents() {
  // Primary & Mobile Tab Navigation
  document.querySelectorAll('[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => setActiveTab(btn.getAttribute('data-tab')));
  });

  document.querySelector('.brand-link')?.addEventListener('click', (e) => {
    e.preventDefault();
    setActiveTab('discover');
  });

  // Topbar actions
  document.getElementById('theme-toggle-btn')?.addEventListener('click', toggleTheme);
  document.getElementById('cmdk-trigger')?.addEventListener('click', openPalette);
  document.getElementById('refresh-all-btn')?.addEventListener('click', async () => {
    await refreshAll();
    showToast('Live registry state refreshed');
  });

  // Global keyboard shortcuts (Cmd/Ctrl+K & Escape)
  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (state.palette.open) {
        closeAllModals();
      } else {
        openPalette();
      }
      return;
    }

    if (e.key === 'Escape') {
      closeAllModals();
      return;
    }

    if (state.palette.open) {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (state.palette.items.length > 0) {
          state.palette.index = (state.palette.index + 1) % state.palette.items.length;
          renderPalette();
        }
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (state.palette.items.length > 0) {
          state.palette.index = (state.palette.index - 1 + state.palette.items.length) % state.palette.items.length;
          renderPalette();
        }
      } else if (e.key === 'Enter') {
        e.preventDefault();
        executePaletteItem(state.palette.index);
      }
    }
  });

  // Command palette input & clicks
  document.getElementById('cmdk-input')?.addEventListener('input', (e) => {
    state.palette.query = e.target.value;
    state.palette.index = 0;
    renderPalette();
  });

  document.getElementById('cmdk-results')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-palette-idx]');
    if (!btn) return;
    executePaletteItem(Number(btn.getAttribute('data-palette-idx')));
  });

  // Modal backdrop & close buttons
  document.querySelectorAll('.modal-backdrop').forEach((backdrop) => {
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) closeAllModals();
    });
  });

  document.addEventListener('click', (e) => {
    const closeBtn = e.target.closest('[data-close-modal]');
    if (closeBtn) {
      closeModal(closeBtn.getAttribute('data-close-modal'));
      if (closeBtn.getAttribute('data-close-modal') === 'cmdk-modal') {
        state.palette.open = false;
      }
    }
  });

  // Discovery search & filters
  let discoverDebounce = null;
  const discoverInput = document.getElementById('discover-search');
  const clearBtn = document.getElementById('discover-search-clear');

  discoverInput?.addEventListener('input', (e) => {
    state.discover.q = e.target.value;
    if (clearBtn) clearBtn.hidden = !state.discover.q;
    window.clearTimeout(discoverDebounce);
    discoverDebounce = window.setTimeout(loadListings, 140);
  });

  clearBtn?.addEventListener('click', () => {
    state.discover.q = '';
    if (discoverInput) discoverInput.value = '';
    clearBtn.hidden = true;
    loadListings();
  });

  document.querySelectorAll('[data-listing-type]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.discover.listingType = btn.getAttribute('data-listing-type') || '';
      document.querySelectorAll('[data-listing-type]').forEach((b) => b.classList.toggle('is-active', b === btn));
      loadListings();
    });
  });

  document.getElementById('filter-official-only')?.addEventListener('change', (e) => {
    state.discover.officialOnly = Boolean(e.target.checked);
    loadListings();
  });

  document.getElementById('category-rail')?.addEventListener('click', (e) => {
    const chip = e.target.closest('[data-category]');
    if (!chip) return;
    state.discover.category = chip.getAttribute('data-category') || '';
    renderCategoryRail();
    loadListings();
  });

  // Discovery card & detail / consent actions
  document.addEventListener('click', async (e) => {
    const actionBtn = e.target.closest('[data-action]');
    if (!actionBtn) return;
    const action = actionBtn.getAttribute('data-action');

    if (action === 'inspect-listing') {
      await openListingDetail(actionBtn.getAttribute('data-app-id'));
    } else if (action === 'launch-listing') {
      await openLaunchConsent(actionBtn.getAttribute('data-app-id'));
    } else if (action === 'launch-from-detail') {
      closeModal('detail-modal');
      await openLaunchConsent(actionBtn.getAttribute('data-app-id'));
    } else if (action === 'copy-deeplink') {
      const uri = actionBtn.getAttribute('data-deeplink') || '';
      try {
        await navigator.clipboard.writeText(uri);
        showToast(`Copied ${uri}`);
      } catch {
        showToast(`Deep-link URI: ${uri}`);
      }
    } else if (action === 'confirm-deeplink') {
      const uri = actionBtn.getAttribute('data-deeplink') || '';
      showToast(`Launching ${uri} in QuantChat`);
    } else if (action === 'sync-trust') {
      const accountId = actionBtn.getAttribute('data-account-id');
      const tier = actionBtn.getAttribute('data-trust-tier') || 'business';
      try {
        await apiRequest(`/v1/official/accounts/${encodeURIComponent(accountId)}/trust-sync`, {
          method: 'POST',
          body: {
            quant_trust_status: tier,
            trust_score: 0.94,
            kyc_reference: `qt-kyc-${Date.now()}`,
            verified_by: 'quant-trust/portal-console',
          },
        });
        showToast(`QuantTrust KYC synced (${tier}) for ${accountId}`);
        await refreshAll();
      } catch (err) {
        showToast(`QuantTrust sync failed: ${err.message}`, { error: true });
      }
    } else if (action === 'suspend-official') {
      const accountId = actionBtn.getAttribute('data-account-id');
      try {
        await apiRequest(`/v1/official/accounts/${encodeURIComponent(accountId)}/suspend`, {
          method: 'POST',
          body: {
            reason: 'Suspended via QuantOfficial Trust Ops console pending re-verification',
            operator_id: 'op-trust-console',
          },
        });
        showToast(`Account ${accountId} suspended and entitlements revoked`);
        await refreshAll();
      } catch (err) {
        showToast(`Suspend failed: ${err.message}`, { error: true });
      }
    } else if (action === 'check-entitlement') {
      const accountId = actionBtn.getAttribute('data-account-id');
      try {
        const res = await fetch(`/v1/official/accounts/${encodeURIComponent(accountId)}/entitlements/check`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ entitlement: 'official.dm.customer_service' }),
        });
        const data = await res.json();
        showToast(
          data.allowed
            ? `ALLOWED: ${accountId} holds official.dm.customer_service (${data.badge_tier})`
            : `DENIED (fail-closed): ${data.reason}`,
          { error: !data.allowed },
        );
      } catch (err) {
        showToast(`Entitlement check error: ${err.message}`, { error: true });
      }
    } else if (action === 'run-scan') {
      const subId = actionBtn.getAttribute('data-sub-id');
      try {
        const res = await apiRequest(`/v1/submissions/${encodeURIComponent(subId)}/scan`, {
          method: 'POST',
          body: {},
        });
        showToast(`Automated scan complete: ${res.scan_verdict}`);
        await refreshAll();
      } catch (err) {
        showToast(`Scan failed: ${err.message}`, { error: true });
      }
    } else if (action === 'enqueue-review') {
      const subId = actionBtn.getAttribute('data-sub-id');
      try {
        const res = await apiRequest(`/v1/submissions/${encodeURIComponent(subId)}/enqueue-review`, {
          method: 'POST',
          body: { actor_id: 'ops-console' },
        });
        showToast(`Transitioned to ${res.state}`);
        await refreshAll();
      } catch (err) {
        showToast(`Enqueue failed: ${err.message}`, { error: true });
      }
    } else if (action === 'open-review') {
      const subId = actionBtn.getAttribute('data-sub-id');
      const decision = actionBtn.getAttribute('data-decision');
      const appId = actionBtn.getAttribute('data-app-id');
      document.getElementById('review-submission-id').value = subId;
      document.getElementById('review-decision-value').value = decision;
      document.getElementById('review-title').textContent =
        decision === 'APPROVE' ? `Approve & Publish ${appId}` : `Reject ${appId}`;
      document.getElementById('review-summary-note').textContent =
        decision === 'APPROVE'
          ? 'Hard non-overridable policy gates (scan verdict, QuantTrust business tier for payment.inapp, CRL check) are verified fail-closed before publishing.'
          : 'Rejecting moves the submission to terminal REJECTED state and records your rationale in the append-only audit log.';
      const submitBtn = document.getElementById('review-submit-btn');
      submitBtn.className = decision === 'APPROVE' ? 'btn btn-verified' : 'btn btn-danger';
      submitBtn.textContent = decision === 'APPROVE' ? 'Approve & Publish' : 'Confirm Reject';
      document.getElementById('review-error').hidden = true;
      openModal('review-modal');
    }
  });

  // Official Directory Filters & Application Modal
  let officialDebounce = null;
  document.getElementById('official-search')?.addEventListener('input', (e) => {
    state.official.q = e.target.value;
    window.clearTimeout(officialDebounce);
    officialDebounce = window.setTimeout(loadOfficialAccounts, 140);
  });

  document.getElementById('official-type-filter')?.addEventListener('change', (e) => {
    state.official.accountType = e.target.value;
    loadOfficialAccounts();
  });

  document.getElementById('official-state-filter')?.addEventListener('change', (e) => {
    state.official.lifecycleState = e.target.value;
    loadOfficialAccounts();
  });

  document.getElementById('open-official-apply-btn')?.addEventListener('click', () => {
    document.getElementById('official-apply-error').hidden = true;
    openModal('official-apply-modal');
  });

  document.getElementById('official-apply-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    const errEl = document.getElementById('official-apply-error');
    errEl.hidden = true;

    const fd = new FormData(form);
    try {
      const created = await apiRequest('/v1/official/accounts', {
        method: 'POST',
        body: {
          display_name: fd.get('display_name'),
          handle: fd.get('handle'),
          org_id: fd.get('org_id'),
          account_type: fd.get('account_type'),
          category: fd.get('category'),
          description: fd.get('description'),
          kyc_reference: fd.get('kyc_reference') || null,
        },
      });
      form.reset();
      closeModal('official-apply-modal');
      showToast(`Created @${created.handle} in PENDING_KYC`);
      await refreshAll();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.hidden = false;
    }
  });

  // Ops Pipeline Filters
  document.getElementById('pipeline-stepper')?.addEventListener('click', (e) => {
    const node = e.target.closest('[data-stage]');
    if (!node) return;
    const stage = node.getAttribute('data-stage');
    state.ops.stageFilter = state.ops.stageFilter === stage ? '' : stage;
    renderPipeline();
  });

  document.getElementById('pipeline-reset-filter-btn')?.addEventListener('click', () => {
    state.ops.stageFilter = '';
    renderPipeline();
  });

  // CRL Filters & Revocation Modal
  document.getElementById('crl-filter-pills')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-crl-level]');
    if (!btn) return;
    state.ops.crlLevel = btn.getAttribute('data-crl-level') || '';
    loadOpsData();
  });

  document.getElementById('open-revoke-modal-btn')?.addEventListener('click', () => {
    document.getElementById('revoke-error').hidden = true;
    openModal('revoke-modal');
  });

  document.getElementById('revoke-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    const errEl = document.getElementById('revoke-error');
    errEl.hidden = true;

    const fd = new FormData(form);
    const operators = [fd.get('operator_1'), fd.get('operator_2')]
      .map((v) => String(v || '').trim())
      .filter(Boolean);

    try {
      const entry = await apiRequest('/v1/revocations', {
        method: 'POST',
        body: {
          target_type: fd.get('target_type'),
          target_id: fd.get('target_id'),
          version: fd.get('version') || '*',
          level: fd.get('level'),
          reason: fd.get('reason'),
          evidence_ref: fd.get('evidence_ref') || null,
          operators,
        },
      });
      form.reset();
      closeModal('revoke-modal');
      showToast(`Emitted ${entry.level} revocation for ${entry.targetId} (seq #${entry.seq})`);
      await refreshAll();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.hidden = false;
    }
  });

  // Human Review Submit
  document.getElementById('review-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    const errEl = document.getElementById('review-error');
    errEl.hidden = true;

    const fd = new FormData(form);
    const subId = fd.get('submission_id');
    try {
      const decided = await apiRequest(`/v1/submissions/${encodeURIComponent(subId)}/review`, {
        method: 'POST',
        body: {
          decision: fd.get('decision'),
          reviewer_id: fd.get('reviewer_id'),
          notes: fd.get('notes'),
        },
      });
      closeModal('review-modal');
      showToast(`Submission ${decided.app_id} transitioned to ${decided.state}`);
      await refreshAll();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.hidden = false;
    }
  });
}

async function bootstrap() {
  initTheme();
  renderCategoryRail();
  wireEvents();
  await refreshAll();
}

bootstrap();
