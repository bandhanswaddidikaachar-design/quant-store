# QuantStore (`quant-store`)

Standalone repository for the **QuantStore Mini-App & MCP Skills Catalogue**, **Ed25519 Bundle Verification & Review Queue**, **L1–L4 Revocation Kill-Switch CRL Feed**, and **QuantOfficial Verified Accounts Registry** (Ticket `QSS-01`, ADR-031).

## Architecture & Boundaries

- **Repo Boundary (ADR-031):** Standalone repository strictly outside `quant-platform`. Communicates exclusively over HTTP/JSON, OIDC bearer tokens, and NATS events (`quant.store.*`).
- **QuantChat (`QuantMiniBroker`) 100% Schema Compatibility:**
  - `manifest.json` v1 strict validation (`additionalProperties: false`, closed capability vocabulary, blocked v1 capabilities, HTTPS-only domain allowlist, CSP builder, SemVer monotonicity, age-rating matrix).
  - Detached/compact Ed25519 JWS (`alg: "EdDSA"`, `typ: "application/quantmini+jws"`) over canonical `{app_id, version, manifest_sha256, build_tree_sha256, bundle_sha256}` against pinned JWKS (`GET /v1/jwks`).
  - L1–L4 Certificate/App Revocation List feed (`GET /v1/crl`) matching `QuantMiniBroker`'s `RevocationRegistry` contract (`L1_UNLIST`, `L2_SUSPEND`, `L3_KILL`, `L4_PURGE`) with mandatory dual-control (2 distinct operators) on `L3_KILL`/`L4_PURGE`.
- **Zero External Runtime Dependencies (ADR-011):** Built on Node.js 24 ESM (`node:http`, `node:sqlite` WAL mode, `node:crypto`) with a matching PostgreSQL DDL (`db/001_store_official.sql`).

## State Machines

### Mini-App & MCP Skill Review Queue
```
SUBMITTED ──▶ AUTOMATED_SCAN ──▶ IN_REVIEW ──▶ APPROVED_PUBLISHED
                     │                │
                     └────────────────┴──────▶ REJECTED
```
- Hard policy gates (blocked capabilities, undeclared egress, secret leaks, trademark collision with a verified QuantOfficial account, `payment.inapp` without `business`/`government` trust level) cannot be overridden by a reviewer.
- Approved listings expose versioned deep-links (`quantchat://mini/<app_id>` and `quantchat://mini/<app_id>?version=<semver>`).
- Revoked apps (`L1_UNLIST`..`L4_PURGE`) are immediately hidden from QuantStore discovery search and published to `GET /v1/crl`.

### QuantOfficial Verified Accounts Lifecycle
```
PENDING_KYC ──(QuantTrust >= basic/business/gov, score >= 0.7)──▶ VERIFIED_OFFICIAL ──▶ SUSPENDED
```
- Fail-closed by default: accounts in `PENDING_KYC`, `SUSPENDED`, or with an expired badge return `verified: false` (`UNVERIFIED`) and empty messaging entitlements.
- Scoped messaging entitlements are gated by verified lifecycle state, active expiry, and QuantTrust tier.

## Directory Layout

- `db/001_store_official.sql` — PostgreSQL DDL for isolated `quant_store` schema
- `services/store-registry/` — Zero-dependency Node 24 ESM service (`manifest.mjs`, `crypto.mjs`, `scanner.mjs`, `store.mjs`, `service.mjs`, `server.mjs`, `index.mjs`)
- `services/store-registry/tests/store-registry.test.mjs` — `node --test` integration & security suite
- `REPO_MANIFEST.json`, `LICENSE`, `NOTICES.txt`, `.github/workflows/ci.yml` — QuantOS governance & CI gates

## Quick Start

```bash
# Run full test suite (Node.js 24+)
node --test services/store-registry/tests/store-registry.test.mjs

# Start local HTTP registry server (default port 4331, SQLite WAL)
STORE_DB_PATH=./.data/quant-store.sqlite node services/store-registry/src/index.mjs
```

## HTTP Endpoints (`store-registry` `:4331`)

| Method & Path | Description |
|---|---|
| `GET /healthz` | Health & SQLite WAL status |
| `GET /v1/jwks` | Public Ed25519 JWKS for `QuantMiniBroker` |
| `POST /v1/developers` | Register developer/publisher account |
| `POST /v1/developers/:id/keys` | Register Ed25519 signing public JWK |
| `POST /v1/submissions` | Submit signed Mini-App or MCP skill (`SUBMITTED`) |
| `POST /v1/submissions/:id/scan` | Run automated security & policy scan (`AUTOMATED_SCAN`) |
| `POST /v1/submissions/:id/enqueue-review` | Move passed/warned scan to human review (`IN_REVIEW`) |
| `POST /v1/submissions/:id/review` | Reviewer `APPROVE` (`APPROVED_PUBLISHED`) or `REJECT` (`REJECTED`) |
| `GET /v1/store/listings` | Search & category discovery for verified Mini-Apps & MCP skills |
| `GET /v1/store/listings/:appId` | Listing detail, plain-language permissions, official badge, install deep-link |
| `POST /v1/revocations` | Emit `L1_UNLIST`..`L4_PURGE` revocation (dual-control for L3/L4) |
| `GET /v1/crl` | L1–L4 CRL feed consumed by `quant-chat` `QuantMiniBroker` |
| `POST /v1/official/accounts` | Apply for QuantOfficial account (`PENDING_KYC`) |
| `POST /v1/official/accounts/:id/trust-sync` | Apply QuantTrust KYC verdict (`VERIFIED_OFFICIAL`) |
| `POST /v1/official/accounts/:id/suspend` | Suspend official account & revoke entitlements (`SUSPENDED`) |
| `GET /v1/official/accounts/:id` | Public QuantOfficial badge & scoped messaging entitlements |
| `POST /v1/official/accounts/:id/entitlements/check` | Fail-closed entitlement authorization gate |
| `GET /v1/audit` | Append-only governance & security audit log |
