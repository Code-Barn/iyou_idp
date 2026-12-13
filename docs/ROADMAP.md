# iyou_idp Roadmap

**Status as of:** 2026-12-13
**Scope:** Identity Provider (`iyou_idp`) work items only. Ecosystem-wide copy and
template changes remain canonically owned by `omni_social` and are synced via
`docs/ecosystem_shared/`.

> **Conventions:** Security items carry their `SEC-xxx` identifier from
> `TODO.md`. Nothing in the Release 1.0 Gate ships with a runtime emergency
> auth bypass enabled by default.

---

## Release 1.0 Gate (Pre-Launch Must-Haves)

All five items below block the 1.0 launch. They are ordered by risk.

| # | Item | Owner focus | Acceptance | Status |
|---|------|-------------|------------|--------|
| 1 | **SEC-001 — Tier 3 emergency bypass lockdown** | `verify_signature` / `mobile_verify_signature` | Nonce-only fallback is gated behind explicit `IDP_ALLOW_EMERGENCY_BYPASS` (default `False`); no runtime auto-fallback when `DEBUG=True` on a non-loopback request. | ✅ Complete |
| 2 | **Passkey sign-in UI wiring** | `login.html` card footer (`70376c9`) | Tier-agnostic "Sign in with Passkey" at the bottom of the login card calls `/auth/passkeys/authenticate/begin/` then `/auth/passkeys/authenticate/complete/`; errors surface inline and OIDC continuity is preserved. | ✅ Complete |
| 3 | **Tier 1 Vault seed verification** | OAuth / Email JIT provisioning | Every new `did:web` user has a seeded Ed25519 key at `secret/identity/{did}/ed25519`; missing seed fails provisioning loudly instead of silently. | ✅ Complete |
| 4 | **GDPR Art. 17 purge endpoint** | Self-service account deletion | Authenticated user can purge their account plus searchable indexes (User, LinkedEmail, FederatedIdentity, consent/session rows); audit log records the erasure without retaining PII. | ✅ Complete |
| 5 | **Desktop artifact sync** | `_download_modal.html` | Download links, checksums, and magnet/IPFS hashes point at the latest `iyou_home` release (`v0.2.22`). | ✅ Complete |
| 6 | **Device-aware default login tab** | `LoginPageView` / `login.html` (`70376c9`) | With no explicit `?tab=`, mobile devices default to the T2 Mobile Sovereign tab and desktops to T3; explicit `?tab=`/hash (incl. error redirects) always wins. | ✅ Complete |
| 7 | **Hybrid Airlock + pre-beta rate limiting** | `AirlockSettings` (migration `0017`), `auth_bridge/throttles.py` (`94829ca`) | `SYSTEM_GATE_ENABLED` ceiling with live per-tier Admin toggles (Redis 30s TTL); 429 throttles on public auth endpoints and OTP lockout at 5 failures. | ✅ Complete |

---

## Post-1.0 Phases & Roadsings

Mapped from the pre-release SWOT. The Release 1.0 gate above is complete;
these phases sequence what comes after, in dependency order. Operator-side
roadsings (SMTP relay cutover, Redis AOF, edge DNS/WireGuard, key-recovery
boundaries) live in `docs/OPERATOR_GUIDE.md` §5.

| Phase | Roadsings | Acceptance sketch |
|:---|:---|:---|
| **1.0.x — Ordered public opening** | Use the shipped hybrid airlock: open `sovereign_gate_enabled` first (no SMTP cost), then `managed_gate_enabled` only after the Tier 1 sender moves off consumer iCloud SMTP to a dedicated transactional relay. | Sovereign sign-up open in production with managed still gated; managed opening blocked on relay cutover checklist (`OPERATOR_GUIDE.md` §5.1/§5.2) being green. |
| **Post-1.0 A — Enclave biometric grace** | **Biometric auto-sign grace period in enclaves** (`iyou_home` desktop / `iyou_mobile` Secure Enclave): after a biometric unlock, the enclave may auto-sign routine challenges for a short, bounded grace window instead of prompting per signature. The IdP roadsign it imposes: challenge TTLs and single-use nonces stay unchanged, and sensitive operations (graduation, linking, purge) always step up to a fresh cryptographic proof. | Grace window is enclave-local and time-boxed; IdP still rejects replayed/expired challenges; no server-side “trusted session” shortcut is introduced. |
| **Post-1.0 B — Fleet-wide Silent SSO propagation** | Propagate silent SSO across the whole fleet: `/openid/end-session/` on every satellite, `prompt=none` silent authorize, and the `iyou_sso_hint` cookie across `*.iyou.me` (see Fleet & Infrastructure Hardening below). | All 25 seeded clients verified end-to-end (silent authorize, silent logout, `prompt=login` re-auth) before the fleet is described as SSO-complete. |
| **Post-1.0 C — SEC-004 offline fallback hardening** | **SEC-004 — offline fallback.** The `OFFLINE_CHALLENGE_VERIFY` contract is codified (300s TTL, direct Ed25519 verification, single-use nonces, fail-closed `dep.*` claims — ✅ Complete 2026-11-19). The post-1.0 roadsign is operational: rehearse enclave-offline verification during IdP-outage drills so the fallback is exercised before it is needed in anger. | Documented outage drill passes with only the home enclave reachable; dependent-session claims remain refused offline. |
| **Post-1.0 D — SEC-005 push migration** | **SEC-005 — push migration.** Replace the two polling loops — browser `check_challenge_status` every 1s (T2 OOB) and the desktop handshake wait — with push delivery of challenge/solved events. Polling remains as a transitional fallback until push parity is proven per client. | Mobile OOB and desktop flows complete with zero required polling on updated clients; nonce/TTL semantics unchanged. |
| **Post-1.0 E — SEC-007 multi-method DIDs** | **SEC-007 — multi-method DIDs.** Broaden the `did_rust` ledger beyond `did:key` by activating `did:web` and `did:ethr` validation (tracked as Future in `TODO.md`), with conformance vectors in the Rust bridge before any IdP ingress accepts them. Custodial `did:web` namespace semantics for Tier 1 users are unchanged. | `did_rust` verifies `did:web`/`did:ethr` fixtures at parity with `did:key`; IdP ingress opt-in per method, no silent acceptance. |

---

## Fleet & Infrastructure Hardening

Post-launch, before the multi-node beta expands beyond the flagship.

- **Satellite-wide federated logout + `prompt=none` rollout.** Propagate
  `/openid/end-session/` from every satellite through `PKCEOIDCLogoutView`
  (GET + POST), verify `post_logout_redirect_uris` includes `https://iyou.me/`
  on all 25 seeded clients, and exercise `prompt=none` silent SSO with
  `iyou_sso_hint` across `*.iyou.me`.
- **SEC-008 — Authorize & token endpoint anti-leakage + strict PKCE `S256` (✅ Complete 2026-12-06).**
  Hardened `/`, `/openid/authorize/`, `/openid/authorize`, and `/auth/login/` responses with
  `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`,
  and `Cache-Control: no-store`. Mandated PKCE `S256` on both `GET` and `POST` authorize paths, enforced
  full gate parity on `SovereignAuthorizeView.post()`, intercepted both `/openid/token/` and `/openid/token`,
  and closed PKCE downgrade paths in `PkceTokenView`.
- **SEC-003 — `did_rust` submodule CI guard & RFC 8785 JCS parity (✅ Complete 2026-12-06).**
  Enforced superproject gitlink parity (`git ls-tree HEAD crates/did_rust`) and sibling `iyou_home`
  pin parity via `scripts/check_did_rust_pin.py` in `.github/workflows/ci.yml`, plus 1:1 RFC 8785 JCS
  canonicalization parity in `auth_bridge/jcs.py`.
- **Redis AOF persistence verification.** Confirm the ResilientCache primary
  uses append-only-file persistence so OAuth states, challenges, OTPs, and
  RFC-002 use budgets survive a Redis restart without replay or double-spend.

---

## Mobile & Multi-Node Horizon

Longer-term, dependent on ecosystem adoption.

- **`iyou_mobile_swift` UniFFI / Secure Enclave OOB integration.** Bring the
  Tier 2 `iyouauth://sign` deep link to iOS using the shared `did_rust` bridge;
  store the root `did:key` in the Secure Enclave and sign `/auth/challenge/`
  nonces for `check_challenge_status` polling.
- **SEC-004 — offline fallback assertions (✅ Complete 2026-11-19).** Codified Section 18
  `OFFLINE_CHALLENGE_VERIFY` wire protocol between satellite, browser, and `iyou_home`
  enclave in `docs/AUTH_FLOW_SPECIFICATION.md`: 300s TTL bounds, direct Ed25519 multicodec
  verification, single-use nonce tracking, forced OIDC re-validation, and strict fail-closed
  refusal on all `dep.*` dependent-session claims.
- **"Garden of IdPs" self-hosting operator guide (✅ Complete 2026-11-19).** Documented
  peer-node deployment in `docs/OPERATOR_GUIDE.md`: federation model, namespace isolation,
  WebAuthn RP IDs, WoT Sybil defense, complete `IDP_*` environment schema, production deploy
  checks (`auth_bridge/checks.py`), PostgreSQL/Redis AOF/Vault persistence, RSA rotation runbook,
  and GDPR compliance conduits.
