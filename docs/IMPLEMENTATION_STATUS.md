# Implementation Status

**Last updated:** 2026-11-30  
**Environment:** Repository changes are being made through GitHub; the founder currently has no working development PC.

## Implemented in the repository

- TypeScript/Fastify backend scaffold with Zod validation and PostgreSQL access.
- Canonical security event schema, authenticated lab ingestion, payload digest, and duplicate-event handling.
- Tenant-scoped PostgreSQL transactions and RLS policies for security events.
- Separate owner, migrator, and runtime database roles with least-privilege runtime grants.
- Synthetic event fixture and localhost-only replay script.
- Detection evaluation refuses to process a truncated time window: it fetches one row beyond the 5,000-event ceiling and fails explicitly when the ceiling is exceeded. The accepted event remains durable and is reported as pending; no incomplete finding set is published.
- Durable detection evaluation queue foundation: migration 016 adds a tenant-RLS-protected, event-linked queue with idempotent enqueue, pending/processing/completed/dead-letter states, retry counters, delayed retry, and expiring worker leases. Event acceptance and queue insertion share one PostgreSQL transaction. A single in-process worker drains jobs; finding persistence remains idempotent so a crash after evaluation but before job completion can safely replay. A database smoke script covers queue idempotency and tenant isolation. This code and migration are not runtime-verified.
- Stable finding episode implementation on branch implementation/stable-finding-episodes-mainline: finding IDs are anchored to the rule trigger event rather than the changing evidence set; burst and success-sequence boundaries are explicit; late evidence can reuse a persisted anchor; tenant/group advisory locks and atomic conflict updates merge structured evidence; migration 017 adds rule-trigger anchor constraints, a version-2 uniqueness index, and an append-only normalized evidence table with RLS. CI now seeds legacy burst and sequence findings before migration 017 and checks their reconstructed anchors and evidence backfill, alongside unit and PostgreSQL concurrency smoke coverage; none of this branch's tests or migration has yet been executed.
- Source-file line-count enforcement with a hard 500-line maximum in CI.
- Deterministic threat-indicator normalization and exact matching for explicitly mapped event fields.
- Tenant-scoped threat-intelligence tables, match persistence, and database uniqueness for idempotent match records.
- Reviewer-only threat-indicator status transitions, a required review reason, and trigger-generated status audit records.
- PostgreSQL smoke tests for event RLS, threat-intelligence RLS, reviewer authorization/audit controls, and operator identity permissions.
- Operator identity and tenant-membership schema; scrypt password verification, opaque session tokens, dedicated auth database role/pool, narrow SECURITY DEFINER credential/session functions, tenant-bound session validation/revocation, and deny-by-default role/action authorization bound to a validated session.
- TOTP MFA and one-use recovery codes for enrolled operator accounts: 160-bit secret generation, AES-256-GCM encrypted secret storage, password-verified enrollment, 10-minute pending enrollment, login challenge before session issuance, atomic one-use challenge consumption, replay-resistant TOTP counter updates, MFA-required step-up for owner/admin/reviewer roles, MFA-protected disablement, and restricted audit events. Ten 128-bit recovery codes are issued once, stored as peppered HMAC digests, and atomically consumed for login or password-verified step-up. Unit tests cover TOTP primitives, encrypted storage, MFA login, recovery, and privileged step-up.
- Operator-auth service unit tests for successful login, wrong password, inactive account, missing tenant membership, token digest handling, logout, session-bound authorization, persistent throttle enforcement, password step-up success/failure, and authenticated review attribution.
- PostgreSQL-backed login throttling by HMAC-keyed email and source IP (five attempts per 15 minutes, then a 15-minute lock), plus a database smoke test.
- Loopback-only operator login, session introspection, logout, rotation, session inventory/revocation, and threat-indicator review API routes. Rotation is atomic; session inventory is limited to the authenticated operator and tenant; privileged review/revocation operations serialize against session revocation. Review functions revalidate the session and write the authenticated operator UUID into the status audit record.
- Database smoke coverage for credential-function access, session creation/resolution/revocation, tenant isolation, and denial of direct password/session-digest table access.
- Resend transactional-email transport plus operator invitation, email-verification, and password-reset backend workflows. Action tokens are random, HMAC-digested before database storage, short-lived, one-use, and audited. Invitation acceptance creates a verified operator and tenant membership transactionally; password reset revokes active sessions. Login now requires verified email. Unit tests cover token handling and generic reset behavior; PostgreSQL smoke coverage is included in CI. Frontend fragment-token pages and live Resend configuration remain outstanding.

## Important implementation boundaries

- Consolidated accepted product direction for native intelligence, multi-model AI/provider gateway, adaptive learning, Autopilot, backup/recovery, subscription AI allowance and credits, shared threat intelligence, and the intelligence dashboard is documented in [CONSOLIDATED_NEW_FEATURES_SPEC.md](CONSOLIDATED_NEW_FEATURES_SPEC.md). The specification is not an implementation claim; each capability retains the status and release gates below.
- Threat-intelligence matching is an internal callable service; it is not wired into event ingestion or an autonomous response path.
- Human operator routes exist only on the server's current 127.0.0.1 listener and require the dedicated onishield_auth database connection. Do not expose them remotely. The normal onishield_app role cannot read password hashes or session digests, or modify memberships. Persistent account/IP throttling and operator-attributed review audit are implemented but unverified. Device labels, remote browser/mobile token transport, TLS/origin controls, and throttle-retention cleanup remain unimplemented. Invitation, email verification, and password reset backend workflows are implemented but unverified; frontend token pages and live Resend delivery remain outstanding. Enrolled accounts require TOTP at login; owner/admin/reviewer roles cannot complete privileged step-up without enrolled MFA. MFA enrollment, login challenge, replay prevention, disablement, and audit are implemented in code but remain unverified.
- Stable episode identity and evidence aggregation do not implement analyst lifecycle mutation routes or automatic reopening. The new evidence table has no runtime update/delete grant. Historical version-1 snapshot findings are retained and are not automatically collapsed. Evidence retention/archival is not implemented; the normalized evidence set can grow.
- The legacy reviewer database role is retained only for denial tests and has no direct review privileges. The authenticated review API validates the operator session in PostgreSQL and records the persisted operator UUID in each new review audit row. Production still needs a reviewed identity lifecycle and privileged step-up controls.
- TLP disclosure-policy evaluator and unit tests are implemented as an isolated policy primitive. It is not connected to authenticated read/report/export endpoints; caller identity and community/organization/named-recipient membership must come from trusted server-side authorization, not request fields.
- Automatic threat-feed ingestion, global intelligence, cross-tenant sharing, public review APIs, AI approvals, and automated blocking are not implemented.
- No AI agent or response execution is authorized by the current foundation.
- Configurable Autopilot has a normative design contract only: tenant opt-in, default OFF, bounded modes, per-action policy, risk ceilings, human approval for disruptive actions, Tier 3 prohibition, emergency pause, fail-closed checks, and execution audit. No Autopilot policy schema, UI, or executor is implemented.
- Backup and Disaster Recovery has a normative design contract only: encrypted layered backups, isolated/immutable copies, integrity manifests, tenant-safe restore, clean-room recovery, credential re-enrollment, and restore drills. No backup scheduler, vault integration, restore tooling, or verified recovery capability is implemented.

## Verification status

**Not verified yet.** The stable-episode branch's unit tests, migration 017, PostgreSQL smoke tests, concurrency script, type-check, and build have not been executed in this environment. The latest observed main-branch commit returned no status checks and no associated workflow runs. The repository's previous known GitHub Actions failures occurred before runner allocation because of an account billing/spending restriction; that infrastructure blocker is not a code/test failure and is not evidence that the new branch passes.

A successful CI run must be observed before treating the database controls or application code as validated. The owner should resolve any active account billing restriction under GitHub Settings → Billing & plans; making the repository public does not bypass an account-level restriction.

## Next release gates

1. Obtain a successful CI run for the stable-episode branch and resolve every migration, test, type-check, and build failure, including migration 017 and the concurrent evidence smoke test.
2. Run the disposable Linux lab end-to-end and verify event ingestion, duplicate handling, tenant isolation, episode boundaries, late-event enrichment, and concurrent evidence merging against PostgreSQL.
3. Deploy and verify the web-client token pages, Resend sender/domain, invitation/email verification/password-reset flows, device labeling, remote browser/mobile token transport, TLS/origin policy, secure client storage, key rotation/backup, and throttle retention before exposing operator routes beyond loopback.
4. Provision production reviewer accounts and independently review authenticated review/audit controls.
5. Integrate TLP enforcement into authenticated read/report/export paths with persisted recipient scope and verify append-only audit retention/backup controls.
6. Implement and test backup/PITR, isolated restore, tenant-safe recovery, key recovery, and measured RPO/RTO before production data is accepted.
7. Implement Autopilot policy simulation first; keep execution disabled until deterministic detection, read-only investigation, approval, rollback, emergency pause, and audit controls have independent tests.
8. Only after those gates, implement a reversible lab action and then explicitly opt-in low-risk automation. Tier 2 always requires approval; Tier 3 remains excluded.

Do not describe OniShield AI as production-ready, fully protective, or autonomously responding to threats.
