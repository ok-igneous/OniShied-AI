# Finding Lifecycle and Durable Replay Design

## Status

Stable episode identity and structured evidence aggregation are implemented in the current implementation branch. The database migration and focused tests are committed on that branch, but they have not been executed in CI or applied to a live database. The analyst lifecycle API and replay administration remain unimplemented.

This document describes the implementation contract. It is not a production-readiness claim.

## Identity model

A finding represents one rule-defined episode. Its identity is independent of the evidence list.

The stable finding ID is a SHA-256 digest of structured JSON containing:
- rule ID and immutable rule version;
- tenant ID;
- the hash of normalized grouping dimensions;
- the structured episode-anchor reference (connector_id, event_id).

The evidence set is mutable and append-only. Structured connector/event pairs are canonical. The legacy evidence_event_ids strings are retained for compatibility only; they must not be parsed to recover connector identity.

### Rule grouping

- AUTH_FAILURE_BURST: tenant, host, principal, and source address.
- AUTH_FAILURE_THEN_SUCCESS: tenant, host, and principal.

Rule version is part of identity and database uniqueness. A future rule version must not silently mutate an existing version's finding.

## Episode boundaries

### Authentication failure burst

- Trigger: the first event in deterministic event-time, connector-ID, event-ID order at which at least eight failures exist in the preceding five minutes. Only events at or before the candidate trigger in that total order count; equal-timestamp events ordered later cannot satisfy an earlier trigger.
- Anchor: that threshold-triggering event.
- Evidence window: failures from the later of the prior episode boundary or five minutes before the anchor, through five minutes after the anchor, inclusive.
- Next episode: a new burst may begin only strictly after the prior anchor plus five minutes. An event exactly on the prior boundary remains part of the previous episode.
- The engine assigns no evidence event to two burst episodes in the same evaluation batch.

The five-minute post-trigger interval is a fixed episode boundary, not an inactivity-based sliding extension. A later burst must independently satisfy the threshold after the previous boundary.

### Authentication failures followed by success

- Trigger: each successful login preceded by at least five failures for the same tenant, host, and principal within ten minutes.
- Anchor: the successful-login event.
- Evidence: the qualifying preceding failures and that success.
- Each qualifying success is a distinct episode, even if two success episodes share some preceding failure evidence.

These rules are deliberately explicit. Changing a boundary requires a rule-version change and regression tests.

## Late-arriving events

- A late event whose event time falls inside the episode's evidence window is eligible to enrich that episode.
- A late event before a burst trigger can cause a pure recomputation to choose an earlier threshold event. Before persisting, the store checks whether the previously persisted anchor is still present in the candidate's structured evidence and within the rule's episode interval. If so, it reuses the persisted finding ID and anchor.
- If the old anchor is no longer in the candidate evidence window, the candidate is not silently attached to that old episode.
- When more than one persisted anchor is eligible, stable identity version 2 is preferred, then the nearest event-time anchor, then the earlier anchor, creation time, and finding ID. Existing incidents are not merged by this resolver.
- Evidence outside the persisted episode boundary does not mutate that episode.
- New evidence does not automatically reopen a resolved finding. The existing status is preserved; any future reopen action must be an authenticated analyst lifecycle transition.

Legacy findings are migrated as identity version 1 and anchored to the best reconstructable rule trigger in their ordered structured evidence: the eighth event for a burst and the final successful-login event for a sequence. Migration 017 temporarily removes FORCE RLS only for the owner-scoped backfill inside its transaction and restores FORCE before commit. This avoids treating a shared preceding failure as the anchor for multiple success episodes. Historical snapshot rows are not automatically collapsed or deleted. A matching legacy row is reused during post-migration enrichment when its anchor is still present in the candidate evidence.

## Evidence persistence and concurrency

The normalized detection_finding_evidence table is the canonical append-only set:
- primary key: (tenant_id, finding_id, connector_id, event_id);
- foreign keys bind both the finding and the exact tenant-scoped security event;
- forced row-level security uses the transaction's app.tenant_id;
- the runtime role may select and insert evidence but cannot update or delete it.

The finding row keeps compatibility JSON arrays. ON CONFLICT DO UPDATE performs an atomic deterministic union of structured evidence, display IDs, matched conditions, and limitations, and applies LEAST(first_seen_at) / GREATEST(last_seen_at). The stable anchor, rule identity, tenant, status, and identity version are not updated by evidence ingestion.

Ingestion workers take transaction-scoped advisory locks for the exact tenant/grouping keys in sorted order. PostgreSQL row-level conflict handling serializes concurrent writes to the same finding, while the evidence primary key makes retries idempotent. A partial unique index protects version-2 episode identity independently of the finding-ID digest.

The runtime grant is column-scoped: the application can update evidence and descriptive timestamps/metadata, but not lifecycle status, tenant ownership, rule identity, or episode anchors.

## Evidence limits and retention

An evaluation window remains capped at 5,000 events and fails closed when the query finds a 5,001st row. It must never publish a finding from a silently truncated window.

The normalized evidence table does not discard references at a per-finding cap. This preserves auditability but means evidence growth and retention/archival policy still require operational design before production scale. No retention job is implemented.

## Analyst lifecycle and authorization

The intended lifecycle is:
- open: newly detected and awaiting triage;
- acknowledged: an authorized analyst has accepted ownership;
- investigating: active investigation is underway;
- resolved: the analyst has recorded that the incident is no longer active;
- reopened: an authorized analyst has reopened a resolved incident.

A transition must be validated against an explicit transition table. A client must not set arbitrary status values or change tenant ownership.

Every manual transition must record:
- tenant and stable finding ID;
- previous and new status;
- authenticated operator ID;
- timestamp;
- mandatory reason;
- request/correlation identifier where available.

The audit log must be append-only for the runtime application role. Status changes must be performed through a database function that validates the operator session, tenant membership, role, and recent step-up authentication. Connector bearer authentication is not analyst authentication and must not authorize lifecycle mutations.

The existing operator permission detection:triage is the intended application authorization gate. The database function must independently enforce the security boundary rather than trusting only the HTTP route. No lifecycle mutation endpoint is added by the stable-episode implementation.

## Durable replay

Replay must not be an unauthenticated public endpoint and must not depend on a connector sending another event to trigger evaluation.

The durable tenant-scoped work queue is implemented as a foundation:
- enqueue work transactionally with event persistence;
- claim bounded work using row locking and SKIP LOCKED;
- use bounded batches and explicit retry/backoff;
- record attempts, last error category, and completion state;
- make retries safe through stable incident identity and idempotent evidence writes;
- apply tenant isolation to queue reads and writes.

The queue worker evaluates the same deterministic, versioned rules as live ingestion. The current ingestion evaluation still uses a bounded plus/minus ten-minute event-time neighborhood. A separately authorized historical replay coordinator and its coverage policy remain outstanding.

Do not add an HTTP route that lets a caller submit arbitrary tenant IDs, timestamps, or unbounded replay ranges. Worker scope must be established server-side.

## Required next work

1. Execute the new episode unit tests, migration suite, PostgreSQL RLS/evidence smoke tests, concurrent merge smoke script, typecheck, and build in CI.
2. Resolve any migration or CI failures before applying migration 017 to a persistent environment.
3. Add append-only lifecycle audit storage and a database-enforced transition function.
4. Add operator-authenticated lifecycle routes using detection:triage; require recent step-up for mutations.
5. Add a server-scoped historical replay coordinator, bounded worker controls, and replay coverage tests.
6. Add database smoke tests for tenant isolation, role denial, step-up expiry, transition validity, late-event reconciliation, and replay retry behavior.
7. Define evidence retention/archival, backup, and restore behavior before production use.

## Explicit non-goals

This milestone does not authorize automatic blocking, account disabling, endpoint isolation, or other disruptive response actions. Detection findings and threat-intelligence matches are investigative signals, not proof of compromise. Autopilot remains disabled for disruptive actions until detection correctness, replay completeness, analyst controls, and response safeguards have been independently validated.

## Verification status

- The stable-episode implementation, migration 017, unit tests, PostgreSQL smoke updates, and concurrency smoke script are present on the implementation branch.
- No tests, typecheck, build, or migration have been executed in this environment.
- The latest observed main-branch commit had no status checks or associated workflow runs returned by GitHub.
- The repository's implementation status previously recorded GitHub Actions billing restrictions that prevented runner allocation. That historical infrastructure blocker is not evidence of a code failure or a passing test run.
