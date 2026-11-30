-- CI-only fixture inserted after migration 016 and before migration 017.
-- It exercises the upgrade path with existing tenant-scoped findings.
BEGIN;
SELECT set_config('app.tenant_id', 'migration-017-fixture', true);

WITH fixture_events(event_id, event_type, observed_at) AS (
  VALUES
    ('burst-01', 'identity.authentication.failure', '2026-11-30T12:00:00Z'::timestamptz),
    ('burst-02', 'identity.authentication.failure', '2026-11-30T12:00:20Z'::timestamptz),
    ('burst-03', 'identity.authentication.failure', '2026-11-30T12:00:40Z'::timestamptz),
    ('burst-04', 'identity.authentication.failure', '2026-11-30T12:01:00Z'::timestamptz),
    ('burst-05', 'identity.authentication.failure', '2026-11-30T12:01:20Z'::timestamptz),
    ('burst-06', 'identity.authentication.failure', '2026-11-30T12:01:40Z'::timestamptz),
    ('burst-07', 'identity.authentication.failure', '2026-11-30T12:02:00Z'::timestamptz),
    ('burst-08', 'identity.authentication.failure', '2026-11-30T12:02:20Z'::timestamptz),
    ('sequence-failure-01', 'identity.authentication.failure', '2026-11-30T12:10:00Z'::timestamptz),
    ('sequence-failure-02', 'identity.authentication.failure', '2026-11-30T12:10:30Z'::timestamptz),
    ('sequence-failure-03', 'identity.authentication.failure', '2026-11-30T12:11:00Z'::timestamptz),
    ('sequence-failure-04', 'identity.authentication.failure', '2026-11-30T12:11:30Z'::timestamptz),
    ('sequence-failure-05', 'identity.authentication.failure', '2026-11-30T12:12:00Z'::timestamptz),
    ('sequence-success', 'identity.authentication.success', '2026-11-30T12:13:00Z'::timestamptz)
)
INSERT INTO onishield.security_events
  (tenant_id, connector_id, event_id, schema_version, event_type,
   observed_at, event_json, payload_sha256)
SELECT 'migration-017-fixture',
       'migration-017-connector',
       event_id,
       '0.1.0',
       event_type,
       observed_at,
       '{}'::jsonb,
       repeat('a', 64)
  FROM fixture_events
ON CONFLICT (tenant_id, connector_id, event_id) DO NOTHING;

WITH legacy_evidence AS (
  SELECT
    'migration-017-fixture'::text AS tenant_id,
    'migration-017-connector'::text AS connector_id,
    jsonb_agg(
      jsonb_build_object('connector_id', connector_id, 'event_id', event_id)
      ORDER BY observed_at, connector_id, event_id
    ) AS evidence_refs,
    jsonb_agg(
      connector_id || ':' || event_id
      ORDER BY observed_at, connector_id, event_id
    ) AS evidence_ids,
    min(observed_at) AS first_seen_at,
    max(observed_at) AS last_seen_at
  FROM onishield.security_events
  WHERE tenant_id = 'migration-017-fixture'
    AND connector_id = 'migration-017-connector'
    AND event_id LIKE 'burst-%'
)
INSERT INTO onishield.detection_findings
  (tenant_id, finding_id, rule_id, rule_version, status, title, explanation,
   severity, confidence, first_seen_at, last_seen_at, evidence_event_ids,
   grouping_key_hash, matched_conditions, known_limitations, evidence_event_refs)
SELECT tenant_id, repeat('1', 64), 'AUTH_FAILURE_BURST', '1.0.0', 'open',
       'Legacy burst fixture', 'Legacy burst before stable episode migration',
       'medium', 'high', first_seen_at, last_seen_at, evidence_ids,
       repeat('b', 64), '[]'::jsonb, '[]'::jsonb, evidence_refs
  FROM legacy_evidence
ON CONFLICT (tenant_id, finding_id) DO NOTHING;

WITH legacy_evidence AS (
  SELECT
    'migration-017-fixture'::text AS tenant_id,
    'migration-017-connector'::text AS connector_id,
    jsonb_agg(
      jsonb_build_object('connector_id', connector_id, 'event_id', event_id)
      ORDER BY observed_at, connector_id, event_id
    ) AS evidence_refs,
    jsonb_agg(
      connector_id || ':' || event_id
      ORDER BY observed_at, connector_id, event_id
    ) AS evidence_ids,
    min(observed_at) AS first_seen_at,
    max(observed_at) AS last_seen_at
  FROM onishield.security_events
  WHERE tenant_id = 'migration-017-fixture'
    AND connector_id = 'migration-017-connector'
    AND event_id LIKE 'sequence-%'
)
INSERT INTO onishield.detection_findings
  (tenant_id, finding_id, rule_id, rule_version, status, title, explanation,
   severity, confidence, first_seen_at, last_seen_at, evidence_event_ids,
   grouping_key_hash, matched_conditions, known_limitations, evidence_event_refs)
SELECT tenant_id, repeat('2', 64), 'AUTH_FAILURE_THEN_SUCCESS', '1.0.0', 'open',
       'Legacy sequence fixture', 'Legacy sequence before stable episode migration',
       'medium', 'high', first_seen_at, last_seen_at, evidence_ids,
       repeat('c', 64), '[]'::jsonb, '[]'::jsonb, evidence_refs
  FROM legacy_evidence
ON CONFLICT (tenant_id, finding_id) DO NOTHING;

COMMIT;
