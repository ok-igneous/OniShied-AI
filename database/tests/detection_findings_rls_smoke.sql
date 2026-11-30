-- Run as database administrator after migrations and runtime grants.
-- Verifies stable anchors, idempotent evidence union, and tenant isolation.
BEGIN;
SET LOCAL ROLE onishield_app;
SELECT set_config('app.tenant_id', 'finding-tenant-a', true);

INSERT INTO onishield.security_events
  (tenant_id, connector_id, event_id, schema_version, event_type,
   observed_at, event_json, payload_sha256)
VALUES
  ('finding-tenant-a', 'connector-a', 'event-a', '0.1.0',
   'identity.authentication.failure', NOW() - INTERVAL '1 minute',
   '{}'::jsonb, repeat('a', 64)),
  ('finding-tenant-a', 'connector-a', 'event-b', '0.1.0',
   'identity.authentication.failure', NOW(),
   '{}'::jsonb, repeat('b', 64))
ON CONFLICT (tenant_id, connector_id, event_id) DO NOTHING;

-- Initial stable episode anchored to event-a.
INSERT INTO onishield.detection_findings
  (tenant_id, finding_id, rule_id, rule_version, status, title, explanation,
   severity, confidence, first_seen_at, last_seen_at,
   episode_anchor_connector_id, episode_anchor_event_id, episode_identity_version,
   evidence_event_ids, evidence_event_refs, grouping_key_hash,
   matched_conditions, known_limitations)
VALUES
  ('finding-tenant-a', repeat('a', 64), 'AUTH_FAILURE_BURST', '1.0.0', 'open',
   'Synthetic auth burst', 'Synthetic test finding', 'medium', 'high',
   NOW() - INTERVAL '1 minute', NOW() - INTERVAL '1 minute',
   'connector-a', 'event-a', 2,
   '["connector-a:event-a"]'::jsonb,
   '[{"connector_id":"connector-a","event_id":"event-a"}]'::jsonb,
   repeat('b', 64), '["threshold_met"]'::jsonb, '["synthetic_only"]'::jsonb);

-- A later evaluation contributes event-b but must not replace the anchor.
INSERT INTO onishield.detection_findings AS current_finding
  (tenant_id, finding_id, rule_id, rule_version, status, title, explanation,
   severity, confidence, first_seen_at, last_seen_at,
   episode_anchor_connector_id, episode_anchor_event_id, episode_identity_version,
   evidence_event_ids, evidence_event_refs, grouping_key_hash,
   matched_conditions, known_limitations)
VALUES
  ('finding-tenant-a', repeat('a', 64), 'AUTH_FAILURE_BURST', '1.0.0', 'open',
   'Synthetic auth burst', 'Synthetic test finding with later evidence',
   'medium', 'high', NOW(), NOW(),
   'connector-a', 'event-b', 2,
   '["connector-a:event-b"]'::jsonb,
   '[{"connector_id":"connector-a","event_id":"event-b"}]'::jsonb,
   repeat('b', 64), '["later_evidence"]'::jsonb, '["synthetic_only"]'::jsonb)
ON CONFLICT (tenant_id, finding_id) DO UPDATE SET
  first_seen_at = LEAST(current_finding.first_seen_at, EXCLUDED.first_seen_at),
  last_seen_at = GREATEST(current_finding.last_seen_at, EXCLUDED.last_seen_at),
  evidence_event_refs = (
    SELECT COALESCE(
      jsonb_agg(item ORDER BY item->>'connector_id', item->>'event_id'),
      '[]'::jsonb
    )
    FROM (
      SELECT DISTINCT item
      FROM jsonb_array_elements(
        current_finding.evidence_event_refs || EXCLUDED.evidence_event_refs
      ) AS refs(item)
    ) AS merged
  ),
  evidence_event_ids = (
    SELECT COALESCE(jsonb_agg(item ORDER BY item), '[]'::jsonb)
    FROM (
      SELECT DISTINCT item
      FROM jsonb_array_elements_text(
        current_finding.evidence_event_ids || EXCLUDED.evidence_event_ids
      ) AS ids(item)
    ) AS merged
  ),
  matched_conditions = (
    SELECT COALESCE(jsonb_agg(item ORDER BY item), '[]'::jsonb)
    FROM (
      SELECT DISTINCT item
      FROM jsonb_array_elements_text(
        current_finding.matched_conditions || EXCLUDED.matched_conditions
      ) AS conditions(item)
    ) AS merged
  ),
  known_limitations = (
    SELECT COALESCE(jsonb_agg(item ORDER BY item), '[]'::jsonb)
    FROM (
      SELECT DISTINCT item
      FROM jsonb_array_elements_text(
        current_finding.known_limitations || EXCLUDED.known_limitations
      ) AS limitations(item)
    ) AS merged
  ),
  updated_at = NOW();

INSERT INTO onishield.detection_finding_evidence
  (tenant_id, finding_id, connector_id, event_id)
VALUES
  ('finding-tenant-a', repeat('a', 64), 'connector-a', 'event-a'),
  ('finding-tenant-a', repeat('a', 64), 'connector-a', 'event-b')
ON CONFLICT (tenant_id, finding_id, connector_id, event_id) DO NOTHING;

-- Repeating evidence writes must not duplicate the canonical rows.
INSERT INTO onishield.detection_finding_evidence
  (tenant_id, finding_id, connector_id, event_id)
VALUES
  ('finding-tenant-a', repeat('a', 64), 'connector-a', 'event-a'),
  ('finding-tenant-a', repeat('a', 64), 'connector-a', 'event-b')
ON CONFLICT (tenant_id, finding_id, connector_id, event_id) DO NOTHING;

DO $$
DECLARE
  finding_count INTEGER;
  evidence_count INTEGER;
  reference_count INTEGER;
  anchor_event TEXT;
  identity_version SMALLINT;
BEGIN
  SELECT count(*) INTO finding_count
    FROM onishield.detection_findings;
  SELECT count(*) INTO evidence_count
    FROM onishield.detection_finding_evidence;
  SELECT jsonb_array_length(evidence_event_refs),
         episode_anchor_event_id,
         episode_identity_version
    INTO reference_count, anchor_event, identity_version
    FROM onishield.detection_findings
   WHERE finding_id = repeat('a', 64);

  IF finding_count <> 1 OR evidence_count <> 2 OR reference_count <> 2 THEN
    RAISE EXCEPTION
      'Finding/evidence merge failed: findings %, evidence %, refs %',
      finding_count, evidence_count, reference_count;
  END IF;
  IF anchor_event <> 'event-a' OR identity_version <> 2 THEN
    RAISE EXCEPTION 'Stable episode anchor or identity version changed';
  END IF;

  BEGIN
    INSERT INTO onishield.detection_findings
      (tenant_id, finding_id, rule_id, rule_version, status, title, explanation,
       severity, confidence, first_seen_at, last_seen_at,
       episode_anchor_connector_id, episode_anchor_event_id, episode_identity_version,
       evidence_event_ids, evidence_event_refs, grouping_key_hash,
       matched_conditions, known_limitations)
    VALUES
      ('finding-tenant-a', repeat('c', 64), 'AUTH_FAILURE_BURST', '1.0.0', 'open',
       'Duplicate stable episode', 'Must be rejected', 'medium', 'high',
       NOW(), NOW(), 'connector-a', 'event-a', 2,
       '[]'::jsonb, '[]'::jsonb, repeat('b', 64), '[]'::jsonb, '[]'::jsonb);
    RAISE EXCEPTION 'Stable episode uniqueness constraint did not reject a duplicate';
  EXCEPTION
    WHEN unique_violation THEN NULL;
  END;
END $$;

SELECT set_config('app.tenant_id', 'finding-tenant-b', true);
DO $$
DECLARE
  finding_count INTEGER;
  evidence_count INTEGER;
BEGIN
  SELECT count(*) INTO finding_count FROM onishield.detection_findings;
  SELECT count(*) INTO evidence_count FROM onishield.detection_finding_evidence;
  IF finding_count <> 0 OR evidence_count <> 0 THEN
    RAISE EXCEPTION 'Finding evidence RLS failed: findings %, evidence %',
      finding_count, evidence_count;
  END IF;
END $$;

ROLLBACK;
