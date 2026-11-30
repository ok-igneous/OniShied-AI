#!/usr/bin/env bash
set -euo pipefail

PSQL=(
  psql
  -h "${PGHOST:-127.0.0.1}"
  -p "${PGPORT:-5432}"
  -U "${PGUSER:-postgres}"
  -d "${PGDATABASE:-onishield_lab}"
  -v ON_ERROR_STOP=1
)

tenant_id="finding-concurrency-tenant"
finding_id="$(printf 'f%.0s' {1..64})"
connector_id="concurrency-connector"

"${PSQL[@]}" <<'SQL'
INSERT INTO onishield.security_events
  (tenant_id, connector_id, event_id, schema_version, event_type,
   observed_at, event_json, payload_sha256)
VALUES
  ('finding-concurrency-tenant', 'concurrency-connector', 'anchor', '0.1.0',
   'identity.authentication.failure', NOW() - INTERVAL '2 minutes',
   '{}'::jsonb, repeat('a', 64)),
  ('finding-concurrency-tenant', 'concurrency-connector', 'event-b', '0.1.0',
   'identity.authentication.failure', NOW() - INTERVAL '1 minute',
   '{}'::jsonb, repeat('b', 64)),
  ('finding-concurrency-tenant', 'concurrency-connector', 'event-c', '0.1.0',
   'identity.authentication.failure', NOW(),
   '{}'::jsonb, repeat('c', 64))
ON CONFLICT (tenant_id, connector_id, event_id) DO NOTHING;

INSERT INTO onishield.detection_findings
  (tenant_id, finding_id, rule_id, rule_version, status, title, explanation,
   severity, confidence, first_seen_at, last_seen_at,
   episode_anchor_connector_id, episode_anchor_event_id, episode_identity_version,
   evidence_event_ids, evidence_event_refs, grouping_key_hash,
   matched_conditions, known_limitations)
SELECT 'finding-concurrency-tenant', repeat('f', 64),
       'AUTH_FAILURE_BURST', '1.0.0', 'resolved',
       'Concurrent merge fixture', 'Synthetic concurrency fixture',
       'medium', 'high', e.observed_at, e.observed_at,
       e.connector_id, e.event_id, 2,
       jsonb_build_array(e.connector_id || ':' || e.event_id),
       jsonb_build_array(jsonb_build_object(
         'connector_id', e.connector_id, 'event_id', e.event_id
       )),
       repeat('b', 64), '[]'::jsonb, '[]'::jsonb
  FROM onishield.security_events AS e
 WHERE e.tenant_id = 'finding-concurrency-tenant'
   AND e.connector_id = 'concurrency-connector'
   AND e.event_id = 'anchor'
ON CONFLICT (tenant_id, finding_id) DO NOTHING;

INSERT INTO onishield.detection_finding_evidence
  (tenant_id, finding_id, connector_id, event_id)
VALUES
  ('finding-concurrency-tenant', repeat('f', 64), 'concurrency-connector', 'anchor')
ON CONFLICT (tenant_id, finding_id, connector_id, event_id) DO NOTHING;
SQL

merge_event() {
  local event_id="$1"
  "${PSQL[@]}" -v event_id="$event_id" <<'SQL'
BEGIN;
SET LOCAL ROLE onishield_app;
SELECT set_config('app.tenant_id', 'finding-concurrency-tenant', true);

INSERT INTO onishield.detection_findings AS current_finding
  (tenant_id, finding_id, rule_id, rule_version, status, title, explanation,
   severity, confidence, first_seen_at, last_seen_at,
   episode_anchor_connector_id, episode_anchor_event_id, episode_identity_version,
   evidence_event_ids, evidence_event_refs, grouping_key_hash,
   matched_conditions, known_limitations)
SELECT e.tenant_id, repeat('f', 64), 'AUTH_FAILURE_BURST', '1.0.0', 'open',
       'Concurrent merge fixture', 'Evidence merged concurrently',
       'medium', 'high', e.observed_at, e.observed_at,
       'concurrency-connector', 'anchor', 2,
       jsonb_build_array(e.connector_id || ':' || e.event_id),
       jsonb_build_array(jsonb_build_object(
         'connector_id', e.connector_id, 'event_id', e.event_id
       )),
       repeat('b', 64), '[]'::jsonb, '[]'::jsonb
  FROM onishield.security_events AS e
 WHERE e.tenant_id = 'finding-concurrency-tenant'
   AND e.connector_id = 'concurrency-connector'
   AND e.event_id = :'event_id'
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
  updated_at = NOW();

INSERT INTO onishield.detection_finding_evidence
  (tenant_id, finding_id, connector_id, event_id)
VALUES (
  'finding-concurrency-tenant',
  repeat('f', 64),
  'concurrency-connector',
  :'event_id'
)
ON CONFLICT (tenant_id, finding_id, connector_id, event_id) DO NOTHING;

-- Keep both independent sessions overlapping on the same finding row.
SELECT pg_sleep(0.25);
COMMIT;
SQL
}

merge_event "event-b" &
first_pid=$!
merge_event "event-c" &
second_pid=$!
wait "$first_pid"
wait "$second_pid"

# A connector/worker retry must not duplicate either evidence representation.
merge_event "event-b"

"${PSQL[@]}" <<'SQL'
DO $$
DECLARE
  finding_count INTEGER;
  evidence_count INTEGER;
  reference_count INTEGER;
  anchor_event TEXT;
  finding_status TEXT;
BEGIN
  SELECT count(*) INTO finding_count
    FROM onishield.detection_findings
   WHERE tenant_id = 'finding-concurrency-tenant'
     AND finding_id = repeat('f', 64);
  SELECT count(*) INTO evidence_count
    FROM onishield.detection_finding_evidence
   WHERE tenant_id = 'finding-concurrency-tenant'
     AND finding_id = repeat('f', 64);
  SELECT jsonb_array_length(evidence_event_refs),
         episode_anchor_event_id,
         status
    INTO reference_count, anchor_event, finding_status
    FROM onishield.detection_findings
   WHERE tenant_id = 'finding-concurrency-tenant'
     AND finding_id = repeat('f', 64);

  IF finding_count <> 1 OR evidence_count <> 3 OR reference_count <> 3 THEN
    RAISE EXCEPTION
      'Concurrent evidence merge lost or duplicated rows: findings %, evidence %, refs %',
      finding_count, evidence_count, reference_count;
  END IF;
  IF anchor_event <> 'anchor' THEN
    RAISE EXCEPTION 'Concurrent evidence merge changed the stable episode anchor';
  END IF;
  IF finding_status <> 'resolved' THEN
    RAISE EXCEPTION 'New evidence automatically changed a resolved lifecycle state';
  END IF;
END
$$;

DELETE FROM onishield.detection_finding_evidence
 WHERE tenant_id = 'finding-concurrency-tenant';
DELETE FROM onishield.detection_findings
 WHERE tenant_id = 'finding-concurrency-tenant';
DELETE FROM onishield.security_events
 WHERE tenant_id = 'finding-concurrency-tenant';
SQL
