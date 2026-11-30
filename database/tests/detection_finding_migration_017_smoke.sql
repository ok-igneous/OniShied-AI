-- Verify migration 017 backfills pre-existing findings before normal app use.
DO $$
DECLARE
  burst_anchor TEXT;
  sequence_anchor TEXT;
  evidence_count INTEGER;
  legacy_finding_count INTEGER;
  rls_forced BOOLEAN;
BEGIN
  SELECT episode_anchor_event_id, episode_identity_version
    INTO burst_anchor, legacy_finding_count
    FROM onishield.detection_findings
   WHERE tenant_id = 'migration-017-fixture'
     AND finding_id = repeat('1', 64);
  IF burst_anchor IS DISTINCT FROM 'burst-08' OR legacy_finding_count <> 1 THEN
    RAISE EXCEPTION
      'Burst legacy anchor backfill mismatch: anchor %, identity version %',
      burst_anchor, legacy_finding_count;
  END IF;

  SELECT episode_anchor_event_id, episode_identity_version
    INTO sequence_anchor, legacy_finding_count
    FROM onishield.detection_findings
   WHERE tenant_id = 'migration-017-fixture'
     AND finding_id = repeat('2', 64);
  IF sequence_anchor IS DISTINCT FROM 'sequence-success' OR legacy_finding_count <> 1 THEN
    RAISE EXCEPTION
      'Sequence legacy anchor backfill mismatch: anchor %, identity version %',
      sequence_anchor, legacy_finding_count;
  END IF;

  SELECT count(*)
    INTO evidence_count
    FROM onishield.detection_finding_evidence
   WHERE tenant_id = 'migration-017-fixture';
  IF evidence_count <> 14 THEN
    RAISE EXCEPTION
      'Legacy evidence backfill expected 14 rows, found %', evidence_count;
  END IF;

  SELECT relrowsecurity AND relforcerowsecurity
    INTO rls_forced
    FROM pg_class
   WHERE oid = 'onishield.detection_findings'::regclass;
  IF rls_forced IS DISTINCT FROM TRUE THEN
    RAISE EXCEPTION 'Finding RLS was not restored after migration backfill';
  END IF;

  SELECT relrowsecurity AND relforcerowsecurity
    INTO rls_forced
    FROM pg_class
   WHERE oid = 'onishield.security_events'::regclass;
  IF rls_forced IS DISTINCT FROM TRUE THEN
    RAISE EXCEPTION 'Security-event RLS was not restored after migration backfill';
  END IF;
END $$;

DELETE FROM onishield.detection_finding_evidence
 WHERE tenant_id = 'migration-017-fixture';
DELETE FROM onishield.detection_findings
 WHERE tenant_id = 'migration-017-fixture';
DELETE FROM onishield.security_events
 WHERE tenant_id = 'migration-017-fixture';
