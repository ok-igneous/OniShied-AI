-- Separate stable incident identity from the evidence set that grows over time.
-- Existing snapshot findings are retained as identity version 1 and anchored to
-- the rule trigger reconstructed from their ordered evidence: the eighth event
-- for a burst, or the final successful-login event for a sequence. New episodes
-- use identity version 2.
BEGIN;

-- This migration runs as onishield_owner. FORCE RLS normally subjects the
-- table owner to tenant policies, which would hide existing rows during the
-- backfill. Remove FORCE only inside this transaction; RLS stays enabled and
-- FORCE is restored before commit.
ALTER TABLE onishield.detection_findings NO FORCE ROW LEVEL SECURITY;
ALTER TABLE onishield.security_events NO FORCE ROW LEVEL SECURITY;

ALTER TABLE onishield.detection_findings
  ADD COLUMN episode_anchor_connector_id TEXT,
  ADD COLUMN episode_anchor_event_id TEXT,
  ADD COLUMN episode_identity_version SMALLINT NOT NULL DEFAULT 1;

UPDATE onishield.detection_findings AS f
   SET episode_anchor_connector_id = CASE
         WHEN f.rule_id = 'AUTH_FAILURE_BURST'
           THEN f.evidence_event_refs->7->>'connector_id'
         WHEN f.rule_id = 'AUTH_FAILURE_THEN_SUCCESS'
           THEN f.evidence_event_refs->(
             jsonb_array_length(f.evidence_event_refs) - 1
           )->>'connector_id'
       END,
       episode_anchor_event_id = CASE
         WHEN f.rule_id = 'AUTH_FAILURE_BURST'
           THEN f.evidence_event_refs->7->>'event_id'
         WHEN f.rule_id = 'AUTH_FAILURE_THEN_SUCCESS'
           THEN f.evidence_event_refs->(
             jsonb_array_length(f.evidence_event_refs) - 1
           )->>'event_id'
       END;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
      FROM onishield.detection_findings AS f
     WHERE (
          f.rule_id = 'AUTH_FAILURE_BURST'
          AND jsonb_array_length(f.evidence_event_refs) < 8
        )
        OR (
          f.rule_id = 'AUTH_FAILURE_THEN_SUCCESS'
          AND jsonb_array_length(f.evidence_event_refs) < 6
        )
        OR f.episode_anchor_connector_id IS NULL
        OR f.episode_anchor_event_id IS NULL
        OR NOT EXISTS (
          SELECT 1
            FROM onishield.security_events AS e
           WHERE e.tenant_id = f.tenant_id
             AND e.connector_id = f.episode_anchor_connector_id
             AND e.event_id = f.episode_anchor_event_id
        )
  ) THEN
    RAISE EXCEPTION
      'Cannot backfill stable finding anchors: one or more findings have no valid structured evidence event';
  END IF;
END;
$$;

ALTER TABLE onishield.detection_findings
  ALTER COLUMN episode_anchor_connector_id SET NOT NULL,
  ALTER COLUMN episode_anchor_event_id SET NOT NULL,
  ADD CONSTRAINT detection_findings_episode_identity_version
    CHECK (episode_identity_version IN (1, 2)),
  ADD CONSTRAINT detection_findings_episode_anchor_event_fk
    FOREIGN KEY (
      tenant_id,
      episode_anchor_connector_id,
      episode_anchor_event_id
    )
    REFERENCES onishield.security_events (tenant_id, connector_id, event_id);

-- Version 1 rows are historical snapshots and may share a reconstructed
-- trigger anchor. Version 2 rows have one stable identity per episode.
CREATE UNIQUE INDEX detection_findings_stable_episode_unique
  ON onishield.detection_findings (
    tenant_id,
    rule_id,
    rule_version,
    grouping_key_hash,
    episode_anchor_connector_id,
    episode_anchor_event_id
  )
  WHERE episode_identity_version = 2;

CREATE INDEX detection_findings_episode_group_idx
  ON onishield.detection_findings (
    tenant_id,
    rule_id,
    rule_version,
    grouping_key_hash,
    last_seen_at DESC
  );

-- Canonical, append-only evidence identity. The legacy JSON arrays remain for
-- API compatibility, but this table is the normalized source of truth.
CREATE TABLE onishield.detection_finding_evidence (
  tenant_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  connector_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT detection_finding_evidence_pk
    PRIMARY KEY (tenant_id, finding_id, connector_id, event_id),
  CONSTRAINT detection_finding_evidence_finding_fk
    FOREIGN KEY (tenant_id, finding_id)
    REFERENCES onishield.detection_findings (tenant_id, finding_id),
  CONSTRAINT detection_finding_evidence_event_fk
    FOREIGN KEY (tenant_id, connector_id, event_id)
    REFERENCES onishield.security_events (tenant_id, connector_id, event_id)
);

INSERT INTO onishield.detection_finding_evidence
  (tenant_id, finding_id, connector_id, event_id)
SELECT f.tenant_id,
       f.finding_id,
       evidence.value->>'connector_id',
       evidence.value->>'event_id'
  FROM onishield.detection_findings AS f
 CROSS JOIN LATERAL jsonb_array_elements(f.evidence_event_refs) AS evidence(value)
ON CONFLICT (tenant_id, finding_id, connector_id, event_id) DO NOTHING;

CREATE INDEX detection_finding_evidence_event_idx
  ON onishield.detection_finding_evidence
    (tenant_id, connector_id, event_id);

ALTER TABLE onishield.detection_finding_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE onishield.detection_finding_evidence FORCE ROW LEVEL SECURITY;

CREATE POLICY detection_finding_evidence_tenant_isolation
  ON onishield.detection_finding_evidence
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

GRANT SELECT, INSERT ON onishield.detection_finding_evidence TO onishield_app;

-- The application may merge evidence and update descriptive metadata only.
-- It cannot mutate finding status, tenant ownership, rule identity, or anchors.
GRANT UPDATE (
  first_seen_at,
  last_seen_at,
  title,
  explanation,
  evidence_event_ids,
  evidence_event_refs,
  matched_conditions,
  known_limitations,
  updated_at
) ON onishield.detection_findings TO onishield_app;

-- Restore the tenant boundary before the migration transaction commits.
ALTER TABLE onishield.security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE onishield.security_events FORCE ROW LEVEL SECURITY;
ALTER TABLE onishield.detection_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE onishield.detection_findings FORCE ROW LEVEL SECURITY;

COMMIT;
