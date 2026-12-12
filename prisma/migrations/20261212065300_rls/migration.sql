-- Row-level security (ADR-0002). The runtime role tracea_app only ever sees rows of the tenant set with
--   SELECT set_config('app.tenant_id', '<uuid>', true)   -- inside the request transaction
-- The owner role (migrations, outbox dispatcher, sweeper) is not subject to these policies.

CREATE OR REPLACE FUNCTION app_current_tenant() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid
$$;

GRANT USAGE ON SCHEMA public TO tracea_app;
GRANT SELECT ON tenants, vulnerabilities, correlation_rules, playbooks TO tracea_app;
GRANT SELECT, INSERT ON audit_log, dead_letters TO tracea_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO tracea_app;

ALTER TABLE "users" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "users" TO tracea_app;
CREATE POLICY tenant_isolation ON "users" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "refresh_tokens" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "refresh_tokens" TO tracea_app;
CREATE POLICY tenant_isolation ON "refresh_tokens" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "data_sources" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "data_sources" TO tracea_app;
CREATE POLICY tenant_isolation ON "data_sources" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "api_keys" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "api_keys" TO tracea_app;
CREATE POLICY tenant_isolation ON "api_keys" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "idempotency_records" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "idempotency_records" TO tracea_app;
CREATE POLICY tenant_isolation ON "idempotency_records" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "raw_events" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "raw_events" TO tracea_app;
CREATE POLICY tenant_isolation ON "raw_events" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "normalized_events" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "normalized_events" TO tracea_app;
CREATE POLICY tenant_isolation ON "normalized_events" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "outbox_events" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "outbox_events" TO tracea_app;
CREATE POLICY tenant_isolation ON "outbox_events" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "identities" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "identities" TO tracea_app;
CREATE POLICY tenant_isolation ON "identities" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "identity_aliases" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "identity_aliases" TO tracea_app;
CREATE POLICY tenant_isolation ON "identity_aliases" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "groups" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "groups" TO tracea_app;
CREATE POLICY tenant_isolation ON "groups" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "group_memberships" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "group_memberships" TO tracea_app;
CREATE POLICY tenant_isolation ON "group_memberships" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "assets" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "assets" TO tracea_app;
CREATE POLICY tenant_isolation ON "assets" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "ip_assignments" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "ip_assignments" TO tracea_app;
CREATE POLICY tenant_isolation ON "ip_assignments" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "local_admins" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "local_admins" TO tracea_app;
CREATE POLICY tenant_isolation ON "local_admins" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "network_reachability" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "network_reachability" TO tracea_app;
CREATE POLICY tenant_isolation ON "network_reachability" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "asset_vulnerabilities" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "asset_vulnerabilities" TO tracea_app;
CREATE POLICY tenant_isolation ON "asset_vulnerabilities" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "correlation_states" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "correlation_states" TO tracea_app;
CREATE POLICY tenant_isolation ON "correlation_states" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "correlation_matches" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "correlation_matches" TO tracea_app;
CREATE POLICY tenant_isolation ON "correlation_matches" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "incidents" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "incidents" TO tracea_app;
CREATE POLICY tenant_isolation ON "incidents" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "incident_events" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "incident_events" TO tracea_app;
CREATE POLICY tenant_isolation ON "incident_events" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "incident_evidence" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "incident_evidence" TO tracea_app;
CREATE POLICY tenant_isolation ON "incident_evidence" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "incident_entities" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "incident_entities" TO tracea_app;
CREATE POLICY tenant_isolation ON "incident_entities" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "incident_transitions" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "incident_transitions" TO tracea_app;
CREATE POLICY tenant_isolation ON "incident_transitions" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "incident_notes" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "incident_notes" TO tracea_app;
CREATE POLICY tenant_isolation ON "incident_notes" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "risk_scores" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "risk_scores" TO tracea_app;
CREATE POLICY tenant_isolation ON "risk_scores" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "attack_path_results" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "attack_path_results" TO tracea_app;
CREATE POLICY tenant_isolation ON "attack_path_results" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "ai_outputs" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "ai_outputs" TO tracea_app;
CREATE POLICY tenant_isolation ON "ai_outputs" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "response_actions" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "response_actions" TO tracea_app;
CREATE POLICY tenant_isolation ON "response_actions" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

ALTER TABLE "approvals" ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON "approvals" TO tracea_app;
CREATE POLICY tenant_isolation ON "approvals" USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant());

-- audit_log: append-only for the app, and only within its tenant.
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
CREATE POLICY audit_read ON audit_log FOR SELECT USING (tenant_id = app_current_tenant());
CREATE POLICY audit_insert ON audit_log FOR INSERT WITH CHECK (tenant_id IS NULL OR tenant_id = app_current_tenant());
ALTER TABLE dead_letters ENABLE ROW LEVEL SECURITY;
CREATE POLICY dl_read ON dead_letters FOR SELECT USING (tenant_id = app_current_tenant());
CREATE POLICY dl_insert ON dead_letters FOR INSERT WITH CHECK (tenant_id IS NULL OR tenant_id = app_current_tenant());

CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit_log is append-only'; END $$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

-- Raw events are immutable once stored (status columns aside).
CREATE OR REPLACE FUNCTION raw_events_payload_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN IF NEW.payload IS DISTINCT FROM OLD.payload OR NEW.payload_hash IS DISTINCT FROM OLD.payload_hash THEN
  RAISE EXCEPTION 'raw_events.payload is immutable'; END IF; RETURN NEW; END $$;
CREATE TRIGGER raw_events_immutable BEFORE UPDATE ON raw_events FOR EACH ROW EXECUTE FUNCTION raw_events_payload_immutable();
