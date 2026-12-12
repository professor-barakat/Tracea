-- CreateEnum
CREATE TYPE "UserRole" AS ENUM ('admin', 'soc_manager', 'analyst', 'viewer');

-- CreateEnum
CREATE TYPE "SourceType" AS ENUM ('edr', 'windows_security', 'powershell', 'windows_system', 'ids', 'ndr', 'siem', 'ad', 'vulnerability', 'other');

-- CreateEnum
CREATE TYPE "RawEventStatus" AS ENUM ('received', 'normalized', 'failed', 'dead_lettered');

-- CreateEnum
CREATE TYPE "OutboxDestination" AS ENUM ('normalize', 'enrich', 'correlate', 'graph', 'risk', 'ai', 'response');

-- CreateEnum
CREATE TYPE "OutboxStatus" AS ENUM ('pending', 'dispatched', 'failed');

-- CreateEnum
CREATE TYPE "Severity" AS ENUM ('info', 'low', 'medium', 'high', 'critical');

-- CreateEnum
CREATE TYPE "IncidentStatus" AS ENUM ('new', 'triaged', 'investigating', 'contained', 'resolved', 'closed', 'false_positive');

-- CreateEnum
CREATE TYPE "EvidenceClass" AS ENUM ('OBSERVED', 'INFERRED', 'POTENTIAL', 'UNKNOWN');

-- CreateEnum
CREATE TYPE "ActionStatus" AS ENUM ('proposed', 'awaiting_approval', 'approved', 'rejected', 'executing', 'succeeded', 'failed', 'rolled_back', 'cancelled');

-- CreateEnum
CREATE TYPE "ActionMode" AS ENUM ('auto', 'approval_required', 'manual');

-- CreateTable
CREATE TABLE "tenants" (
    "id" UUID NOT NULL,
    "slug" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "timezone" TEXT NOT NULL DEFAULT 'UTC',
    "settings" JSONB NOT NULL DEFAULT '{}',
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "tenants_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "users" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "email" TEXT NOT NULL,
    "display_name" TEXT NOT NULL,
    "password_hash" TEXT NOT NULL,
    "role" "UserRole" NOT NULL DEFAULT 'analyst',
    "disabled" BOOLEAN NOT NULL DEFAULT false,
    "failed_logins" INTEGER NOT NULL DEFAULT 0,
    "locked_until" TIMESTAMPTZ(3),
    "last_login_at" TIMESTAMPTZ(3),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "users_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "refresh_tokens" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "family_id" UUID NOT NULL,
    "token_hash" TEXT NOT NULL,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "used_at" TIMESTAMPTZ(3),
    "revoked_at" TIMESTAMPTZ(3),
    "replaced_by" UUID,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "user_agent" TEXT,

    CONSTRAINT "refresh_tokens_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "data_sources" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "name" TEXT NOT NULL,
    "source_type" "SourceType" NOT NULL,
    "vendor" TEXT NOT NULL,
    "product" TEXT NOT NULL,
    "normalizer" TEXT NOT NULL,
    "timezone" TEXT NOT NULL DEFAULT 'UTC',
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "last_received_at" TIMESTAMPTZ(3),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "data_sources_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "api_keys" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "source_id" UUID NOT NULL,
    "prefix" TEXT NOT NULL,
    "key_hash" TEXT NOT NULL,
    "scopes" TEXT[] DEFAULT ARRAY['ingest']::TEXT[],
    "created_by" UUID,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_used_at" TIMESTAMPTZ(3),
    "revoked_at" TIMESTAMPTZ(3),
    "expires_at" TIMESTAMPTZ(3),

    CONSTRAINT "api_keys_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "idempotency_records" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "source_id" UUID NOT NULL,
    "key" TEXT NOT NULL,
    "raw_event_id" UUID,
    "request_hash" TEXT,
    "response_code" INTEGER,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "idempotency_records_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "raw_events" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "source_id" UUID NOT NULL,
    "vendor_event_id" TEXT,
    "payload_hash" TEXT NOT NULL,
    "payload" JSONB NOT NULL,
    "received_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "batch_id" TEXT,
    "status" "RawEventStatus" NOT NULL DEFAULT 'received',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "last_error" TEXT,

    CONSTRAINT "raw_events_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "normalized_events" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "source_id" UUID NOT NULL,
    "raw_event_id" UUID NOT NULL,
    "schema_version" TEXT NOT NULL,
    "mapping_version" TEXT NOT NULL,
    "event_time" TIMESTAMPTZ(3) NOT NULL,
    "normalized_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "category" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "outcome" TEXT NOT NULL,
    "severity_score" INTEGER NOT NULL,
    "hostname" TEXT,
    "asset_id" UUID,
    "actor_identity_id" UUID,
    "target_identity_id" UUID,
    "src_ip" TEXT,
    "dst_ip" TEXT,
    "process_guid" TEXT,
    "technique_ids" TEXT[],
    "semantic_key" TEXT NOT NULL,
    "duplicate_of" UUID,
    "enriched_at" TIMESTAMPTZ(3),
    "correlated_at" TIMESTAMPTZ(3),
    "document" JSONB NOT NULL,

    CONSTRAINT "normalized_events_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "outbox_events" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "destination" "OutboxDestination" NOT NULL,
    "aggregate_type" TEXT NOT NULL,
    "aggregate_id" TEXT NOT NULL,
    "payload" JSONB NOT NULL,
    "status" "OutboxStatus" NOT NULL DEFAULT 'pending',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "available_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "dispatched_at" TIMESTAMPTZ(3),
    "last_error" TEXT,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "outbox_events_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "dead_letters" (
    "id" UUID NOT NULL,
    "tenant_id" UUID,
    "queue" TEXT NOT NULL,
    "job_id" TEXT NOT NULL,
    "payload" JSONB NOT NULL,
    "error" TEXT NOT NULL,
    "attempts" INTEGER NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "replayed_at" TIMESTAMPTZ(3),

    CONSTRAINT "dead_letters_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "identities" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "kind" TEXT NOT NULL,
    "sid" TEXT,
    "domain" TEXT,
    "name" TEXT NOT NULL,
    "display_name" TEXT,
    "upn" TEXT,
    "privileged" BOOLEAN NOT NULL DEFAULT false,
    "disabled" BOOLEAN NOT NULL DEFAULT false,
    "source" TEXT NOT NULL DEFAULT 'observed',
    "first_seen" TIMESTAMPTZ(3),
    "last_seen" TIMESTAMPTZ(3),
    "attributes" JSONB NOT NULL DEFAULT '{}',

    CONSTRAINT "identities_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "identity_aliases" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "identity_id" UUID NOT NULL,
    "alias" TEXT NOT NULL,
    "source" TEXT NOT NULL,

    CONSTRAINT "identity_aliases_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "groups" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "sid" TEXT,
    "domain" TEXT,
    "name" TEXT NOT NULL,
    "privileged" BOOLEAN NOT NULL DEFAULT false,
    "source" TEXT NOT NULL DEFAULT 'ad_import',

    CONSTRAINT "groups_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "group_memberships" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "group_id" UUID NOT NULL,
    "identity_id" UUID,
    "member_group_id" UUID,
    "evidence" "EvidenceClass" NOT NULL DEFAULT 'OBSERVED',
    "source" TEXT NOT NULL,
    "valid_from" TIMESTAMPTZ(3),
    "valid_until" TIMESTAMPTZ(3),
    "evidence_refs" TEXT[],

    CONSTRAINT "group_memberships_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "assets" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "hostname" TEXT NOT NULL,
    "fqdn" TEXT,
    "os" TEXT,
    "role" TEXT,
    "criticality" "Severity" NOT NULL DEFAULT 'medium',
    "zone" TEXT,
    "owner" TEXT,
    "source" TEXT NOT NULL DEFAULT 'observed',
    "first_seen" TIMESTAMPTZ(3),
    "last_seen" TIMESTAMPTZ(3),
    "attributes" JSONB NOT NULL DEFAULT '{}',

    CONSTRAINT "assets_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ip_assignments" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "asset_id" UUID NOT NULL,
    "ip" TEXT NOT NULL,
    "valid_from" TIMESTAMPTZ(3) NOT NULL,
    "valid_until" TIMESTAMPTZ(3),
    "source" TEXT NOT NULL,
    "evidence" "EvidenceClass" NOT NULL DEFAULT 'OBSERVED',

    CONSTRAINT "ip_assignments_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "local_admins" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "asset_id" UUID NOT NULL,
    "identity_id" UUID,
    "group_id" UUID,
    "evidence" "EvidenceClass" NOT NULL DEFAULT 'OBSERVED',
    "source" TEXT NOT NULL,
    "evidence_refs" TEXT[],

    CONSTRAINT "local_admins_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "network_reachability" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "from_zone" TEXT NOT NULL,
    "to_zone" TEXT NOT NULL,
    "ports" INTEGER[],
    "allowed" BOOLEAN NOT NULL DEFAULT true,
    "source" TEXT NOT NULL,

    CONSTRAINT "network_reachability_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "vulnerabilities" (
    "id" UUID NOT NULL,
    "cve" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "cvss" DOUBLE PRECISION NOT NULL,
    "exploited" BOOLEAN NOT NULL DEFAULT false,
    "description" TEXT,

    CONSTRAINT "vulnerabilities_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "asset_vulnerabilities" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "asset_id" UUID NOT NULL,
    "vulnerability_id" UUID NOT NULL,
    "detected_at" TIMESTAMPTZ(3) NOT NULL,
    "remediated_at" TIMESTAMPTZ(3),
    "source" TEXT NOT NULL,

    CONSTRAINT "asset_vulnerabilities_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "correlation_rules" (
    "id" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "severity" "Severity" NOT NULL,
    "window_sec" INTEGER NOT NULL,
    "techniques" TEXT[],
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "definition" JSONB NOT NULL,

    CONSTRAINT "correlation_rules_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "correlation_states" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "rule_id" TEXT NOT NULL,
    "group_key" TEXT NOT NULL,
    "stage" INTEGER NOT NULL DEFAULT 0,
    "event_ids" TEXT[],
    "data" JSONB NOT NULL DEFAULT '{}',
    "started_at" TIMESTAMPTZ(3) NOT NULL,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "version" INTEGER NOT NULL DEFAULT 0,

    CONSTRAINT "correlation_states_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "correlation_matches" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "rule_id" TEXT NOT NULL,
    "rule_version" INTEGER NOT NULL,
    "match_key" TEXT NOT NULL,
    "incident_id" UUID,
    "event_ids" TEXT[],
    "confidence" DOUBLE PRECISION NOT NULL,
    "explanation" JSONB NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "correlation_matches_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "incidents" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "number" INTEGER NOT NULL,
    "title" TEXT NOT NULL,
    "status" "IncidentStatus" NOT NULL DEFAULT 'new',
    "severity" "Severity" NOT NULL,
    "risk_score" DOUBLE PRECISION,
    "confidence" DOUBLE PRECISION NOT NULL,
    "first_seen" TIMESTAMPTZ(3) NOT NULL,
    "last_seen" TIMESTAMPTZ(3) NOT NULL,
    "tactics" TEXT[],
    "techniques" TEXT[],
    "assignee" UUID,
    "merged_into" UUID,
    "version" INTEGER NOT NULL DEFAULT 0,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "incidents_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "incident_events" (
    "incident_id" UUID NOT NULL,
    "event_id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "rule_id" TEXT,
    "role" TEXT NOT NULL DEFAULT 'member',
    "added_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "incident_events_pkey" PRIMARY KEY ("incident_id","event_id")
);

-- CreateTable
CREATE TABLE "incident_evidence" (
    "id" UUID NOT NULL,
    "incident_id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "kind" TEXT NOT NULL,
    "ref" TEXT NOT NULL,
    "evidence" "EvidenceClass" NOT NULL DEFAULT 'OBSERVED',
    "summary" TEXT NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "incident_evidence_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "incident_entities" (
    "incident_id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "entity_type" TEXT NOT NULL,
    "entity_id" TEXT NOT NULL,
    "role" TEXT NOT NULL,

    CONSTRAINT "incident_entities_pkey" PRIMARY KEY ("incident_id","entity_type","entity_id","role")
);

-- CreateTable
CREATE TABLE "incident_transitions" (
    "id" UUID NOT NULL,
    "incident_id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "from_status" "IncidentStatus" NOT NULL,
    "to_status" "IncidentStatus" NOT NULL,
    "actor_id" UUID,
    "reason" TEXT,
    "at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "incident_transitions_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "incident_notes" (
    "id" UUID NOT NULL,
    "incident_id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "author_id" UUID NOT NULL,
    "body" TEXT NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "incident_notes_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "risk_scores" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "incident_id" UUID NOT NULL,
    "model_version" TEXT NOT NULL,
    "score" DOUBLE PRECISION NOT NULL,
    "severity" "Severity" NOT NULL,
    "factors" JSONB NOT NULL,
    "inputs_hash" TEXT NOT NULL,
    "computed_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "risk_scores_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "attack_path_results" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "incident_id" UUID NOT NULL,
    "kind" TEXT NOT NULL,
    "graph_version" TEXT NOT NULL,
    "params" JSONB NOT NULL,
    "result" JSONB NOT NULL,
    "computed_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "attack_path_results_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ai_outputs" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "incident_id" UUID NOT NULL,
    "kind" TEXT NOT NULL,
    "provider" TEXT NOT NULL,
    "model" TEXT NOT NULL,
    "prompt_version" TEXT NOT NULL,
    "inputs_hash" TEXT NOT NULL,
    "output" JSONB NOT NULL,
    "citations" TEXT[],
    "grounded" BOOLEAN NOT NULL,
    "grounding_report" JSONB NOT NULL,
    "latency_ms" INTEGER NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ai_outputs_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "playbooks" (
    "id" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "triggers" JSONB NOT NULL,
    "steps" JSONB NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,

    CONSTRAINT "playbooks_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "response_actions" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "incident_id" UUID NOT NULL,
    "playbook_id" TEXT,
    "action_type" TEXT NOT NULL,
    "target_type" TEXT NOT NULL,
    "target_id" TEXT NOT NULL,
    "target_label" TEXT NOT NULL,
    "params" JSONB NOT NULL DEFAULT '{}',
    "mode" "ActionMode" NOT NULL,
    "status" "ActionStatus" NOT NULL DEFAULT 'proposed',
    "risk_level" "Severity" NOT NULL,
    "reason" TEXT NOT NULL,
    "proposed_by" TEXT NOT NULL,
    "idempotency_key" TEXT NOT NULL,
    "executor" TEXT NOT NULL DEFAULT 'simulated',
    "result" JSONB,
    "rollback" JSONB,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "response_actions_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "approvals" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "action_id" UUID NOT NULL,
    "decided_by" UUID NOT NULL,
    "decision" TEXT NOT NULL,
    "comment" TEXT,
    "decided_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "approvals_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "audit_log" (
    "id" BIGSERIAL NOT NULL,
    "tenant_id" UUID,
    "actor_type" TEXT NOT NULL,
    "actor_id" TEXT,
    "action" TEXT NOT NULL,
    "target_type" TEXT,
    "target_id" TEXT,
    "details" JSONB NOT NULL DEFAULT '{}',
    "ip" TEXT,
    "request_id" TEXT,
    "prev_hash" TEXT,
    "hash" TEXT NOT NULL,
    "at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "audit_log_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "tenants_slug_key" ON "tenants"("slug");

-- CreateIndex
CREATE UNIQUE INDEX "users_tenant_id_email_key" ON "users"("tenant_id", "email");

-- CreateIndex
CREATE UNIQUE INDEX "refresh_tokens_token_hash_key" ON "refresh_tokens"("token_hash");

-- CreateIndex
CREATE INDEX "refresh_tokens_family_id_idx" ON "refresh_tokens"("family_id");

-- CreateIndex
CREATE UNIQUE INDEX "data_sources_tenant_id_name_key" ON "data_sources"("tenant_id", "name");

-- CreateIndex
CREATE UNIQUE INDEX "api_keys_prefix_key" ON "api_keys"("prefix");

-- CreateIndex
CREATE INDEX "idempotency_records_expires_at_idx" ON "idempotency_records"("expires_at");

-- CreateIndex
CREATE UNIQUE INDEX "idempotency_records_tenant_id_source_id_key_key" ON "idempotency_records"("tenant_id", "source_id", "key");

-- CreateIndex
CREATE INDEX "raw_events_tenant_id_status_received_at_idx" ON "raw_events"("tenant_id", "status", "received_at");

-- CreateIndex
CREATE INDEX "raw_events_tenant_id_source_id_received_at_idx" ON "raw_events"("tenant_id", "source_id", "received_at");

-- CreateIndex
CREATE INDEX "normalized_events_tenant_id_event_time_idx" ON "normalized_events"("tenant_id", "event_time");

-- CreateIndex
CREATE INDEX "normalized_events_tenant_id_semantic_key_event_time_idx" ON "normalized_events"("tenant_id", "semantic_key", "event_time");

-- CreateIndex
CREATE INDEX "normalized_events_tenant_id_asset_id_event_time_idx" ON "normalized_events"("tenant_id", "asset_id", "event_time");

-- CreateIndex
CREATE INDEX "normalized_events_tenant_id_actor_identity_id_event_time_idx" ON "normalized_events"("tenant_id", "actor_identity_id", "event_time");

-- CreateIndex
CREATE INDEX "normalized_events_tenant_id_process_guid_idx" ON "normalized_events"("tenant_id", "process_guid");

-- CreateIndex
CREATE UNIQUE INDEX "normalized_events_tenant_id_raw_event_id_key" ON "normalized_events"("tenant_id", "raw_event_id");

-- CreateIndex
CREATE INDEX "outbox_events_status_available_at_idx" ON "outbox_events"("status", "available_at");

-- CreateIndex
CREATE INDEX "outbox_events_tenant_id_aggregate_type_aggregate_id_idx" ON "outbox_events"("tenant_id", "aggregate_type", "aggregate_id");

-- CreateIndex
CREATE INDEX "dead_letters_queue_created_at_idx" ON "dead_letters"("queue", "created_at");

-- CreateIndex
CREATE INDEX "identities_tenant_id_domain_name_idx" ON "identities"("tenant_id", "domain", "name");

-- CreateIndex
CREATE UNIQUE INDEX "identities_tenant_id_sid_key" ON "identities"("tenant_id", "sid");

-- CreateIndex
CREATE INDEX "identity_aliases_tenant_id_alias_idx" ON "identity_aliases"("tenant_id", "alias");

-- CreateIndex
CREATE UNIQUE INDEX "identity_aliases_tenant_id_alias_identity_id_key" ON "identity_aliases"("tenant_id", "alias", "identity_id");

-- CreateIndex
CREATE UNIQUE INDEX "groups_tenant_id_domain_name_key" ON "groups"("tenant_id", "domain", "name");

-- CreateIndex
CREATE INDEX "group_memberships_tenant_id_group_id_idx" ON "group_memberships"("tenant_id", "group_id");

-- CreateIndex
CREATE INDEX "group_memberships_tenant_id_identity_id_idx" ON "group_memberships"("tenant_id", "identity_id");

-- CreateIndex
CREATE INDEX "assets_tenant_id_hostname_idx" ON "assets"("tenant_id", "hostname");

-- CreateIndex
CREATE INDEX "assets_tenant_id_fqdn_idx" ON "assets"("tenant_id", "fqdn");

-- CreateIndex
CREATE INDEX "ip_assignments_tenant_id_ip_valid_from_idx" ON "ip_assignments"("tenant_id", "ip", "valid_from");

-- CreateIndex
CREATE INDEX "local_admins_tenant_id_asset_id_idx" ON "local_admins"("tenant_id", "asset_id");

-- CreateIndex
CREATE UNIQUE INDEX "network_reachability_tenant_id_from_zone_to_zone_key" ON "network_reachability"("tenant_id", "from_zone", "to_zone");

-- CreateIndex
CREATE UNIQUE INDEX "vulnerabilities_cve_key" ON "vulnerabilities"("cve");

-- CreateIndex
CREATE UNIQUE INDEX "asset_vulnerabilities_tenant_id_asset_id_vulnerability_id_key" ON "asset_vulnerabilities"("tenant_id", "asset_id", "vulnerability_id");

-- CreateIndex
CREATE INDEX "correlation_states_expires_at_idx" ON "correlation_states"("expires_at");

-- CreateIndex
CREATE UNIQUE INDEX "correlation_states_tenant_id_rule_id_group_key_key" ON "correlation_states"("tenant_id", "rule_id", "group_key");

-- CreateIndex
CREATE INDEX "correlation_matches_tenant_id_incident_id_idx" ON "correlation_matches"("tenant_id", "incident_id");

-- CreateIndex
CREATE UNIQUE INDEX "correlation_matches_tenant_id_match_key_key" ON "correlation_matches"("tenant_id", "match_key");

-- CreateIndex
CREATE INDEX "incidents_tenant_id_status_last_seen_idx" ON "incidents"("tenant_id", "status", "last_seen");

-- CreateIndex
CREATE UNIQUE INDEX "incidents_tenant_id_number_key" ON "incidents"("tenant_id", "number");

-- CreateIndex
CREATE INDEX "incident_events_tenant_id_event_id_idx" ON "incident_events"("tenant_id", "event_id");

-- CreateIndex
CREATE INDEX "incident_evidence_incident_id_idx" ON "incident_evidence"("incident_id");

-- CreateIndex
CREATE INDEX "incident_entities_tenant_id_entity_type_entity_id_idx" ON "incident_entities"("tenant_id", "entity_type", "entity_id");

-- CreateIndex
CREATE INDEX "incident_transitions_incident_id_at_idx" ON "incident_transitions"("incident_id", "at");

-- CreateIndex
CREATE INDEX "risk_scores_tenant_id_incident_id_computed_at_idx" ON "risk_scores"("tenant_id", "incident_id", "computed_at");

-- CreateIndex
CREATE UNIQUE INDEX "risk_scores_tenant_id_incident_id_inputs_hash_key" ON "risk_scores"("tenant_id", "incident_id", "inputs_hash");

-- CreateIndex
CREATE INDEX "attack_path_results_tenant_id_incident_id_kind_computed_at_idx" ON "attack_path_results"("tenant_id", "incident_id", "kind", "computed_at");

-- CreateIndex
CREATE INDEX "ai_outputs_tenant_id_incident_id_kind_created_at_idx" ON "ai_outputs"("tenant_id", "incident_id", "kind", "created_at");

-- CreateIndex
CREATE INDEX "response_actions_tenant_id_incident_id_idx" ON "response_actions"("tenant_id", "incident_id");

-- CreateIndex
CREATE INDEX "response_actions_tenant_id_status_idx" ON "response_actions"("tenant_id", "status");

-- CreateIndex
CREATE UNIQUE INDEX "response_actions_tenant_id_idempotency_key_key" ON "response_actions"("tenant_id", "idempotency_key");

-- CreateIndex
CREATE UNIQUE INDEX "approvals_action_id_decided_by_key" ON "approvals"("action_id", "decided_by");

-- CreateIndex
CREATE INDEX "audit_log_tenant_id_at_idx" ON "audit_log"("tenant_id", "at");

-- AddForeignKey
ALTER TABLE "users" ADD CONSTRAINT "users_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "refresh_tokens" ADD CONSTRAINT "refresh_tokens_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "data_sources" ADD CONSTRAINT "data_sources_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "api_keys" ADD CONSTRAINT "api_keys_source_id_fkey" FOREIGN KEY ("source_id") REFERENCES "data_sources"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "normalized_events" ADD CONSTRAINT "normalized_events_raw_event_id_fkey" FOREIGN KEY ("raw_event_id") REFERENCES "raw_events"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "identity_aliases" ADD CONSTRAINT "identity_aliases_identity_id_fkey" FOREIGN KEY ("identity_id") REFERENCES "identities"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "group_memberships" ADD CONSTRAINT "group_memberships_group_id_fkey" FOREIGN KEY ("group_id") REFERENCES "groups"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "group_memberships" ADD CONSTRAINT "group_memberships_identity_id_fkey" FOREIGN KEY ("identity_id") REFERENCES "identities"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "group_memberships" ADD CONSTRAINT "group_memberships_member_group_id_fkey" FOREIGN KEY ("member_group_id") REFERENCES "groups"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ip_assignments" ADD CONSTRAINT "ip_assignments_asset_id_fkey" FOREIGN KEY ("asset_id") REFERENCES "assets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "asset_vulnerabilities" ADD CONSTRAINT "asset_vulnerabilities_asset_id_fkey" FOREIGN KEY ("asset_id") REFERENCES "assets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "asset_vulnerabilities" ADD CONSTRAINT "asset_vulnerabilities_vulnerability_id_fkey" FOREIGN KEY ("vulnerability_id") REFERENCES "vulnerabilities"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "incident_events" ADD CONSTRAINT "incident_events_incident_id_fkey" FOREIGN KEY ("incident_id") REFERENCES "incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "incident_evidence" ADD CONSTRAINT "incident_evidence_incident_id_fkey" FOREIGN KEY ("incident_id") REFERENCES "incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "incident_entities" ADD CONSTRAINT "incident_entities_incident_id_fkey" FOREIGN KEY ("incident_id") REFERENCES "incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "incident_transitions" ADD CONSTRAINT "incident_transitions_incident_id_fkey" FOREIGN KEY ("incident_id") REFERENCES "incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "incident_notes" ADD CONSTRAINT "incident_notes_incident_id_fkey" FOREIGN KEY ("incident_id") REFERENCES "incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "approvals" ADD CONSTRAINT "approvals_action_id_fkey" FOREIGN KEY ("action_id") REFERENCES "response_actions"("id") ON DELETE CASCADE ON UPDATE CASCADE;
