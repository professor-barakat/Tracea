// TRACEA Neo4j constraints and indexes (BE-03). Idempotent: safe to run on every start.
CREATE CONSTRAINT identity_id IF NOT EXISTS FOR (n:Identity) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT asset_id IF NOT EXISTS FOR (n:Asset) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT group_id IF NOT EXISTS FOR (n:Group) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT process_id IF NOT EXISTS FOR (n:Process) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT incident_id IF NOT EXISTS FOR (n:Incident) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT technique_id IF NOT EXISTS FOR (n:Technique) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT vulnerability_id IF NOT EXISTS FOR (n:Vulnerability) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT ip_id IF NOT EXISTS FOR (n:IpAddress) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT zone_id IF NOT EXISTS FOR (n:NetworkZone) REQUIRE n.id IS UNIQUE;

// Every node must carry its tenant.
CREATE CONSTRAINT identity_tenant IF NOT EXISTS FOR (n:Identity) REQUIRE n.tenant_id IS NOT NULL;
CREATE CONSTRAINT asset_tenant IF NOT EXISTS FOR (n:Asset) REQUIRE n.tenant_id IS NOT NULL;
CREATE CONSTRAINT group_tenant IF NOT EXISTS FOR (n:Group) REQUIRE n.tenant_id IS NOT NULL;
CREATE CONSTRAINT process_tenant IF NOT EXISTS FOR (n:Process) REQUIRE n.tenant_id IS NOT NULL;
CREATE CONSTRAINT incident_tenant IF NOT EXISTS FOR (n:Incident) REQUIRE n.tenant_id IS NOT NULL;

// Lookup indexes (attributes, not keys).
CREATE INDEX asset_tenant_hostname IF NOT EXISTS FOR (n:Asset) ON (n.tenant_id, n.hostname);
CREATE INDEX identity_tenant_name IF NOT EXISTS FOR (n:Identity) ON (n.tenant_id, n.name);
CREATE INDEX incident_tenant IF NOT EXISTS FOR (n:Incident) ON (n.tenant_id);
CREATE INDEX rel_evidence IF NOT EXISTS FOR ()-[r:ADMIN_TO]-() ON (r.evidence_class);
CREATE INDEX rel_auth_seen IF NOT EXISTS FOR ()-[r:AUTHENTICATED_TO]-() ON (r.last_seen);
