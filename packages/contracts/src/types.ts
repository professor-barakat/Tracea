// Hand-written to mirror schemas/*.json. test/types.test.ts checks fixtures against both.

export type Uuid = string;
export type UtcTimestamp = string;
export type Resolution = 'resolved' | 'unresolved' | 'ambiguous' | 'unknown';

export interface IngestionItem {
  vendor_event_id?: string;
  event_time?: string;
  content_type?: 'application/json';
  payload: Record<string, unknown>;
}
export interface SingleEnvelope {
  schema_version: '1.0';
  sent_at?: string;
  event: IngestionItem;
}
export interface BatchEnvelope {
  schema_version: '1.0';
  batch_id: string;
  sent_at?: string;
  events: IngestionItem[];
}
export type IngestionEnvelope = SingleEnvelope | BatchEnvelope;
export const isBatch = (e: IngestionEnvelope): e is BatchEnvelope => 'events' in e;

export type SourceType =
  | 'edr'
  | 'windows_security'
  | 'powershell'
  | 'windows_system'
  | 'ids'
  | 'ndr'
  | 'siem'
  | 'ad'
  | 'vulnerability'
  | 'other';

export type EventCategory =
  | 'process'
  | 'network'
  | 'authentication'
  | 'account_change'
  | 'group_change'
  | 'file'
  | 'registry'
  | 'dns'
  | 'script'
  | 'service'
  | 'share_access'
  | 'kerberos'
  | 'remote_thread'
  | 'credential_access'
  | 'wmi'
  | 'scheduled_task'
  | 'audit_policy'
  | 'detection'
  | 'vulnerability'
  | 'other';

export type SeverityLabel = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface IdentityRef {
  name: string | null;
  domain: string | null;
  sid: string | null;
  upn?: string | null;
  kind?: 'user' | 'computer' | 'service' | 'builtin' | 'unknown' | null;
  identity_id?: Uuid | null;
  resolution: Resolution;
}
export interface HostRef {
  hostname: string | null;
  fqdn?: string | null;
  ip?: string | null;
  agent_id?: string | null;
  asset_id?: Uuid | null;
  resolution: Resolution;
}
export interface EndpointRef {
  ip?: string | null;
  port?: number | null;
  hostname?: string | null;
  asset_id?: Uuid | null;
  resolution?: Resolution;
}
export interface ProcessRef {
  guid?: string | null;
  pid?: number | null;
  image?: string | null;
  name?: string | null;
  command_line?: string | null;
  integrity_level?: string | null;
  hashes?: Record<string, string>;
  user?: string | null;
  parent?: {
    guid?: string | null;
    pid?: number | null;
    image?: string | null;
    name?: string | null;
    command_line?: string | null;
  } | null;
}
export interface TechniqueRef {
  technique_id: string;
  name?: string | null;
  tactics: string[];
  confidence: number;
  source: 'mapping_table' | 'vendor' | 'rule' | 'analyst';
  mapping_id?: string | null;
}

export interface NormalizedEvent {
  schema_version: '1.0';
  event_id: Uuid;
  tenant_id: Uuid;
  source_id: Uuid;
  source_type: SourceType;
  vendor: { name: string; product: string; event_code: string | null; vendor_event_id?: string | null };
  event_time: UtcTimestamp;
  received_at: UtcTimestamp;
  normalized_at: UtcTimestamp;
  category: EventCategory;
  action: string;
  outcome: 'success' | 'failure' | 'unknown';
  severity: { score: number; label: SeverityLabel; vendor_value?: string | number | null };
  confidence: number;
  actor: { identity: IdentityRef | null; logon_id?: string | null };
  target_identity?: IdentityRef | null;
  host: HostRef;
  src?: EndpointRef | null;
  dst?: EndpointRef | null;
  process?: ProcessRef | null;
  file?: { path?: string | null; name?: string | null; operation?: string | null } | null;
  registry?: { key?: string | null; value?: string | null; data?: string | null; operation?: string | null } | null;
  network?: {
    protocol?: string | null;
    service?: string | null;
    direction?: 'inbound' | 'outbound' | 'internal' | 'unknown' | null;
    bytes_out?: number | null;
    bytes_in?: number | null;
    duration_ms?: number | null;
    conn_state?: string | null;
  } | null;
  dns?: { query?: string | null; answers?: string[]; rcode?: string | null } | null;
  auth?: {
    logon_type?: number | null;
    logon_id?: string | null;
    auth_package?: string | null;
    elevated?: boolean | null;
    privileges?: string[];
    service_name?: string | null;
    ticket_encryption?: string | null;
    failure_reason?: string | null;
  } | null;
  group?: { name?: string | null; sid?: string | null; domain?: string | null } | null;
  service?: { name?: string | null; image?: string | null; start_type?: string | null; account?: string | null } | null;
  script?: {
    text?: string | null;
    length?: number | null;
    truncated?: boolean;
    script_block_id?: string | null;
  } | null;
  technique_refs: TechniqueRef[];
  duplicate_of?: Uuid | null;
  provenance: {
    raw_event_id: Uuid;
    normalizer: string;
    normalizer_version: string;
    mapping_version: string;
    time_field?: string | null;
    original_event_time?: string | null;
    ingestion_batch_id?: string | null;
  };
  unmapped: Record<string, unknown>;
  redactions: { field: string; reason: 'credential' | 'secret' | 'token' | 'pii' }[];
}

export type NodeLabel =
  'Identity' | 'Asset' | 'Group' | 'Process' | 'Incident' | 'Technique' | 'Vulnerability' | 'IpAddress' | 'NetworkZone';
export type EdgeType =
  | 'LOGGED_ON_TO'
  | 'AUTHENTICATED_TO'
  | 'ADMIN_TO'
  | 'MEMBER_OF'
  | 'HAS_SESSION'
  | 'CONNECTED_TO'
  | 'EXECUTED_ON'
  | 'SPAWNED'
  | 'CAN_REACH'
  | 'HAS_VULNERABILITY'
  | 'ASSIGNED_IP'
  | 'IN_ZONE'
  | 'INVOLVES'
  | 'USES_TECHNIQUE'
  | 'CREATED_ACCOUNT';
export type EvidenceClass = 'OBSERVED' | 'INFERRED' | 'POTENTIAL' | 'UNKNOWN';

export interface GraphNodeRef {
  label: NodeLabel;
  id: Uuid;
}
export interface GraphNode extends GraphNodeRef {
  properties?: Record<string, string | number | boolean | null | unknown[]>;
}
export interface GraphEdge {
  type: EdgeType;
  from: GraphNodeRef;
  to: GraphNodeRef;
  evidence_class: EvidenceClass;
  confidence?: number;
  first_seen: string;
  last_seen: string;
  valid_until?: string | null;
  evidence_refs: string[];
  derivation?: string | null;
}
export interface GraphProjectionCommand {
  schema_version: '1.0';
  command_id: Uuid;
  tenant_id: Uuid;
  projection_version: number;
  issued_at: string;
  kind: 'upsert_node' | 'upsert_edge' | 'retire_edge' | 'delete_node' | 'rebuild_tenant';
  node?: GraphNode;
  edge?: GraphEdge;
}
