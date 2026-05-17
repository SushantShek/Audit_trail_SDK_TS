/**
 * Audit Trail — Core Type Definitions
 *
 * These types define the canonical shape of every audit event in the system.
 * All services MUST use these types via the Audit SDK; hand-rolled events
 * will be rejected by the schema validator in the Kinesis consumer.
 */

// ─── Event Classification ───────────────────────────────────────────────────

export enum EventClass {
  /** Trade execution, fund transfers — synchronous capture, blocks caller */
  CRITICAL = 'CRITICAL',
  /** Login, profile view, report generation — async, at-least-once */
  STANDARD = 'STANDARD',
  /** Batch reconciliation, ETL — batched, eventual consistency */
  BULK = 'BULK',
}

export enum ActorType {
  CLIENT = 'CLIENT',
  OPERATOR = 'OPERATOR',
  SERVICE = 'SERVICE',
  SYSTEM = 'SYSTEM',
}

export enum AuthMethod {
  JWT = 'JWT',
  MTLS = 'MTLS',
  API_KEY = 'API_KEY',
  ASSUMED_ROLE = 'ASSUMED_ROLE',
}

export enum AuthDecision {
  ALLOW = 'ALLOW',
  DENY = 'DENY',
  DENY_EXPLICIT = 'DENY_EXPLICIT',
}

export enum FieldClassification {
  PUBLIC = 'PUBLIC',
  INTERNAL = 'INTERNAL',
  CONFIDENTIAL = 'CONFIDENTIAL',
  RESTRICTED = 'RESTRICTED',
}

// ─── Permission Snapshot ────────────────────────────────────────────────────

export interface DelegationLink {
  delegatorId: string;
  delegateeId: string;
  mechanism: 'STS_ASSUME' | 'OAUTH_DELEGATION' | 'IMPERSONATION';
  constraints: Record<string, string>;
}

export interface PermissionSnapshot {
  actorId: string;
  actorType: ActorType;
  sessionId: string;

  authMethod: AuthMethod;
  authenticatedAt: string;

  effectiveRoles: string[];
  effectivePermissions: string[];
  permissionSource: string;

  delegationChain?: DelegationLink[];
  consentReference?: string;

  action: string;
  resource: string;
  decision: AuthDecision;
  evaluatedPolicies: string[];
}

// ─── Audit Event ────────────────────────────────────────────────────────────

export interface AuditEventMetadata {
  correlationId: string;
  traceId?: string;
  spanId?: string;
  sourceService: string;
  sourceVersion: string;
  environment: string;
  region: string;
}

export interface EncryptedField {
  ciphertext: string;
  keyId: string;
  algorithm: 'AES-256-GCM';
  iv: string;
  tag: string;
}

/**
 * A field that may be either plaintext or encrypted, depending on its
 * classification. At write time, the SDK encrypts CONFIDENTIAL and RESTRICTED
 * fields automatically.
 */
export type Protectable<T> = T | EncryptedField;

export interface AuditEvent {
  /** Globally unique event identifier */
  eventId: string;

  /** ISO-8601 timestamp with microsecond precision */
  timestamp: string;

  /** Event classification driving delivery guarantees */
  eventClass: EventClass;

  /** Human-readable event type, e.g. "trade:execute" */
  eventType: string;

  /** Frozen permission context at the moment of the action */
  permission: PermissionSnapshot;

  /** Event metadata for tracing and correlation */
  metadata: AuditEventMetadata;

  /** Domain-specific payload — fields may be encrypted */
  payload: Record<string, Protectable<unknown>>;

  /** SHA-256 hash of the canonical event content */
  contentHash: string;

  /** Hash of the previous event in this partition (hash chain) */
  previousHash: string;

  /** Encrypted data key for this event's protected fields */
  encryptedDataKey?: string;

  /** KMS key ARN used to wrap the data key */
  kmsKeyArn?: string;
}

// ─── SDK Configuration ──────────────────────────────────────────────────────

export interface AuditClientConfig {
  /** Kinesis stream name */
  streamName: string;

  /** AWS region */
  region: string;

  /** Service identity for metadata */
  serviceName: string;
  serviceVersion: string;

  /** Ring buffer capacity (default: 10000) */
  bufferCapacity?: number;

  /** Flush interval in milliseconds (default: 100) */
  flushIntervalMs?: number;

  /** Max batch size for Kinesis PutRecords (default: 500, max: 500) */
  maxBatchSize?: number;

  /** SQS fallback queue URL for dead-lettering */
  fallbackQueueUrl: string;

  /** KMS key ARN for field-level encryption */
  kmsKeyArn: string;

  /** Fields that should be encrypted (dot-notation paths) */
  encryptedFields: string[];

  /** Circuit breaker: consecutive failures before opening (default: 5) */
  circuitBreakerThreshold?: number;

  /** Circuit breaker: ms before half-open attempt (default: 30000) */
  circuitBreakerResetMs?: number;

  /** Environment tag */
  environment: string;
}

// ─── Emitter Results ────────────────────────────────────────────────────────

export interface EmitResult {
  success: boolean;
  eventId: string;
  sequenceNumber?: string;
  shardId?: string;
  fallback?: 'SQS' | 'DLQ';
  error?: Error;
}

export interface FlushResult {
  total: number;
  succeeded: number;
  failed: number;
  fallbackCount: number;
  results: EmitResult[];
}

// ─── SOC / CEF ──────────────────────────────────────────────────────────────

export interface CEFEvent {
  version: 0;
  deviceVendor: string;
  deviceProduct: string;
  deviceVersion: string;
  signatureId: string;
  name: string;
  severity: 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10;
  extensions: Record<string, string | number>;
}
