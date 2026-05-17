/**
 * @module @finplatform/audit-trail-sdk
 *
 * Cloud-native audit trail SDK for financial platforms.
 *
 * Provides zero-loss, tamper-evident, field-encrypted event capture
 * with SOC/SIEM integration.
 */

// ─── Core ───────────────────────────────────────────────────────────────────
export { AuditClient } from './core/audit-client';
export type { CaptureInput, AuditClientDependencies } from './core/audit-client';
export { WriteAheadBuffer } from './core/write-ahead-buffer';
export type { BufferStats, FlushCallback } from './core/write-ahead-buffer';
export { CircuitBreaker, CircuitState } from './core/circuit-breaker';
export type { CircuitBreakerConfig, CircuitBreakerStats } from './core/circuit-breaker';

// ─── Types ───────────────────────────────────────────────────────────────────
export {
  EventClass,
  ActorType,
  AuthMethod,
  AuthDecision,
  FieldClassification,
} from './types/audit-event.types';
export type {
  AuditEvent,
  AuditEventMetadata,
  AuditClientConfig,
  PermissionSnapshot,
  DelegationLink,
  EncryptedField,
  Protectable,
  EmitResult,
  FlushResult,
  CEFEvent,
} from './types/audit-event.types';

// ─── Security ────────────────────────────────────────────────────────────────
export { FieldEncryptor } from './security/field-encryptor';
export type { KMSProvider, FieldEncryptorConfig, FieldSchema } from './security/field-encryptor';
export {
  HashChainTracker,
  computeContentHash,
  verifyChain,
  buildMerkleTree,
  computeMerkleRoot,
  generateMerkleProof,
} from './security/hash-chain';
export type { MerkleNode, ChainVerificationResult } from './security/hash-chain';

// ─── Infrastructure ──────────────────────────────────────────────────────────
export { KinesisEmitter } from './infrastructure/kinesis-emitter';
export type {
  KinesisEmitterConfig,
  KinesisClient,
  SQSClient,
} from './infrastructure/kinesis-emitter';

// ─── SOC ─────────────────────────────────────────────────────────────────────
export { CEFTransformer } from './soc/cef-transformer';
export type { SOCAnnotation } from './soc/cef-transformer';
