/**
 * AuditClient — Public API for the Audit Trail SDK.
 *
 * This is the single entry point that every service embeds. It orchestrates:
 *   - Event enrichment (correlation, timestamp, actor context)
 *   - Field-level encryption of PII/sensitive fields
 *   - Hash chaining for tamper evidence
 *   - Buffered, reliable delivery to Kinesis
 *   - Circuit-breaker-protected fallback to SQS
 *
 * Usage:
 *   const audit = new AuditClient({ ...config }, { kinesis, sqs, kms });
 *   await audit.start();
 *
 *   // Fire-and-forget (STANDARD/BULK events)
 *   audit.capture({
 *     eventType: 'portfolio:view',
 *     eventClass: EventClass.STANDARD,
 *     permission: { ...snapshot },
 *     payload: { portfolioId: '12345' },
 *   });
 *
 *   // Synchronous capture (CRITICAL events — blocks until flushed)
 *   await audit.captureSync({
 *     eventType: 'trade:execute',
 *     eventClass: EventClass.CRITICAL,
 *     permission: { ...snapshot },
 *     payload: { tradeId: 'T-9876', amount: 150000 },
 *   });
 *
 *   // Graceful shutdown
 *   await audit.shutdown();
 */

import { randomUUID } from 'crypto';
import {
  AuditEvent,
  AuditEventMetadata,
  AuditClientConfig,
  EventClass,
  PermissionSnapshot,
  EmitResult,
  FlushResult,
} from '../types/audit-event.types';
import { WriteAheadBuffer } from './write-ahead-buffer';
import { CircuitBreaker, CircuitState } from './circuit-breaker';
import { KinesisEmitter, KinesisClient, SQSClient } from '../infrastructure/kinesis-emitter';
import { FieldEncryptor, KMSProvider } from '../security/field-encryptor';
import { HashChainTracker } from '../security/hash-chain';

// Re-export CircuitState so consumers don't need a separate import
export { CircuitState };

// ─── Input Types ────────────────────────────────────────────────────────────

export interface CaptureInput {
  eventType: string;
  eventClass: EventClass;
  permission: PermissionSnapshot;
  payload: Record<string, unknown>;
  correlationId?: string;
  traceId?: string;
  spanId?: string;
}

export interface AuditClientDependencies {
  kinesis: KinesisClient;
  sqs: SQSClient;
  kms: KMSProvider;
}

// ─── AuditClient ────────────────────────────────────────────────────────────

export class AuditClient {
  private readonly config: AuditClientConfig;
  private readonly buffer: WriteAheadBuffer;
  private readonly circuitBreaker: CircuitBreaker;
  private readonly emitter: KinesisEmitter;
  private readonly encryptor: FieldEncryptor;
  private readonly hashChain: HashChainTracker;
  private readonly metadata: Omit<AuditEventMetadata, 'correlationId' | 'traceId' | 'spanId'>;

  private started = false;

  constructor(config: AuditClientConfig, deps: AuditClientDependencies) {
    this.config = config;

    // Initialize metadata template
    this.metadata = {
      sourceService: config.serviceName,
      sourceVersion: config.serviceVersion,
      environment: config.environment,
      region: config.region,
    };

    // Initialize circuit breaker
    this.circuitBreaker = new CircuitBreaker({
      failureThreshold: config.circuitBreakerThreshold ?? 5,
      resetTimeoutMs: config.circuitBreakerResetMs ?? 30_000,
      onStateChange: (from, to, stats) => {
        console.warn(
          `[AuditClient] Circuit breaker: ${from} → ${to} ` +
            `(failures=${stats.consecutiveFailures})`,
        );
        // In production: emit CloudWatch metric
      },
    });

    // Initialize Kinesis emitter
    this.emitter = new KinesisEmitter({
      streamName: config.streamName,
      kinesis: deps.kinesis,
      sqs: deps.sqs,
      fallbackQueueUrl: config.fallbackQueueUrl,
      maxBatchSize: config.maxBatchSize ?? 500,
      circuitBreaker: this.circuitBreaker,
    });

    // Initialize field encryptor
    this.encryptor = new FieldEncryptor({
      kmsKeyArn: config.kmsKeyArn,
      kmsProvider: deps.kms,
      encryptedFieldPaths: config.encryptedFields,
    });

    // Initialize hash chain tracker
    this.hashChain = new HashChainTracker();

    // Initialize write-ahead buffer
    this.buffer = new WriteAheadBuffer(
      config.bufferCapacity ?? 10_000,
      config.maxBatchSize ?? 500,
      config.flushIntervalMs ?? 100,
    );

    // Wire the buffer's flush to the emitter
    this.buffer.onFlush(async (events) => {
      const result = await this.emitter.emit(events);
      if (result.failed > 0) {
        console.error(
          `[AuditClient] Flush completed with ${result.failed} failed events ` +
            `(${result.fallbackCount} sent to fallback)`,
        );
      }
    });
  }

  /**
   * Start the audit client (begins the periodic flush timer).
   */
  async start(): Promise<void> {
    if (this.started) return;
    this.buffer.start();
    this.started = true;
    console.info(
      `[AuditClient] Started for ${this.config.serviceName}@${this.config.serviceVersion} ` +
        `→ ${this.config.streamName}`,
    );
  }

  /**
   * Capture an audit event (fire-and-forget for STANDARD/BULK events).
   *
   * Returns true if the event was accepted into the buffer.
   * Returns false if the buffer was full and the event was dropped (STANDARD/BULK only).
   *
   * For CRITICAL events, use captureSync() instead.
   */
  async capture(input: CaptureInput): Promise<boolean> {
    this.ensureStarted();
    const event = await this.buildEvent(input);
    return this.buffer.enqueue(event);
  }

  /**
   * Capture a CRITICAL audit event synchronously.
   *
   * Blocks until the event is flushed to Kinesis (or the fallback queue).
   * Adds ~5-15ms p99 latency to the calling thread.
   *
   * Throws if the event class is not CRITICAL.
   */
  async captureSync(input: CaptureInput): Promise<void> {
    this.ensureStarted();
    if (input.eventClass !== EventClass.CRITICAL) {
      throw new Error(
        'captureSync() is reserved for CRITICAL events. Use capture() for STANDARD/BULK.',
      );
    }
    const event = await this.buildEvent(input);
    await this.buffer.enqueueSync(event);
  }

  /**
   * Manually trigger a flush of all buffered events.
   */
  async flush(): Promise<void> {
    await this.buffer.flush();
  }

  /**
   * Graceful shutdown: flush remaining events, clear encryption cache.
   */
  async shutdown(): Promise<void> {
    console.info('[AuditClient] Shutting down...');
    await this.buffer.stop();
    this.encryptor.clearCache();
    this.started = false;
    console.info(
      `[AuditClient] Shutdown complete. Buffer stats: ${JSON.stringify(this.buffer.getStats())}`,
    );
  }

  /**
   * Get operational statistics.
   */
  getStats(): {
    buffer: ReturnType<WriteAheadBuffer['getStats']>;
    circuitBreaker: ReturnType<CircuitBreaker['getStats']>;
    hashChains: number;
  } {
    return {
      buffer: this.buffer.getStats(),
      circuitBreaker: this.circuitBreaker.getStats(),
      hashChains: this.hashChain.getActiveChainCount(),
    };
  }

  // ─── Private ────────────────────────────────────────────────────────────

  private async buildEvent(input: CaptureInput): Promise<AuditEvent> {
    const eventId = `evt_${randomUUID().replace(/-/g, '')}`;
    const timestamp = new Date().toISOString();

    // Step 1: Encrypt sensitive fields in the payload
    const { encryptedPayload, encryptedDataKey, kmsKeyArn } =
      await this.encryptor.encryptFields(input.payload);

    // Step 2: Build the event (without hash — hash chain will add it)
    const partialEvent = {
      eventId,
      timestamp,
      eventClass: input.eventClass,
      eventType: input.eventType,
      permission: input.permission,
      metadata: {
        ...this.metadata,
        correlationId: input.correlationId ?? randomUUID(),
        traceId: input.traceId,
        spanId: input.spanId,
      },
      payload: encryptedPayload,
      encryptedDataKey,
      kmsKeyArn,
    };

    // Step 3: Apply hash chain (computes contentHash and previousHash)
    const partitionKey = `${input.permission.actorId}:${timestamp.slice(0, 16)}`;
    const event = this.hashChain.applyChain(
      partialEvent as Omit<AuditEvent, 'contentHash' | 'previousHash'>,
      partitionKey,
    );

    return event;
  }

  private ensureStarted(): void {
    if (!this.started) {
      throw new Error(
        'AuditClient has not been started. Call await audit.start() first.',
      );
    }
  }
}
