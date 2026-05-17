/**
 * KinesisEmitter — Batched delivery of audit events to Kinesis Data Streams.
 *
 * Responsibilities:
 *   - Batch PutRecords calls (up to 500 records per call, Kinesis limit)
 *   - Retry with exponential backoff + jitter on partial failures
 *   - Route to SQS fallback when the circuit breaker is open
 *   - Partition key selection for even shard distribution
 */

import {
  AuditEvent,
  EmitResult,
  FlushResult,
} from '../types/audit-event.types';
import { CircuitBreaker } from '../core/circuit-breaker';

// ─── AWS SDK Interfaces (abstracted for testability) ────────────────────────

export interface KinesisRecord {
  Data: string;       // Base64-encoded JSON
  PartitionKey: string;
}

export interface PutRecordsInput {
  StreamName: string;
  Records: KinesisRecord[];
}

export interface PutRecordsResultEntry {
  SequenceNumber?: string;
  ShardId?: string;
  ErrorCode?: string;
  ErrorMessage?: string;
}

export interface PutRecordsOutput {
  FailedRecordCount: number;
  Records: PutRecordsResultEntry[];
}

export interface KinesisClient {
  putRecords(input: PutRecordsInput): Promise<PutRecordsOutput>;
}

export interface SQSClient {
  sendMessageBatch(
    queueUrl: string,
    messages: Array<{ id: string; body: string }>,
  ): Promise<void>;
}

// ─── Emitter Configuration ──────────────────────────────────────────────────

export interface KinesisEmitterConfig {
  streamName: string;
  kinesis: KinesisClient;
  sqs: SQSClient;
  fallbackQueueUrl: string;
  maxBatchSize?: number;      // Default: 500 (Kinesis limit)
  maxRetries?: number;        // Default: 3
  baseRetryDelayMs?: number;  // Default: 100
  circuitBreaker: CircuitBreaker;
}

// ─── Helpers ────────────────────────────────────────────────────────────────

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function jitter(baseMs: number): number {
  return baseMs + Math.random() * baseMs;
}

/**
 * Derive a partition key that distributes events evenly across shards
 * while preserving per-tenant ordering.
 */
function derivePartitionKey(event: AuditEvent): string {
  const tenantId = event.permission.actorId;
  const timeBucket = event.timestamp.slice(0, 16); // minute-level bucketing
  return `${tenantId}:${timeBucket}`;
}

// ─── KinesisEmitter ─────────────────────────────────────────────────────────

export class KinesisEmitter {
  private readonly config: Required<KinesisEmitterConfig>;

  constructor(config: KinesisEmitterConfig) {
    this.config = {
      maxBatchSize: 500,
      maxRetries: 3,
      baseRetryDelayMs: 100,
      ...config,
    };
  }

  /**
   * Emit a batch of audit events to Kinesis.
   *
   * Events are chunked into sub-batches of maxBatchSize and sent via
   * PutRecords. Partial failures are retried. If the circuit breaker
   * is open, events go directly to the SQS fallback.
   */
  async emit(events: AuditEvent[]): Promise<FlushResult> {
    const results: EmitResult[] = [];
    const chunks = this.chunk(events, this.config.maxBatchSize);

    for (const chunk of chunks) {
      const chunkResults = await this.emitChunk(chunk);
      results.push(...chunkResults);
    }

    const succeeded = results.filter((r) => r.success).length;
    const failed = results.filter((r) => !r.success && !r.fallback).length;
    const fallbackCount = results.filter((r) => r.fallback).length;

    return {
      total: results.length,
      succeeded,
      failed,
      fallbackCount,
      results,
    };
  }

  // ─── Private ────────────────────────────────────────────────────────────

  private async emitChunk(events: AuditEvent[]): Promise<EmitResult[]> {
    // Check circuit breaker
    if (!this.config.circuitBreaker.isCallPermitted()) {
      return this.fallbackToSQS(events);
    }

    const records: KinesisRecord[] = events.map((event) => ({
      Data: Buffer.from(JSON.stringify(event)).toString('base64'),
      PartitionKey: derivePartitionKey(event),
    }));

    let remainingRecords = records;
    let remainingEvents = events;
    const results: EmitResult[] = new Array(events.length);

    for (let attempt = 0; attempt <= this.config.maxRetries; attempt++) {
      try {
        const outcome = await this.config.circuitBreaker.execute(async () =>
          this.config.kinesis.putRecords({
            StreamName: this.config.streamName,
            Records: remainingRecords,
          }),
        );

        if (!outcome.executed) {
          // Circuit breaker opened mid-flight
          return this.fallbackToSQS(remainingEvents);
        }

        const response = outcome.result;

        // Process results
        const failedRecords: KinesisRecord[] = [];
        const failedEvents: AuditEvent[] = [];

        response.Records.forEach((entry, i) => {
          const currentEvent = remainingEvents[i] as AuditEvent;
          const currentRecord = remainingRecords[i] as KinesisRecord;
          const eventIndex = events.indexOf(currentEvent);

          if (entry.ErrorCode) {
            failedRecords.push(currentRecord);
            failedEvents.push(currentEvent);
          } else {
            results[eventIndex] = {
              success: true,
              eventId: currentEvent.eventId,
              sequenceNumber: entry.SequenceNumber,
              shardId: entry.ShardId,
            };
          }
        });

        if (failedRecords.length === 0) break;

        // Partial failure — retry only the failed records
        remainingRecords = failedRecords;
        remainingEvents = failedEvents;

        if (attempt < this.config.maxRetries) {
          const delay = jitter(
            this.config.baseRetryDelayMs * Math.pow(2, attempt),
          );
          await sleep(delay);
        }
      } catch (error) {
        // Total failure — retry entire batch or fallback
        if (attempt === this.config.maxRetries) {
          const fallbackResults = await this.fallbackToSQS(remainingEvents);
          fallbackResults.forEach((fr, i) => {
            const currentEvent = remainingEvents[i] as AuditEvent;
            const eventIndex = events.indexOf(currentEvent);
            results[eventIndex] = fr;
          });
          break;
        }

        const delay = jitter(
          this.config.baseRetryDelayMs * Math.pow(2, attempt),
        );
        await sleep(delay);
      }
    }

    // Any remaining events that weren't resolved go to fallback
    for (let i = 0; i < events.length; i++) {
      if (!results[i]) {
        const fallbackResults = await this.fallbackToSQS([events[i] as AuditEvent]);
        results[i] = fallbackResults[0] as EmitResult;
      }
    }

    return results;
  }

  private async fallbackToSQS(events: AuditEvent[]): Promise<EmitResult[]> {
    try {
      const messages = events.map((event) => ({
        id: event.eventId,
        body: JSON.stringify(event),
      }));

      // SQS SendMessageBatch supports max 10 per call
      const sqsChunks = this.chunk(messages, 10);
      for (const chunk of sqsChunks) {
        await this.config.sqs.sendMessageBatch(
          this.config.fallbackQueueUrl,
          chunk,
        );
      }

      return events.map((event) => ({
        success: true,
        eventId: event.eventId,
        fallback: 'SQS' as const,
      }));
    } catch (sqsError) {
      // Even SQS failed — this is a DLQ-level incident
      console.error(
        '[KinesisEmitter] CRITICAL: Both Kinesis and SQS failed. Events may be lost.',
        sqsError,
      );

      return events.map((event) => ({
        success: false,
        eventId: event.eventId,
        fallback: 'DLQ' as const,
        error: sqsError instanceof Error ? sqsError : new Error(String(sqsError)),
      }));
    }
  }

  private chunk<T>(arr: T[], size: number): T[][] {
    const chunks: T[][] = [];
    for (let i = 0; i < arr.length; i += size) {
      chunks.push(arr.slice(i, i + size));
    }
    return chunks;
  }
}
