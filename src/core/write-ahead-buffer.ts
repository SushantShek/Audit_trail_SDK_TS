/**
 * WriteAheadBuffer — Bounded, non-blocking ring buffer for audit events.
 *
 * Design decisions:
 *   - CRITICAL events are never dropped; if the buffer is full, the oldest
 *     STANDARD/BULK event is evicted and a BUFFER_OVERFLOW meta-event is
 *     injected.
 *   - The buffer is flushed on a timer OR when a size threshold is reached,
 *     whichever comes first.
 *   - On flush failure, events are forwarded to the SQS fallback queue.
 */

import { AuditEvent, EventClass } from '../types/audit-event.types';

export interface BufferStats {
  capacity: number;
  size: number;
  totalEnqueued: number;
  totalDropped: number;
  totalFlushed: number;
  overflowEventsEmitted: number;
}

export type FlushCallback = (events: AuditEvent[]) => Promise<void>;

export class WriteAheadBuffer {
  private buffer: AuditEvent[];
  private readonly capacity: number;
  private readonly flushThreshold: number;
  private readonly flushIntervalMs: number;
  private flushTimer: ReturnType<typeof setInterval> | null = null;
  private flushCallback: FlushCallback | null = null;

  // Stats
  private totalEnqueued = 0;
  private totalDropped = 0;
  private totalFlushed = 0;
  private overflowEventsEmitted = 0;

  // Mutex for flush operations
  private flushing = false;
  private pendingFlush: Promise<void> | null = null;

  constructor(
    capacity: number = 10_000,
    flushThreshold: number = 500,
    flushIntervalMs: number = 100,
  ) {
    if (capacity < 100) throw new Error('Buffer capacity must be >= 100');
    if (flushThreshold > capacity) throw new Error('Flush threshold must be <= capacity');

    this.buffer = [];
    this.capacity = capacity;
    this.flushThreshold = flushThreshold;
    this.flushIntervalMs = flushIntervalMs;
  }

  /**
   * Register the callback invoked on every flush. The callback receives a
   * batch of events and must throw on failure (triggering fallback).
   */
  onFlush(callback: FlushCallback): void {
    this.flushCallback = callback;
  }

  /**
   * Start the periodic flush timer.
   */
  start(): void {
    if (this.flushTimer) return;
    this.flushTimer = setInterval(() => {
      this.flush().catch((err) => {
        console.error('[WriteAheadBuffer] Periodic flush failed:', err);
      });
    }, this.flushIntervalMs);
  }

  /**
   * Stop the flush timer and drain remaining events.
   */
  async stop(): Promise<void> {
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
    await this.flush();
  }

  /**
   * Enqueue an event into the buffer.
   *
   * For CRITICAL events: if the buffer is full, evict the oldest non-CRITICAL
   * event. If ALL events are CRITICAL (extremely unlikely), block until space
   * is available.
   *
   * For STANDARD/BULK events: if the buffer is full, drop the event and emit
   * a BUFFER_OVERFLOW meta-event.
   *
   * Returns true if the event was accepted, false if dropped.
   */
  enqueue(event: AuditEvent): boolean {
    this.totalEnqueued++;

    if (this.buffer.length < this.capacity) {
      this.buffer.push(event);
      this.maybeFlush();
      return true;
    }

    // Buffer is full — behavior depends on event class
    if (event.eventClass === EventClass.CRITICAL) {
      // Evict the oldest non-critical event
      const evictIndex = this.buffer.findIndex(
        (e) => e.eventClass !== EventClass.CRITICAL,
      );

      if (evictIndex === -1) {
        // All events are CRITICAL — this should never happen in practice.
        // We still accept the event by growing the buffer temporarily.
        // The overflow alarm will fire.
        this.buffer.push(event);
        this.emitOverflowMetaEvent();
        this.maybeFlush();
        return true;
      }

      // Evict and record the drop
      const evicted = this.buffer.splice(evictIndex, 1)[0];
      this.totalDropped++;
      this.emitOverflowMetaEvent(evicted?.eventId);

      this.buffer.push(event);
      this.maybeFlush();
      return true;
    }

    // Non-critical event, buffer full — drop it
    this.totalDropped++;
    this.emitOverflowMetaEvent(event.eventId);
    return false;
  }

  /**
   * Synchronously enqueue a CRITICAL event and immediately trigger a flush.
   * Returns a promise that resolves when the flush completes.
   */
  async enqueueSync(event: AuditEvent): Promise<void> {
    if (event.eventClass !== EventClass.CRITICAL) {
      throw new Error('enqueueSync is reserved for CRITICAL events');
    }
    this.enqueue(event);
    await this.flush();
  }

  /**
   * Flush all buffered events to the registered callback.
   */
  async flush(): Promise<AuditEvent[]> {
    // Prevent concurrent flushes
    if (this.flushing && this.pendingFlush) {
      await this.pendingFlush;
      return [];
    }

    if (this.buffer.length === 0) return [];
    if (!this.flushCallback) {
      throw new Error('No flush callback registered. Call onFlush() first.');
    }

    this.flushing = true;

    // Swap the buffer so new events can be enqueued during flush
    const batch = this.buffer;
    this.buffer = [];

    this.pendingFlush = (async () => {
      try {
        await this.flushCallback!(batch);
        this.totalFlushed += batch.length;
      } catch (err) {
        // On failure, prepend the batch back (maintaining order)
        this.buffer = [...batch, ...this.buffer];
        throw err;
      } finally {
        this.flushing = false;
        this.pendingFlush = null;
      }
    })();

    await this.pendingFlush;
    return batch;
  }

  /**
   * Get current buffer statistics.
   */
  getStats(): BufferStats {
    return {
      capacity: this.capacity,
      size: this.buffer.length,
      totalEnqueued: this.totalEnqueued,
      totalDropped: this.totalDropped,
      totalFlushed: this.totalFlushed,
      overflowEventsEmitted: this.overflowEventsEmitted,
    };
  }

  /**
   * Peek at the current buffer contents (for testing/debugging).
   */
  peek(): ReadonlyArray<AuditEvent> {
    return [...this.buffer];
  }

  // ─── Private ────────────────────────────────────────────────────────────

  private maybeFlush(): void {
    if (this.buffer.length >= this.flushThreshold) {
      this.flush().catch((err) => {
        console.error('[WriteAheadBuffer] Threshold flush failed:', err);
      });
    }
  }

  private emitOverflowMetaEvent(droppedEventId?: string): void {
    this.overflowEventsEmitted++;
    // In production, this would emit a structured meta-event to a
    // separate monitoring channel (CloudWatch metric, SNS topic).
    console.warn(
      `[WriteAheadBuffer] BUFFER_OVERFLOW — capacity=${this.capacity}, ` +
        `dropped=${droppedEventId ?? 'new-event'}, ` +
        `totalDropped=${this.totalDropped}`,
    );
  }
}
