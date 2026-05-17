import { WriteAheadBuffer } from '../../src/core/write-ahead-buffer';
import { AuditEvent, EventClass, ActorType, AuthMethod, AuthDecision } from '../../src/types/audit-event.types';

function makeEvent(id: string, eventClass: EventClass = EventClass.STANDARD): AuditEvent {
  return {
    eventId: id,
    timestamp: new Date().toISOString(),
    eventClass,
    eventType: 'test:event',
    permission: {
      actorId: 'actor-1',
      actorType: ActorType.OPERATOR,
      sessionId: 'session-1',
      authMethod: AuthMethod.JWT,
      authenticatedAt: new Date().toISOString(),
      effectiveRoles: [],
      effectivePermissions: [],
      permissionSource: 'rbac-v1',
      action: 'test:action',
      resource: 'arn:test:resource',
      decision: AuthDecision.ALLOW,
      evaluatedPolicies: [],
    },
    metadata: {
      correlationId: 'corr-1',
      sourceService: 'test',
      sourceVersion: '1.0.0',
      environment: 'test',
      region: 'us-east-1',
    },
    payload: {},
    contentHash: 'hash-' + id,
    previousHash: '0'.repeat(64),
  };
}

describe('WriteAheadBuffer', () => {
  it('should throw if capacity < 100', () => {
    expect(() => new WriteAheadBuffer(50)).toThrow('capacity must be >= 100');
  });

  it('should throw if flushThreshold > capacity', () => {
    expect(() => new WriteAheadBuffer(100, 200)).toThrow('Flush threshold must be <= capacity');
  });

  it('enqueues and peeks events', () => {
    const buf = new WriteAheadBuffer(1000, 500, 100);
    buf.onFlush(async () => {});
    buf.enqueue(makeEvent('e1'));
    buf.enqueue(makeEvent('e2'));
    expect(buf.peek().length).toBe(2);
    expect(buf.getStats().size).toBe(2);
    expect(buf.getStats().totalEnqueued).toBe(2);
  });

  it('flushes all events via the callback', async () => {
    const buf = new WriteAheadBuffer(1000, 500, 100);
    const captured: AuditEvent[] = [];
    buf.onFlush(async (events) => {
      captured.push(...events);
    });
    buf.enqueue(makeEvent('e1'));
    buf.enqueue(makeEvent('e2'));
    await buf.flush();
    expect(captured).toHaveLength(2);
    expect(buf.getStats().totalFlushed).toBe(2);
    expect(buf.peek().length).toBe(0);
  });

  it('returns empty array when buffer is empty', async () => {
    const buf = new WriteAheadBuffer(1000, 500, 100);
    buf.onFlush(async () => {});
    const result = await buf.flush();
    expect(result).toEqual([]);
  });

  it('throws if no flush callback registered', async () => {
    const buf = new WriteAheadBuffer(1000, 500, 100);
    buf.enqueue(makeEvent('e1'));
    await expect(buf.flush()).rejects.toThrow('No flush callback registered');
  });

  it('drops STANDARD events when full', () => {
    const buf = new WriteAheadBuffer(100, 500, 100);
    buf.onFlush(async () => {});
    for (let i = 0; i < 100; i++) {
      buf.enqueue(makeEvent(`e${i}`));
    }
    const result = buf.enqueue(makeEvent('overflow', EventClass.STANDARD));
    expect(result).toBe(false);
    expect(buf.getStats().totalDropped).toBe(1);
  });

  it('evicts STANDARD to make room for CRITICAL', () => {
    const buf = new WriteAheadBuffer(100, 500, 100);
    buf.onFlush(async () => {});
    for (let i = 0; i < 100; i++) {
      buf.enqueue(makeEvent(`e${i}`, EventClass.STANDARD));
    }
    const result = buf.enqueue(makeEvent('critical', EventClass.CRITICAL));
    expect(result).toBe(true);
    expect(buf.getStats().totalDropped).toBe(1);
  });

  it('enqueueSync only accepts CRITICAL events', async () => {
    const buf = new WriteAheadBuffer(1000, 500, 100);
    buf.onFlush(async () => {});
    await expect(buf.enqueueSync(makeEvent('e1', EventClass.STANDARD))).rejects.toThrow('CRITICAL');
  });

  it('enqueueSync triggers immediate flush', async () => {
    const buf = new WriteAheadBuffer(1000, 500, 100);
    const flushed: AuditEvent[] = [];
    buf.onFlush(async (events) => { flushed.push(...events); });
    await buf.enqueueSync(makeEvent('c1', EventClass.CRITICAL));
    expect(flushed).toHaveLength(1);
    expect(flushed[0]?.eventId).toBe('c1');
  });

  it('restores buffer on flush failure', async () => {
    const buf = new WriteAheadBuffer(1000, 500, 100);
    buf.onFlush(async () => { throw new Error('Kinesis down'); });
    buf.enqueue(makeEvent('e1'));
    await expect(buf.flush()).rejects.toThrow('Kinesis down');
    // Events should be restored
    expect(buf.peek().length).toBe(1);
  });
});
