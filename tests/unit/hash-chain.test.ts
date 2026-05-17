import {
  computeContentHash,
  HashChainTracker,
  verifyChain,
  buildMerkleTree,
  computeMerkleRoot,
  generateMerkleProof,
} from '../../src/security/hash-chain';
import { AuditEvent, EventClass, ActorType, AuthMethod, AuthDecision } from '../../src/types/audit-event.types';

const GENESIS = '0'.repeat(64);

function makeEvent(id: string, previousHash = GENESIS): AuditEvent {
  const timestamp = new Date().toISOString();
  const base = {
    eventId: id,
    timestamp,
    eventClass: EventClass.STANDARD,
    eventType: 'test:event',
    permission: {
      actorId: 'actor-1',
      actorType: ActorType.OPERATOR,
      sessionId: 'sess-1',
      authMethod: AuthMethod.JWT,
      authenticatedAt: timestamp,
      effectiveRoles: [],
      effectivePermissions: [],
      permissionSource: 'rbac-v1',
      action: 'test:action',
      resource: 'arn:test',
      decision: AuthDecision.ALLOW,
      evaluatedPolicies: [],
    },
    metadata: {
      correlationId: 'corr-1',
      sourceService: 'test',
      sourceVersion: '1.0',
      environment: 'test',
      region: 'us-east-1',
    },
    payload: {},
    previousHash,
  };
  const contentHash = computeContentHash(base as Omit<AuditEvent, 'contentHash'>, previousHash);
  return { ...base, contentHash } as AuditEvent;
}

describe('computeContentHash', () => {
  it('produces a 64-char hex string', () => {
    const event = makeEvent('e1');
    expect(event.contentHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('is deterministic', () => {
    const e1 = makeEvent('e1');
    const e2 = makeEvent('e1');
    // Same eventId but different timestamp → different hash (timestamp is in hash)
    // so override to be identical
    e2.timestamp = e1.timestamp;
    e2.metadata.correlationId = e1.metadata.correlationId;
    const h1 = computeContentHash(e1 as Omit<AuditEvent, 'contentHash'>, e1.previousHash);
    const h2 = computeContentHash(e2 as Omit<AuditEvent, 'contentHash'>, e2.previousHash);
    expect(h1).toBe(h2);
  });

  it('changes when previousHash changes', () => {
    const e = makeEvent('e1', GENESIS);
    const h1 = computeContentHash(e as Omit<AuditEvent, 'contentHash'>, GENESIS);
    const altPrev = 'a'.repeat(64);
    const h2 = computeContentHash(e as Omit<AuditEvent, 'contentHash'>, altPrev);
    expect(h1).not.toBe(h2);
  });
});

describe('HashChainTracker', () => {
  it('uses genesis hash for new partition', () => {
    const tracker = new HashChainTracker();
    expect(tracker.getPreviousHash('partition-1')).toBe(GENESIS);
  });

  it('chains events correctly', () => {
    const tracker = new HashChainTracker();
    const e1 = tracker.applyChain(makeEvent('e1') as Omit<AuditEvent, 'contentHash' | 'previousHash'>, 'p1');
    const e2 = tracker.applyChain(makeEvent('e2') as Omit<AuditEvent, 'contentHash' | 'previousHash'>, 'p1');
    expect(e1.previousHash).toBe(GENESIS);
    expect(e2.previousHash).toBe(e1.contentHash);
    expect(tracker.getActiveChainCount()).toBe(1);
  });

  it('maintains independent chains per partition', () => {
    const tracker = new HashChainTracker();
    tracker.applyChain(makeEvent('e1') as Omit<AuditEvent, 'contentHash' | 'previousHash'>, 'p1');
    tracker.applyChain(makeEvent('e2') as Omit<AuditEvent, 'contentHash' | 'previousHash'>, 'p2');
    expect(tracker.getActiveChainCount()).toBe(2);
    expect(tracker.getPreviousHash('p1')).not.toBe(tracker.getPreviousHash('p2'));
  });
});

describe('verifyChain', () => {
  it('returns valid for empty array', () => {
    expect(verifyChain([])).toEqual({ valid: true, eventsVerified: 0 });
  });

  it('verifies a valid chain', () => {
    const tracker = new HashChainTracker();
    const events = ['e1', 'e2', 'e3'].map((id) =>
      tracker.applyChain(
        makeEvent(id) as Omit<AuditEvent, 'contentHash' | 'previousHash'>,
        'p1',
      ),
    );
    const result = verifyChain(events);
    expect(result.valid).toBe(true);
    expect(result.eventsVerified).toBe(3);
  });

  it('detects a tampered contentHash', () => {
    const tracker = new HashChainTracker();
    const events = ['e1', 'e2'].map((id) =>
      tracker.applyChain(
        makeEvent(id) as Omit<AuditEvent, 'contentHash' | 'previousHash'>,
        'p1',
      ),
    );
    // Tamper second event
    (events[1] as AuditEvent).contentHash = 'tampered'.padEnd(64, '0');
    const result = verifyChain(events);
    expect(result.valid).toBe(false);
    expect(result.brokenAt?.position).toBe(1);
  });

  it('detects a broken chain link', () => {
    const tracker = new HashChainTracker();
    const events = ['e1', 'e2'].map((id) =>
      tracker.applyChain(
        makeEvent(id) as Omit<AuditEvent, 'contentHash' | 'previousHash'>,
        'p1',
      ),
    );
    // Tamper previousHash of second event
    (events[1] as AuditEvent).previousHash = 'tampered'.padEnd(64, '0');
    const result = verifyChain(events);
    expect(result.valid).toBe(false);
  });
});

describe('Merkle Tree', () => {
  it('returns null for empty array', () => {
    expect(buildMerkleTree([])).toBeNull();
    expect(computeMerkleRoot([])).toBeNull();
  });

  it('returns the single hash as root for one leaf', () => {
    const root = computeMerkleRoot(['abc123']);
    expect(root).toBe('abc123');
  });

  it('generates a stable root for known hashes', () => {
    const hashes = ['a'.repeat(64), 'b'.repeat(64), 'c'.repeat(64), 'd'.repeat(64)];
    const root1 = computeMerkleRoot(hashes);
    const root2 = computeMerkleRoot(hashes);
    expect(root1).toBe(root2);
    expect(root1).toMatch(/^[0-9a-f]{64}$/);
  });

  it('generates a Merkle proof', () => {
    const hashes = ['h0', 'h1', 'h2', 'h3'];
    const proof = generateMerkleProof(hashes, 0);
    expect(proof.length).toBeGreaterThan(0);
    expect(proof[0]).toHaveProperty('hash');
    expect(proof[0]).toHaveProperty('position');
  });

  it('throws for out-of-range index', () => {
    expect(() => generateMerkleProof(['h0'], 5)).toThrow('out of range');
  });
});
