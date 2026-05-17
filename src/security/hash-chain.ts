/**
 * HashChain — Cryptographic hash chaining for tamper evidence.
 *
 * Every audit event's contentHash includes the hash of the previous event
 * in the same partition (Kinesis shard). This creates an append-only chain
 * that can be verified for integrity at any point.
 *
 * Daily, a Merkle tree is computed over all events and the root is published
 * to an internal ledger.
 */

import { createHash } from 'crypto';
import { AuditEvent } from '../types/audit-event.types';

const HASH_ALGORITHM = 'sha256';
const GENESIS_HASH = '0'.repeat(64); // SHA-256 of nothing — chain anchor

export interface MerkleNode {
  hash: string;
  left?: MerkleNode;
  right?: MerkleNode;
  eventId?: string; // Only present on leaf nodes
}

export interface ChainVerificationResult {
  valid: boolean;
  brokenAt?: {
    eventId: string;
    expectedHash: string;
    actualHash: string;
    position: number;
  };
  eventsVerified: number;
}

/**
 * Compute the canonical content hash for an audit event.
 *
 * The hash covers all semantically significant fields in a deterministic
 * order. The `contentHash` and `previousHash` fields are excluded from
 * the hash input (they are the output).
 */
export function computeContentHash(
  event: Omit<AuditEvent, 'contentHash'>,
  previousHash: string,
): string {
  // Canonical form: sorted JSON of the hashable fields
  const canonical = JSON.stringify(
    {
      eventId: event.eventId,
      timestamp: event.timestamp,
      eventClass: event.eventClass,
      eventType: event.eventType,
      permission: event.permission,
      metadata: event.metadata,
      payload: event.payload,
      previousHash,
    },
    Object.keys({
      eventId: 1,
      timestamp: 1,
      eventClass: 1,
      eventType: 1,
      permission: 1,
      metadata: 1,
      payload: 1,
      previousHash: 1,
    }).sort(),
  );

  return createHash(HASH_ALGORITHM).update(canonical, 'utf8').digest('hex');
}

/**
 * Per-partition hash chain tracker.
 *
 * Each Kinesis shard (partition) maintains its own chain. The SDK tracks
 * the latest hash per partition key.
 */
export class HashChainTracker {
  private readonly chains: Map<string, string> = new Map();

  /**
   * Get the previous hash for a partition key.
   * Returns the genesis hash if this is the first event in the partition.
   */
  getPreviousHash(partitionKey: string): string {
    return this.chains.get(partitionKey) ?? GENESIS_HASH;
  }

  /**
   * Record the latest hash for a partition key.
   */
  recordHash(partitionKey: string, hash: string): void {
    this.chains.set(partitionKey, hash);
  }

  /**
   * Apply content hash and chain linkage to an event.
   */
  applyChain(
    event: Omit<AuditEvent, 'contentHash' | 'previousHash'>,
    partitionKey: string,
  ): AuditEvent {
    const previousHash = this.getPreviousHash(partitionKey);
    const contentHash = computeContentHash(
      { ...event, previousHash } as Omit<AuditEvent, 'contentHash'>,
      previousHash,
    );

    this.recordHash(partitionKey, contentHash);

    return {
      ...event,
      previousHash,
      contentHash,
    } as AuditEvent;
  }

  /**
   * Get the number of active chains being tracked.
   */
  getActiveChainCount(): number {
    return this.chains.size;
  }
}

/**
 * Verify the integrity of a sequence of audit events.
 *
 * Events must be in order (same partition). The function recomputes
 * each content hash and checks the chain linkage.
 */
export function verifyChain(
  events: AuditEvent[],
  expectedFirstPreviousHash: string = GENESIS_HASH,
): ChainVerificationResult {
  if (events.length === 0) {
    return { valid: true, eventsVerified: 0 };
  }

  let previousHash = expectedFirstPreviousHash;

  for (let i = 0; i < events.length; i++) {
    const event = events[i] as AuditEvent;

    // Check chain linkage
    if (event.previousHash !== previousHash) {
      return {
        valid: false,
        brokenAt: {
          eventId: event.eventId,
          expectedHash: previousHash,
          actualHash: event.previousHash,
          position: i,
        },
        eventsVerified: i,
      };
    }

    // Recompute content hash
    const recomputedHash = computeContentHash(event, previousHash);
    if (event.contentHash !== recomputedHash) {
      return {
        valid: false,
        brokenAt: {
          eventId: event.eventId,
          expectedHash: recomputedHash,
          actualHash: event.contentHash,
          position: i,
        },
        eventsVerified: i,
      };
    }

    previousHash = event.contentHash;
  }

  return { valid: true, eventsVerified: events.length };
}

// ─── Merkle Tree ──────────────────────────────────────────────────────────

/**
 * Build a Merkle tree from a list of event content hashes.
 *
 * Used for daily reconciliation: the root is published to the ledger,
 * allowing any subset of events to be verified without downloading
 * the full day's data.
 */
export function buildMerkleTree(eventHashes: string[]): MerkleNode | null {
  if (eventHashes.length === 0) return null;

  // Build leaf nodes
  let level: MerkleNode[] = eventHashes.map((hash, i) => ({
    hash,
    eventId: `leaf_${i}`,
  }));

  // Build tree bottom-up
  while (level.length > 1) {
    const nextLevel: MerkleNode[] = [];

    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = i + 1 < level.length ? level[i + 1]! : left;

      const combinedHash = createHash(HASH_ALGORITHM)
        .update(left.hash + right.hash)
        .digest('hex');

      nextLevel.push({
        hash: combinedHash,
        left,
        right: i + 1 < level.length ? level[i + 1] : left,
      });
    }


    level = nextLevel;
  }

  return level[0] ?? null;
}

/**
 * Get the Merkle root hash for a day's events.
 */
export function computeMerkleRoot(eventHashes: string[]): string | null {
  const tree = buildMerkleTree(eventHashes);
  return tree?.hash ?? null;
}

/**
 * Generate a Merkle proof for a specific event hash.
 * The proof can be used to verify inclusion without the full dataset.
 */
export function generateMerkleProof(
  eventHashes: string[],
  targetIndex: number,
): { hash: string; position: 'left' | 'right' }[] {
  if (targetIndex < 0 || targetIndex >= eventHashes.length) {
    throw new Error(`Index ${targetIndex} out of range [0, ${eventHashes.length})`);
  }

  const proof: { hash: string; position: 'left' | 'right' }[] = [];

  let level = [...eventHashes];
  let index = targetIndex;

  while (level.length > 1) {
    const nextLevel: string[] = [];

    for (let i = 0; i < level.length; i += 2) {
      const left = level[i] as string;
      const right = i + 1 < level.length ? (level[i + 1] as string) : left;

      // If our target is in this pair, record the sibling
      if (i === index || i + 1 === index) {
        if (index % 2 === 0) {
          // Target is on the left, sibling is on the right
          if (i + 1 < level.length) {
            proof.push({ hash: right, position: 'right' });
          }
        } else {
          // Target is on the right, sibling is on the left
          proof.push({ hash: left, position: 'left' });
        }
      }

      const combined = createHash(HASH_ALGORITHM)
        .update(left + right)
        .digest('hex');
      nextLevel.push(combined);
    }

    level = nextLevel;
    index = Math.floor(index / 2);
  }

  return proof;
}
