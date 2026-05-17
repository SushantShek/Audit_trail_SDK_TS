/**
 * Integration Example — Trade Execution Service
 *
 * Demonstrates how a service embeds the Audit SDK to capture events
 * for a critical financial operation (trade execution).
 *
 * Run with: npx ts-node examples/trade-service-integration.ts
 */

import {
  AuditClient,
  EventClass,
  ActorType,
  AuthMethod,
  AuthDecision,
} from '../src';
import type {
  AuditClientConfig,
  PermissionSnapshot,
  KinesisClient,
  SQSClient,
  KMSProvider,
} from '../src';

// ─── Mock AWS Adapters (replace with real AWS SDK adapters in production) ────

/**
 * In production, wrap the AWS SDK clients with these adapter classes.
 *
 * Example:
 *   import { KinesisClient as AwsKinesisClient, PutRecordsCommand } from '@aws-sdk/client-kinesis';
 *   const client = new AwsKinesisClient({ region: 'us-east-1' });
 *   const kinesis: KinesisClient = {
 *     putRecords: (input) => client.send(new PutRecordsCommand(input)),
 *   };
 */
const mockKinesisClient: KinesisClient = {
  async putRecords(input) {
    console.log(`[Mock Kinesis] putRecords: ${input.Records.length} records → ${input.StreamName}`);
    return {
      FailedRecordCount: 0,
      Records: input.Records.map((_, i) => ({
        SequenceNumber: `49${i.toString().padStart(56, '0')}`,
        ShardId: 'shardId-000000000000',
      })),
    };
  },
};

const mockSQSClient: SQSClient = {
  async sendMessageBatch(queueUrl, messages) {
    console.log(`[Mock SQS] sendMessageBatch: ${messages.length} messages → ${queueUrl}`);
  },
};

const mockKMSProvider: KMSProvider = {
  async generateDataKey(_keyId) {
    // Generate a real 256-bit key for demonstration (insecure — use real KMS in prod)
    const { randomBytes } = await import('crypto');
    const key = randomBytes(32);
    return {
      plaintext: key,
      ciphertextBlob: Buffer.from(`MOCK_ENCRYPTED_${key.toString('hex')}`),
      keyId: _keyId,
    };
  },
  async decrypt(ciphertextBlob) {
    const hex = ciphertextBlob.toString().replace('MOCK_ENCRYPTED_', '');
    return {
      plaintext: Buffer.from(hex, 'hex'),
      keyId: 'mock-key-id',
    };
  },
};

// ─── 1. Configuration ───────────────────────────────────────────────────────

const config: AuditClientConfig = {
  streamName: 'audit-trail-prod',
  region: 'us-east-1',
  serviceName: 'trade-execution-service',
  serviceVersion: '2.4.1',
  environment: 'production',

  // Buffer tuning
  bufferCapacity: 10_000,
  flushIntervalMs: 100,
  maxBatchSize: 500,

  // Fallback
  fallbackQueueUrl:
    'https://sqs.us-east-1.amazonaws.com/123456789/audit-trail-fallback.fifo',

  // Encryption
  kmsKeyArn: 'arn:aws:kms:us-east-1:123456789:key/mrk-abc123',
  encryptedFields: [
    'clientName',
    'clientEmail',
    'accountNumber',
    'amount',
  ],

  // Circuit breaker
  circuitBreakerThreshold: 5,
  circuitBreakerResetMs: 30_000,
};

// ─── 2. Service Bootstrap ───────────────────────────────────────────────────

const audit = new AuditClient(config, {
  kinesis: mockKinesisClient,
  sqs: mockSQSClient,
  kms: mockKMSProvider,
});

// ─── 3. Capturing a Trade Execution (CRITICAL — synchronous) ────────────────

async function executeTrade(
  tradeRequest: {
    tradeId: string;
    clientId: string;
    clientName: string;
    clientEmail: string;
    accountNumber: string;
    symbol: string;
    side: 'BUY' | 'SELL';
    quantity: number;
    price: number;
  },
  operatorContext: {
    operatorId: string;
    sessionId: string;
    roles: string[];
    permissions: string[];
  },
): Promise<void> {
  // Build the permission snapshot from the current auth context
  const permission: PermissionSnapshot = {
    actorId: operatorContext.operatorId,
    actorType: ActorType.OPERATOR,
    sessionId: operatorContext.sessionId,
    authMethod: AuthMethod.JWT,
    authenticatedAt: new Date().toISOString(),
    effectiveRoles: operatorContext.roles,
    effectivePermissions: operatorContext.permissions,
    permissionSource: 'rbac-policy-v3.2.1',
    action: 'trade:execute',
    resource: `arn:finplatform:trading:us-east-1:portfolio/${tradeRequest.accountNumber}`,
    decision: AuthDecision.ALLOW,
    evaluatedPolicies: [
      'arn:finplatform:policy:trading-desk-standard',
      'arn:finplatform:policy:daily-limit-check',
    ],
  };

  // Capture the audit event SYNCHRONOUSLY — blocks until flushed
  await audit.captureSync({
    eventType: 'trade:execute',
    eventClass: EventClass.CRITICAL,
    permission,
    correlationId: tradeRequest.tradeId,
    payload: {
      tradeId: tradeRequest.tradeId,
      clientName: tradeRequest.clientName,       // → encrypted
      clientEmail: tradeRequest.clientEmail,      // → encrypted
      accountNumber: tradeRequest.accountNumber,  // → encrypted
      symbol: tradeRequest.symbol,
      side: tradeRequest.side,
      quantity: tradeRequest.quantity,
      price: tradeRequest.price,
      amount: tradeRequest.quantity * tradeRequest.price, // → encrypted
      currency: 'USD',
    },
  });

  console.log(`[Trade] Audit record secured for trade ${tradeRequest.tradeId}`);
}

// ─── 4. Capturing a Portfolio View (STANDARD — fire-and-forget) ─────────────

async function viewPortfolio(
  clientId: string,
  portfolioId: string,
  sessionContext: {
    userId: string;
    sessionId: string;
    roles: string[];
  },
): Promise<void> {
  const accepted = await audit.capture({
    eventType: 'portfolio:view',
    eventClass: EventClass.STANDARD,
    permission: {
      actorId: sessionContext.userId,
      actorType: ActorType.CLIENT,
      sessionId: sessionContext.sessionId,
      authMethod: AuthMethod.JWT,
      authenticatedAt: new Date().toISOString(),
      effectiveRoles: sessionContext.roles,
      effectivePermissions: ['portfolio:read'],
      permissionSource: 'rbac-policy-v3.2.1',
      action: 'portfolio:read',
      resource: `arn:finplatform:portfolio:us-east-1:${portfolioId}`,
      decision: AuthDecision.ALLOW,
      evaluatedPolicies: ['arn:finplatform:policy:client-standard'],
    },
    payload: {
      portfolioId,
      clientId,
      viewType: 'summary',
    },
  });

  if (!accepted) {
    console.warn(`[audit] Event dropped for portfolio:view on ${portfolioId}`);
  }
}

// ─── 5. Capturing a Denied Action ──────────────────────────────────────────

async function captureAccessDenied(
  actorId: string,
  attemptedAction: string,
  resource: string,
): Promise<void> {
  await audit.capture({
    eventType: `${attemptedAction}:denied`,
    eventClass: EventClass.STANDARD,
    permission: {
      actorId,
      actorType: ActorType.OPERATOR,
      sessionId: 'session-unknown',
      authMethod: AuthMethod.JWT,
      authenticatedAt: new Date().toISOString(),
      effectiveRoles: [],
      effectivePermissions: [],
      permissionSource: 'rbac-policy-v3.2.1',
      action: attemptedAction,
      resource,
      decision: AuthDecision.DENY_EXPLICIT,
      evaluatedPolicies: ['arn:finplatform:policy:deny-all-default'],
    },
    payload: {
      reason: 'Insufficient permissions',
      attemptedAction,
      resource,
    },
  });
}

// ─── 6. Main ────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  await audit.start();

  console.log('\n=== Trade Execution (CRITICAL) ===');
  await executeTrade(
    {
      tradeId: 'TRD-2026-001',
      clientId: 'client-67890',
      clientName: 'Jane Smith',
      clientEmail: 'jane.smith@example.com',
      accountNumber: 'ACC-123456',
      symbol: 'AAPL',
      side: 'BUY',
      quantity: 100,
      price: 175.50,
    },
    {
      operatorId: 'operator-12345',
      sessionId: 'session-abc-xyz',
      roles: ['TRADER', 'PORTFOLIO_VIEWER'],
      permissions: ['trade:execute', 'portfolio:read'],
    },
  );

  console.log('\n=== Portfolio View (STANDARD) ===');
  await viewPortfolio('client-67890', 'portfolio-99999', {
    userId: 'client-67890',
    sessionId: 'session-client-001',
    roles: ['CLIENT'],
  });

  console.log('\n=== Access Denied (STANDARD) ===');
  await captureAccessDenied(
    'operator-99999',
    'admin:delete_user',
    'arn:finplatform:users:us-east-1:user-12345',
  );

  console.log('\n=== Stats ===');
  console.log(JSON.stringify(audit.getStats(), null, 2));

  await audit.shutdown();
}

main().catch(console.error);
