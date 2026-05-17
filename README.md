# @finplatform/audit-trail-sdk

> Cloud-native, zero-loss, tamper-evident audit trail SDK for financial platforms.

Designed for SOX, PCI-DSS, GDPR, and MiFID II compliance. Embeds into any Node.js service and delivers structured audit events to Amazon Kinesis with field-level AES-256-GCM encryption, SHA-256 hash chaining, and real-time CEF/SIEM streaming.

---

## Features

| Capability | Detail |
|---|---|
| **Zero-loss delivery** | Write-ahead ring buffer + SQS fallback + DLQ alarm |
| **Tamper evidence** | SHA-256 hash chain per Kinesis shard, daily Merkle root |
| **Field-level encryption** | AES-256-GCM with KMS envelope encryption, per-tenant keys |
| **Circuit breaker** | CLOSED → OPEN → HALF_OPEN, auto-routes to SQS on Kinesis outage |
| **SOC/SIEM integration** | CEF v26 transformer with pre-configured detection rules |
| **Event classification** | CRITICAL (sync), STANDARD (async), BULK (batched) |

---

## Project Structure

```
audit-trail-sdk/
├── src/
│   ├── core/
│   │   ├── audit-client.ts        # Public SDK entry point
│   │   ├── write-ahead-buffer.ts  # Ring buffer with overflow handling
│   │   └── circuit-breaker.ts     # Kinesis failure isolation
│   ├── security/
│   │   ├── field-encryptor.ts     # AES-256-GCM + KMS envelope encryption
│   │   └── hash-chain.ts          # SHA-256 hash chain + Merkle tree
│   ├── infrastructure/
│   │   └── kinesis-emitter.ts     # Batched Kinesis PutRecords + SQS fallback
│   ├── soc/
│   │   └── cef-transformer.ts     # CEF v26 transformer + SOC detection rules
│   ├── types/
│   │   └── audit-event.types.ts   # All canonical types and enums
│   └── index.ts                   # Public API barrel
├── tests/
│   └── unit/
│       ├── circuit-breaker.test.ts
│       ├── write-ahead-buffer.test.ts
│       ├── hash-chain.test.ts
│       ├── field-encryptor.test.ts
│       └── cef-transformer.test.ts
├── examples/
│   └── trade-service-integration.ts  # Full working example
└── docs/
    └── ADR-001-audit-trail-architecture.md
```

---

## Quick Start

### Install

```bash
npm install
```

### Build

```bash
npm run build
```

### Test

```bash
npm test
npm run test:coverage
```

### Run the example

```bash
npx ts-node examples/trade-service-integration.ts
```

---

## Usage

### 1. Instantiate the client

```typescript
import { AuditClient, EventClass } from '@finplatform/audit-trail-sdk';
import type { AuditClientConfig } from '@finplatform/audit-trail-sdk';

const config: AuditClientConfig = {
  streamName: 'audit-trail-prod',
  region: 'us-east-1',
  serviceName: 'my-service',
  serviceVersion: '1.0.0',
  environment: 'production',
  fallbackQueueUrl: 'https://sqs.us-east-1.amazonaws.com/123/audit-fallback.fifo',
  kmsKeyArn: 'arn:aws:kms:us-east-1:123:key/mrk-abc123',
  encryptedFields: ['clientName', 'email', 'accountNumber'],
};

// Inject real AWS SDK adapters (see examples/)
const audit = new AuditClient(config, { kinesis, sqs, kms });
await audit.start();
```

### 2. Capture a CRITICAL event (synchronous)

```typescript
await audit.captureSync({
  eventType: 'trade:execute',
  eventClass: EventClass.CRITICAL,
  permission: { ...permissionSnapshot },
  payload: {
    tradeId: 'T-001',
    clientName: 'Jane Smith', // → field-encrypted automatically
    amount: 150_000,          // → field-encrypted automatically
    symbol: 'AAPL',           // plain text
  },
});
// Blocks until flushed to Kinesis or SQS fallback (~5–15ms p99)
```

### 3. Capture a STANDARD event (fire-and-forget)

```typescript
const accepted = await audit.capture({
  eventType: 'portfolio:view',
  eventClass: EventClass.STANDARD,
  permission: { ...permissionSnapshot },
  payload: { portfolioId: 'p-123' },
});

if (!accepted) {
  // Buffer was full; event was dropped (logged + BUFFER_OVERFLOW alarm fires)
}
```

### 4. Graceful shutdown

```typescript
process.on('SIGTERM', async () => {
  await audit.shutdown(); // drains buffer, clears KMS key cache
  process.exit(0);
});
```

---

## AWS Adapter Wiring

The SDK depends on three provider interfaces — adapt the AWS SDK like this:

```typescript
import { KinesisClient as AwsKinesis, PutRecordsCommand } from '@aws-sdk/client-kinesis';
import { SQSClient as AwsSQS, SendMessageBatchCommand } from '@aws-sdk/client-sqs';
import { KMSClient, GenerateDataKeyCommand, DecryptCommand } from '@aws-sdk/client-kms';

const kinesisAdapter = {
  putRecords: (input) => new AwsKinesis({ region }).send(new PutRecordsCommand(input)),
};

const sqsAdapter = {
  sendMessageBatch: (queueUrl, messages) =>
    new AwsSQS({ region }).send(new SendMessageBatchCommand({
      QueueUrl: queueUrl,
      Entries: messages.map((m) => ({ Id: m.id, MessageBody: m.body })),
    })),
};

const kmsAdapter = {
  generateDataKey: async (keyId) => {
    const res = await new KMSClient({ region }).send(new GenerateDataKeyCommand({ KeyId: keyId, KeySpec: 'AES_256' }));
    return { plaintext: Buffer.from(res.Plaintext!), ciphertextBlob: Buffer.from(res.CiphertextBlob!), keyId };
  },
  decrypt: async (ciphertextBlob) => {
    const res = await new KMSClient({ region }).send(new DecryptCommand({ CiphertextBlob: ciphertextBlob }));
    return { plaintext: Buffer.from(res.Plaintext!), keyId: res.KeyId! };
  },
};
```

---

## SOC / SIEM Integration

Transform events to CEF v26 in your Firehose Lambda:

```typescript
import { CEFTransformer } from '@finplatform/audit-trail-sdk';

const transformer = new CEFTransformer('MyFinPlatform', 'AuditTrail', '1.0');

export const handler = async (event) => {
  const cefLines = event.records.map((r) => {
    const auditEvent = JSON.parse(Buffer.from(r.data, 'base64').toString());
    return transformer.toCEFString(auditEvent);
  });
  // Forward cefLines to Splunk HEC / Sentinel
};
```

**Pre-configured detection rules:**

| Rule | Trigger | Severity |
|---|---|---|
| SOC-001 | Explicit permission deny | CRITICAL |
| SOC-003 | Break-glass decryption | HIGH |
| SOC-005 | Off-hours operator action | MEDIUM |
| SOC-007 | Mass data export (>10k records) | HIGH |
| SOC-008 | Service account from unknown IP | HIGH |

---

## Tamper Verification

```typescript
import { verifyChain, computeMerkleRoot } from '@finplatform/audit-trail-sdk';

// Verify a chain retrieved from DynamoDB
const result = verifyChain(events);
if (!result.valid) {
  console.error('Chain broken at', result.brokenAt);
  // → Page on-call SRE, trigger SOC-006 alert
}

// Compute daily Merkle root for ledger publication
const root = computeMerkleRoot(events.map((e) => e.contentHash));
```

---

## Architecture

See [ADR-001](./docs/ADR-001-audit-trail-architecture.md) for the full architectural decision record covering:
- C4 diagrams (System Context, Container, Component)
- AWS service selection rationale
- Cost model (~$16.5K/month at 500M events/day)
- Encryption architecture (CloudHSM → KMS → AES-256-GCM)
- GDPR crypto-shredding approach
- SOC detection rules

---

## Scripts

| Command | Description |
|---|---|
| `npm run build` | Compile TypeScript to `dist/` |
| `npm test` | Run all unit tests |
| `npm run test:coverage` | Run tests with coverage report |
| `npm run typecheck` | Type-check without emitting |
| `npm run lint` | Lint all source files |
| `npm run format` | Format with Prettier |
