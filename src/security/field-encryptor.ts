/**
 * FieldEncryptor — Field-level encryption using AWS KMS envelope encryption.
 *
 * Architecture:
 *   1. Request a data key from KMS (GenerateDataKey).
 *   2. Use the plaintext data key to AES-256-GCM encrypt individual fields.
 *   3. Attach the *encrypted* data key to the event.
 *   4. Discard the plaintext data key from memory.
 *
 * At read time (break-glass only):
 *   1. Decrypt the data key via KMS (Decrypt).
 *   2. Use the plaintext data key to decrypt the fields.
 *   3. Discard the plaintext data key.
 *
 * Data key caching:
 *   To avoid excessive KMS calls, data keys are cached for a configurable
 *   TTL (default: 5 minutes, max: 5 minutes per policy). Each cached key
 *   has a usage counter; after N encryptions, a new key is generated.
 */

import { randomBytes, createCipheriv, createDecipheriv } from 'crypto';
import { EncryptedField, FieldClassification } from '../types/audit-event.types';

// ─── KMS Interface (abstracted for testability) ─────────────────────────────

export interface KMSProvider {
  generateDataKey(keyId: string): Promise<{
    plaintext: Buffer;
    ciphertextBlob: Buffer;
    keyId: string;
  }>;
  decrypt(ciphertextBlob: Buffer): Promise<{
    plaintext: Buffer;
    keyId: string;
  }>;
}

// ─── Data Key Cache ─────────────────────────────────────────────────────────

interface CachedDataKey {
  plaintext: Buffer;
  ciphertextBlob: Buffer;
  keyId: string;
  createdAt: number;
  usageCount: number;
}

export interface FieldEncryptorConfig {
  kmsKeyArn: string;
  kmsProvider: KMSProvider;

  /** Fields to encrypt (dot-notation paths), e.g. ["actor.name", "payload.amount"] */
  encryptedFieldPaths: string[];

  /** Data key cache TTL in ms (default: 300_000 = 5 min) */
  dataKeyCacheTtlMs?: number;

  /** Max encryptions per data key (default: 10_000) */
  dataKeyMaxUsage?: number;
}

// ─── Field Schema (for classification) ──────────────────────────────────────

export interface FieldSchema {
  path: string;
  classification: FieldClassification;
}

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12; // 96 bits for GCM
const TAG_LENGTH = 16; // 128 bits

export class FieldEncryptor {
  private readonly config: Required<FieldEncryptorConfig>;
  private cachedKey: CachedDataKey | null = null;

  constructor(config: FieldEncryptorConfig) {
    this.config = {
      dataKeyCacheTtlMs: 300_000,
      dataKeyMaxUsage: 10_000,
      ...config,
    };
  }

  /**
   * Encrypt specified fields in an event payload.
   *
   * Returns the modified payload with encrypted fields replaced by
   * EncryptedField objects, plus the encrypted data key to attach to the event.
   */
  async encryptFields(
    payload: Record<string, unknown>,
  ): Promise<{
    encryptedPayload: Record<string, unknown>;
    encryptedDataKey: string;
    kmsKeyArn: string;
  }> {
    const dataKey = await this.getOrCreateDataKey();

    const encryptedPayload = { ...payload };

    for (const fieldPath of this.config.encryptedFieldPaths) {
      const value = this.getNestedValue(encryptedPayload, fieldPath);
      if (value === undefined) continue;

      const serialized = JSON.stringify(value);
      const encrypted = this.encryptValue(serialized, dataKey.plaintext, dataKey.keyId);
      this.setNestedValue(encryptedPayload, fieldPath, encrypted);
    }

    dataKey.usageCount++;

    return {
      encryptedPayload,
      encryptedDataKey: dataKey.ciphertextBlob.toString('base64'),
      kmsKeyArn: dataKey.keyId,
    };
  }

  /**
   * Decrypt specified fields in an event payload.
   * Requires break-glass authorization (enforced at the caller level).
   */
  async decryptFields(
    payload: Record<string, unknown>,
    encryptedDataKeyB64: string,
  ): Promise<Record<string, unknown>> {
    const ciphertextBlob = Buffer.from(encryptedDataKeyB64, 'base64');
    const { plaintext } = await this.config.kmsProvider.decrypt(ciphertextBlob);

    const decryptedPayload = { ...payload };

    for (const fieldPath of this.config.encryptedFieldPaths) {
      const value = this.getNestedValue(decryptedPayload, fieldPath);
      if (!value || !this.isEncryptedField(value)) continue;

      const decrypted = this.decryptValue(value as EncryptedField, plaintext);
      this.setNestedValue(decryptedPayload, fieldPath, JSON.parse(decrypted));
    }

    // Zero out the plaintext key
    plaintext.fill(0);

    return decryptedPayload;
  }

  /**
   * Clear the cached data key (e.g., on shutdown or key rotation).
   */
  clearCache(): void {
    if (this.cachedKey) {
      this.cachedKey.plaintext.fill(0);
      this.cachedKey = null;
    }
  }

  // ─── Private: Encryption Primitives ─────────────────────────────────────

  private encryptValue(
    plaintext: string,
    dataKey: Buffer,
    keyId: string,
  ): EncryptedField {
    const iv = randomBytes(IV_LENGTH);
    const cipher = createCipheriv(ALGORITHM, dataKey, iv, {
      authTagLength: TAG_LENGTH,
    });

    let ciphertext = cipher.update(plaintext, 'utf8', 'base64');
    ciphertext += cipher.final('base64');
    const tag = cipher.getAuthTag();

    return {
      ciphertext,
      keyId,
      algorithm: 'AES-256-GCM',
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
    };
  }

  private decryptValue(field: EncryptedField, dataKey: Buffer): string {
    const iv = Buffer.from(field.iv, 'base64');
    const tag = Buffer.from(field.tag, 'base64');

    const decipher = createDecipheriv(ALGORITHM, dataKey, iv, {
      authTagLength: TAG_LENGTH,
    });
    decipher.setAuthTag(tag);

    let plaintext = decipher.update(field.ciphertext, 'base64', 'utf8');
    plaintext += decipher.final('utf8');

    return plaintext;
  }

  // ─── Private: Data Key Cache ────────────────────────────────────────────

  private async getOrCreateDataKey(): Promise<CachedDataKey> {
    if (this.cachedKey && this.isKeyValid(this.cachedKey)) {
      return this.cachedKey;
    }

    // Clear old key
    this.clearCache();

    const { plaintext, ciphertextBlob, keyId } =
      await this.config.kmsProvider.generateDataKey(this.config.kmsKeyArn);

    this.cachedKey = {
      plaintext,
      ciphertextBlob,
      keyId,
      createdAt: Date.now(),
      usageCount: 0,
    };

    return this.cachedKey;
  }

  private isKeyValid(key: CachedDataKey): boolean {
    const ageMs = Date.now() - key.createdAt;
    return (
      ageMs < this.config.dataKeyCacheTtlMs &&
      key.usageCount < this.config.dataKeyMaxUsage
    );
  }

  // ─── Private: Nested Field Access ───────────────────────────────────────

  private getNestedValue(obj: Record<string, unknown>, path: string): unknown {
    const parts = path.split('.');
    let current: unknown = obj;
    for (const part of parts) {
      if (current == null || typeof current !== 'object') return undefined;
      current = (current as Record<string, unknown>)[part];
    }
    return current;
  }

  private setNestedValue(
    obj: Record<string, unknown>,
    path: string,
    value: unknown,
  ): void {
    const parts = path.split('.');
    let current: Record<string, unknown> = obj;
    for (let i = 0; i < parts.length - 1; i++) {
      const part = parts[i] as string;
      if (!(part in current) || typeof current[part] !== 'object') {
        current[part] = {};
      }
      current = current[part] as Record<string, unknown>;
    }
    const lastPart = parts[parts.length - 1] as string;
    current[lastPart] = value;
  }

  private isEncryptedField(value: unknown): boolean {
    if (typeof value !== 'object' || value === null) return false;
    const obj = value as Record<string, unknown>;
    return (
      'ciphertext' in obj &&
      'keyId' in obj &&
      'algorithm' in obj &&
      'iv' in obj &&
      'tag' in obj
    );
  }
}
