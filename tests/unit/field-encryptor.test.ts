import { FieldEncryptor } from '../../src/security/field-encryptor';
import { KMSProvider } from '../../src/security/field-encryptor';
import { randomBytes } from 'crypto';

function makeMockKMS(): KMSProvider {
  const key = randomBytes(32);
  return {
    async generateDataKey(keyId) {
      return {
        plaintext: Buffer.from(key),
        ciphertextBlob: Buffer.from(`ENC:${keyId}:${key.toString('hex')}`),
        keyId,
      };
    },
    async decrypt(ciphertextBlob) {
      const [, keyId, hex] = ciphertextBlob.toString().split(':');
      return {
        plaintext: Buffer.from(hex ?? '', 'hex'),
        keyId: keyId ?? '',
      };
    },
  };
}

describe('FieldEncryptor', () => {
  const kmsKeyArn = 'arn:aws:kms:us-east-1:123:key/test-key';

  it('encrypts specified fields', async () => {
    const encryptor = new FieldEncryptor({
      kmsKeyArn,
      kmsProvider: makeMockKMS(),
      encryptedFieldPaths: ['clientName', 'amount'],
    });

    const payload = { clientName: 'Jane Smith', amount: 150000, symbol: 'AAPL' };
    const { encryptedPayload } = await encryptor.encryptFields(payload);

    // Encrypted fields should be objects with ciphertext/iv/tag
    expect(encryptedPayload['clientName']).toHaveProperty('ciphertext');
    expect(encryptedPayload['clientName']).toHaveProperty('iv');
    expect(encryptedPayload['amount']).toHaveProperty('ciphertext');

    // Non-encrypted fields should be untouched
    expect(encryptedPayload['symbol']).toBe('AAPL');
  });

  it('encrypts nested fields using dot-notation', async () => {
    const encryptor = new FieldEncryptor({
      kmsKeyArn,
      kmsProvider: makeMockKMS(),
      encryptedFieldPaths: ['actor.email'],
    });

    const payload = { actor: { email: 'jane@example.com', id: 'u-1' } };
    const { encryptedPayload } = await encryptor.encryptFields(payload);

    const actor = encryptedPayload['actor'] as Record<string, unknown>;
    expect(actor['email']).toHaveProperty('ciphertext');
    expect(actor['id']).toBe('u-1');
  });

  it('round-trips encrypted → decrypted', async () => {
    const kms = makeMockKMS();
    const encryptor = new FieldEncryptor({
      kmsKeyArn,
      kmsProvider: kms,
      encryptedFieldPaths: ['secret'],
    });

    const payload = { secret: 'top-secret-value', public: 'visible' };
    const { encryptedPayload, encryptedDataKey } = await encryptor.encryptFields(payload);

    const decrypted = await encryptor.decryptFields(encryptedPayload, encryptedDataKey);
    expect(decrypted['secret']).toBe('top-secret-value');
    expect(decrypted['public']).toBe('visible');
  });

  it('skips fields not present in payload', async () => {
    const encryptor = new FieldEncryptor({
      kmsKeyArn,
      kmsProvider: makeMockKMS(),
      encryptedFieldPaths: ['missingField'],
    });

    const payload = { other: 'value' };
    const { encryptedPayload } = await encryptor.encryptFields(payload);
    expect(encryptedPayload['other']).toBe('value');
  });

  it('clearCache zeroes the cached key', async () => {
    const encryptor = new FieldEncryptor({
      kmsKeyArn,
      kmsProvider: makeMockKMS(),
      encryptedFieldPaths: ['x'],
    });
    await encryptor.encryptFields({ x: 'value' });
    // Should not throw
    expect(() => encryptor.clearCache()).not.toThrow();
  });

  it('reuses cached key within TTL', async () => {
    const kms = makeMockKMS();
    const spy = jest.spyOn(kms, 'generateDataKey');
    const encryptor = new FieldEncryptor({
      kmsKeyArn,
      kmsProvider: kms,
      encryptedFieldPaths: ['x'],
    });

    await encryptor.encryptFields({ x: 'val1' });
    await encryptor.encryptFields({ x: 'val2' });

    expect(spy).toHaveBeenCalledTimes(1); // cached on second call
  });
});
