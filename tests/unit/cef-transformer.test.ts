import { CEFTransformer } from '../../src/soc/cef-transformer';
import { AuditEvent, EventClass, ActorType, AuthMethod, AuthDecision } from '../../src/types/audit-event.types';

function makeEvent(overrides: Partial<AuditEvent> = {}): AuditEvent {
  const ts = new Date('2026-04-17T10:00:00Z').toISOString();
  return {
    eventId: 'evt_abc123',
    timestamp: ts,
    eventClass: EventClass.STANDARD,
    eventType: 'trade:execute',
    permission: {
      actorId: 'actor-001',
      actorType: ActorType.OPERATOR,
      sessionId: 'sess-001',
      authMethod: AuthMethod.JWT,
      authenticatedAt: ts,
      effectiveRoles: ['TRADER'],
      effectivePermissions: ['trade:execute'],
      permissionSource: 'rbac-v3',
      action: 'trade:execute',
      resource: 'arn:finplatform:portfolio:us-east-1:acc-123',
      decision: AuthDecision.ALLOW,
      evaluatedPolicies: ['arn:fp:policy:trader-standard'],
    },
    metadata: {
      correlationId: 'corr-001',
      traceId: 'trace-xyz',
      sourceService: 'trade-svc',
      sourceVersion: '2.4.1',
      environment: 'production',
      region: 'us-east-1',
    },
    payload: {},
    contentHash: 'a'.repeat(64),
    previousHash: '0'.repeat(64),
    ...overrides,
  };
}

describe('CEFTransformer', () => {
  let transformer: CEFTransformer;

  beforeEach(() => {
    transformer = new CEFTransformer();
  });

  it('produces a valid CEF string prefix', () => {
    const cefStr = transformer.toCEFString(makeEvent());
    expect(cefStr).toMatch(/^CEF:0\|FinPlatform\|AuditTrail\|1\.0\|/);
  });

  it('includes the eventType as signatureId', () => {
    const cefStr = transformer.toCEFString(makeEvent());
    expect(cefStr).toContain('trade:execute');
  });

  it('includes the correlationId', () => {
    const cefStr = transformer.toCEFString(makeEvent());
    expect(cefStr).toContain('corr-001');
  });

  it('assigns severity 8 for DENY_EXPLICIT', () => {
    const event = makeEvent({
      permission: { ...makeEvent().permission, decision: AuthDecision.DENY_EXPLICIT },
    });
    const cef = transformer.toCEFEvent(event);
    expect(cef.severity).toBe(8);
  });

  it('assigns severity 7 for CRITICAL class', () => {
    const event = makeEvent({ eventClass: EventClass.CRITICAL });
    const cef = transformer.toCEFEvent(event);
    expect(cef.severity).toBe(7);
  });

  it('assigns severity 3 for STANDARD + ALLOW', () => {
    const cef = transformer.toCEFEvent(makeEvent());
    expect(cef.severity).toBe(3);
  });

  it('annotates SOC-001 for DENY_EXPLICIT', () => {
    const event = makeEvent({
      permission: { ...makeEvent().permission, decision: AuthDecision.DENY_EXPLICIT },
    });
    const annotations = transformer.evaluateDetectionRules(event);
    expect(annotations.some((a) => a.ruleId === 'SOC-001')).toBe(true);
  });

  it('annotates SOC-003 for break_glass_decrypt event type', () => {
    const event = makeEvent({ eventType: 'audit:break_glass_decrypt' });
    const annotations = transformer.evaluateDetectionRules(event);
    expect(annotations.some((a) => a.ruleId === 'SOC-003')).toBe(true);
  });

  it('annotates SOC-007 for mass data export', () => {
    const event = makeEvent({ payload: { recordCount: 50_000 } });
    const annotations = transformer.evaluateDetectionRules(event);
    expect(annotations.some((a) => a.ruleId === 'SOC-007')).toBe(true);
  });

  it('does NOT annotate SOC-007 for small export', () => {
    const event = makeEvent({ payload: { recordCount: 100 } });
    const annotations = transformer.evaluateDetectionRules(event);
    expect(annotations.some((a) => a.ruleId === 'SOC-007')).toBe(false);
  });

  it('batch transforms events', () => {
    const events = [makeEvent(), makeEvent({ eventId: 'evt_def456' })];
    const results = transformer.transformBatch(events);
    expect(results).toHaveLength(2);
    results.forEach((r) => expect(r).toMatch(/^CEF:0\|/));
  });

  it('escapes pipe characters in header fields', () => {
    const t = new CEFTransformer('Fin|Platform', 'Audit|Trail', '1.0');
    const cefStr = t.toCEFString(makeEvent());
    // Pipes in vendor/product names should be escaped
    expect(cefStr).toContain('Fin\\|Platform');
  });

  it('includes traceId when present', () => {
    const cefStr = transformer.toCEFString(makeEvent());
    expect(cefStr).toContain('trace-xyz');
  });

  it('omits flexString1 when traceId is absent', () => {
    const event = makeEvent();
    delete event.metadata.traceId;
    const cef = transformer.toCEFEvent(event);
    expect(cef.extensions['flexString1']).toBeUndefined();
  });
});
