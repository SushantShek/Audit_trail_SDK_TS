/**
 * CEF Transformer — Converts audit events to Common Event Format for SIEM.
 *
 * CEF (Common Event Format) v26 is the standard ingestion format for
 * Splunk, Microsoft Sentinel, ArcSight, and QRadar.
 *
 * The transformer runs in the Firehose transformation Lambda, converting
 * the raw JSON audit event into a CEF string before delivery to the SIEM.
 */

import { AuditEvent, CEFEvent, AuthDecision, EventClass } from '../types/audit-event.types';

// ─── Severity Mapping ───────────────────────────────────────────────────────

/**
 * Map audit event characteristics to CEF severity (0-10).
 *
 * Severity guidelines (CEF spec):
 *   0-3: Low (informational)
 *   4-6: Medium (warning)
 *   7-8: High (requires attention)
 *   9-10: Critical (immediate action needed)
 */
function computeSeverity(event: AuditEvent): CEFEvent['severity'] {
  // Denied actions are inherently suspicious
  if (event.permission.decision === AuthDecision.DENY_EXPLICIT) return 8;
  if (event.permission.decision === AuthDecision.DENY) return 6;

  // Critical class events in financial operations
  if (event.eventClass === EventClass.CRITICAL) return 7;

  // Delegation chains indicate privilege escalation paths
  if (
    event.permission.delegationChain &&
    event.permission.delegationChain.length > 0
  ) {
    return 5;
  }

  // Standard operations
  if (event.eventClass === EventClass.STANDARD) return 3;

  // Bulk/batch operations
  return 1;
}

// ─── SOC Detection Rule Annotations ─────────────────────────────────────────

export interface SOCAnnotation {
  ruleId: string;
  description: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
}

/**
 * Pre-configured detection rules evaluated at transform time.
 * These annotations are attached as CEF custom string fields so the
 * SIEM can index and alert on them immediately.
 */
const DETECTION_RULES: Array<{
  ruleId: string;
  description: string;
  severity: SOCAnnotation['severity'];
  evaluate: (event: AuditEvent) => boolean;
}> = [
  {
    ruleId: 'SOC-001',
    description: 'Privilege escalation attempt — explicit deny',
    severity: 'CRITICAL',
    evaluate: (e) => e.permission.decision === AuthDecision.DENY_EXPLICIT,
  },
  {
    ruleId: 'SOC-003',
    description: 'Break-glass decryption initiated',
    severity: 'HIGH',
    evaluate: (e) => e.eventType === 'audit:break_glass_decrypt',
  },
  {
    ruleId: 'SOC-005',
    description: 'Off-hours administrative action',
    severity: 'MEDIUM',
    evaluate: (e) => {
      if (e.permission.actorType !== 'OPERATOR') return false;
      const hour = new Date(e.timestamp).getUTCHours();
      return hour < 7 || hour > 19; // Outside 07:00-19:00 UTC
    },
  },
  {
    ruleId: 'SOC-007',
    description: 'Mass data export detected',
    severity: 'HIGH',
    evaluate: (e) => {
      const count = e.payload?.['recordCount'];
      return typeof count === 'number' && count > 10_000;
    },
  },
  {
    ruleId: 'SOC-008',
    description: 'Service account from unknown IP',
    severity: 'HIGH',
    evaluate: (e) => {
      return (
        e.permission.actorType === 'SERVICE' &&
        e.eventType === 'auth:login' &&
        e.payload?.['newSourceIp'] === true
      );
    },
  },
];

// ─── CEF Transformer ────────────────────────────────────────────────────────

export class CEFTransformer {
  private readonly deviceVendor: string;
  private readonly deviceProduct: string;
  private readonly deviceVersion: string;

  constructor(
    deviceVendor = 'FinPlatform',
    deviceProduct = 'AuditTrail',
    deviceVersion = '1.0',
  ) {
    this.deviceVendor = deviceVendor;
    this.deviceProduct = deviceProduct;
    this.deviceVersion = deviceVersion;
  }

  /**
   * Transform an audit event into a CEF-formatted string.
   */
  toCEFString(event: AuditEvent): string {
    const cef = this.toCEFEvent(event);
    const extensions = Object.entries(cef.extensions)
      .map(([key, value]) => `${key}=${this.escapeExtensionValue(String(value))}`)
      .join(' ');

    return (
      `CEF:${cef.version}|` +
      `${this.escapeHeaderField(cef.deviceVendor)}|` +
      `${this.escapeHeaderField(cef.deviceProduct)}|` +
      `${this.escapeHeaderField(cef.deviceVersion)}|` +
      `${this.escapeHeaderField(cef.signatureId)}|` +
      `${this.escapeHeaderField(cef.name)}|` +
      `${cef.severity}|` +
      extensions
    );
  }

  /**
   * Transform an audit event into a structured CEF object.
   */
  toCEFEvent(event: AuditEvent): CEFEvent {
    const annotations = this.evaluateDetectionRules(event);

    const extensions: Record<string, string | number> = {
      // Time
      rt: new Date(event.timestamp).getTime(),

      // Source (actor)
      suser: event.permission.actorId,
      suid: event.permission.sessionId,

      // Destination (resource)
      dhost: event.permission.resource,

      // Action
      act: event.permission.action,
      outcome: event.permission.decision,

      // Correlation
      cs1: event.metadata.correlationId,
      cs1Label: 'CorrelationId',

      cs2: event.permission.decision,
      cs2Label: 'AuthDecision',

      cs3: event.permission.actorType,
      cs3Label: 'ActorType',

      cs4: event.eventClass,
      cs4Label: 'EventClass',

      cs5: event.contentHash,
      cs5Label: 'ContentHash',

      // Auth context
      cs6: event.permission.authMethod,
      cs6Label: 'AuthMethod',

      // Source service
      dvchost: event.metadata.sourceService,
      dvcpid: event.metadata.sourceVersion,

      // Event identity
      externalId: event.eventId,

      // Delegation depth (for privilege escalation detection)
      cn1: event.permission.delegationChain?.length ?? 0,
      cn1Label: 'DelegationDepth',
    };

    // Add trace context if available
    if (event.metadata.traceId) {
      extensions['flexString1'] = event.metadata.traceId;
      extensions['flexString1Label'] = 'TraceId';
    }

    // Add SOC annotations
    if (annotations.length > 0) {
      extensions['msg'] = annotations
        .map((a) => `[${a.ruleId}:${a.severity}] ${a.description}`)
        .join('; ');
    }

    return {
      version: 0,
      deviceVendor: this.deviceVendor,
      deviceProduct: this.deviceProduct,
      deviceVersion: this.deviceVersion,
      signatureId: event.eventType,
      name: this.humanReadableName(event),
      severity: computeSeverity(event),
      extensions,
    };
  }

  /**
   * Evaluate pre-configured detection rules against an event.
   */
  evaluateDetectionRules(event: AuditEvent): SOCAnnotation[] {
    return DETECTION_RULES.filter((rule) => rule.evaluate(event)).map((rule) => ({
      ruleId: rule.ruleId,
      description: rule.description,
      severity: rule.severity,
    }));
  }

  /**
   * Batch-transform events (for Firehose Lambda).
   */
  transformBatch(events: AuditEvent[]): string[] {
    return events.map((event) => this.toCEFString(event));
  }

  // ─── Private ────────────────────────────────────────────────────────────

  private humanReadableName(event: AuditEvent): string {
    const parts = event.eventType.split(':');
    if (parts.length === 2) {
      const domain = parts[0] as string;
      const action = parts[1] as string;
      return `${domain.charAt(0).toUpperCase() + domain.slice(1)} ${action.charAt(0).toUpperCase() + action.slice(1)}`;
    }
    return event.eventType;
  }

  /**
   * Escape CEF header field (pipe and backslash).
   */
  private escapeHeaderField(value: string): string {
    return value.replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
  }

  /**
   * Escape CEF extension value (equals and backslash).
   */
  private escapeExtensionValue(value: string): string {
    return value
      .replace(/\\/g, '\\\\')
      .replace(/=/g, '\\=')
      .replace(/\n/g, '\\n')
      .replace(/\r/g, '\\r');
  }
}
