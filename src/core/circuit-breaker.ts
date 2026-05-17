/**
 * CircuitBreaker — Protects the Kinesis emitter from cascading failures.
 *
 * States:
 *   CLOSED   — Normal operation. Failures increment a counter.
 *   OPEN     — All calls are short-circuited to the fallback path.
 *   HALF_OPEN — A single probe call is allowed through. Success → CLOSED,
 *               failure → OPEN.
 *
 * When the circuit is OPEN, the Audit SDK routes events to the SQS fallback
 * queue, ensuring zero-loss even during Kinesis outages.
 */

export enum CircuitState {
  CLOSED = 'CLOSED',
  OPEN = 'OPEN',
  HALF_OPEN = 'HALF_OPEN',
}

export interface CircuitBreakerConfig {
  /** Consecutive failures before opening the circuit */
  failureThreshold: number;
  /** Milliseconds before attempting a half-open probe */
  resetTimeoutMs: number;
  /** Optional callback when state changes */
  onStateChange?: (from: CircuitState, to: CircuitState, stats: CircuitBreakerStats) => void;
}

export interface CircuitBreakerStats {
  state: CircuitState;
  consecutiveFailures: number;
  totalSuccesses: number;
  totalFailures: number;
  lastFailureTime: number | null;
  lastSuccessTime: number | null;
  openedAt: number | null;
}

export class CircuitBreaker {
  private state: CircuitState = CircuitState.CLOSED;
  private consecutiveFailures = 0;
  private totalSuccesses = 0;
  private totalFailures = 0;
  private lastFailureTime: number | null = null;
  private lastSuccessTime: number | null = null;
  private openedAt: number | null = null;

  private readonly failureThreshold: number;
  private readonly resetTimeoutMs: number;
  private readonly onStateChange?: CircuitBreakerConfig['onStateChange'];

  constructor(config: CircuitBreakerConfig) {
    this.failureThreshold = config.failureThreshold;
    this.resetTimeoutMs = config.resetTimeoutMs;
    this.onStateChange = config.onStateChange;
  }

  /**
   * Execute an async operation through the circuit breaker.
   *
   * If the circuit is OPEN and the reset timeout has not elapsed, the
   * operation is NOT called and the method returns { executed: false }.
   *
   * If the circuit is HALF_OPEN, exactly one call is allowed through.
   */
  async execute<T>(
    operation: () => Promise<T>,
  ): Promise<{ executed: true; result: T } | { executed: false }> {
    if (this.state === CircuitState.OPEN) {
      if (this.shouldAttemptReset()) {
        this.transitionTo(CircuitState.HALF_OPEN);
      } else {
        return { executed: false };
      }
    }

    try {
      const result = await operation();
      this.onSuccess();
      return { executed: true, result };
    } catch (error) {
      this.onFailure();
      throw error;
    }
  }

  /**
   * Check if the circuit allows calls through.
   */
  isCallPermitted(): boolean {
    if (this.state === CircuitState.CLOSED) return true;
    if (this.state === CircuitState.HALF_OPEN) return true;
    if (this.state === CircuitState.OPEN && this.shouldAttemptReset()) {
      this.transitionTo(CircuitState.HALF_OPEN);
      return true;
    }
    return false;
  }

  /**
   * Get current circuit breaker statistics.
   */
  getStats(): CircuitBreakerStats {
    return {
      state: this.state,
      consecutiveFailures: this.consecutiveFailures,
      totalSuccesses: this.totalSuccesses,
      totalFailures: this.totalFailures,
      lastFailureTime: this.lastFailureTime,
      lastSuccessTime: this.lastSuccessTime,
      openedAt: this.openedAt,
    };
  }

  /**
   * Force the circuit to a specific state (for testing/operational override).
   */
  forceState(state: CircuitState): void {
    const from = this.state;
    this.state = state;
    if (state === CircuitState.CLOSED) {
      this.consecutiveFailures = 0;
      this.openedAt = null;
    }
    if (state === CircuitState.OPEN) {
      this.openedAt = Date.now();
    }
    this.onStateChange?.(from, state, this.getStats());
  }

  // ─── Private ────────────────────────────────────────────────────────────

  private onSuccess(): void {
    this.totalSuccesses++;
    this.lastSuccessTime = Date.now();
    this.consecutiveFailures = 0;

    if (this.state === CircuitState.HALF_OPEN) {
      this.transitionTo(CircuitState.CLOSED);
    }
  }

  private onFailure(): void {
    this.totalFailures++;
    this.consecutiveFailures++;
    this.lastFailureTime = Date.now();

    if (
      this.state === CircuitState.HALF_OPEN ||
      this.consecutiveFailures >= this.failureThreshold
    ) {
      this.transitionTo(CircuitState.OPEN);
    }
  }

  private shouldAttemptReset(): boolean {
    if (!this.openedAt) return false;
    return Date.now() - this.openedAt >= this.resetTimeoutMs;
  }

  private transitionTo(newState: CircuitState): void {
    const from = this.state;
    this.state = newState;

    if (newState === CircuitState.OPEN) {
      this.openedAt = Date.now();
    } else if (newState === CircuitState.CLOSED) {
      this.openedAt = null;
      this.consecutiveFailures = 0;
    }

    this.onStateChange?.(from, newState, this.getStats());
  }
}
