import { CircuitBreaker, CircuitState } from '../../src/core/circuit-breaker';

describe('CircuitBreaker', () => {
  let cb: CircuitBreaker;

  beforeEach(() => {
    cb = new CircuitBreaker({ failureThreshold: 3, resetTimeoutMs: 1000 });
  });

  it('starts in CLOSED state', () => {
    expect(cb.getStats().state).toBe(CircuitState.CLOSED);
    expect(cb.isCallPermitted()).toBe(true);
  });

  it('opens after reaching failure threshold', async () => {
    const failingOp = () => Promise.reject(new Error('fail'));
    for (let i = 0; i < 3; i++) {
      await expect(cb.execute(failingOp)).rejects.toThrow('fail');
    }
    expect(cb.getStats().state).toBe(CircuitState.OPEN);
    expect(cb.isCallPermitted()).toBe(false);
  });

  it('short-circuits when OPEN (does not call operation)', async () => {
    cb.forceState(CircuitState.OPEN);
    const spy = jest.fn().mockResolvedValue('result');
    const outcome = await cb.execute(spy);
    expect(outcome.executed).toBe(false);
    expect(spy).not.toHaveBeenCalled();
  });

  it('transitions to HALF_OPEN after resetTimeoutMs', async () => {
    cb.forceState(CircuitState.OPEN);
    // Manually backdate openedAt
    const stats = cb.getStats();
    // Force via a very short timeout cb
    const fastCb = new CircuitBreaker({ failureThreshold: 1, resetTimeoutMs: 1 });
    fastCb.forceState(CircuitState.OPEN);
    await new Promise((r) => setTimeout(r, 20));
    expect(fastCb.isCallPermitted()).toBe(true);
    expect(fastCb.getStats().state).toBe(CircuitState.HALF_OPEN);
  });

  it('transitions HALF_OPEN → CLOSED on success', async () => {
    const fastCb = new CircuitBreaker({ failureThreshold: 1, resetTimeoutMs: 1 });
    fastCb.forceState(CircuitState.OPEN);
    await new Promise((r) => setTimeout(r, 20));
    // Allow probe
    await fastCb.execute(() => Promise.resolve('ok'));
    expect(fastCb.getStats().state).toBe(CircuitState.CLOSED);
  });

  it('transitions HALF_OPEN → OPEN on failure', async () => {
    const fastCb = new CircuitBreaker({ failureThreshold: 1, resetTimeoutMs: 1 });
    fastCb.forceState(CircuitState.OPEN);
    await new Promise((r) => setTimeout(r, 20));
    fastCb.isCallPermitted(); // trigger HALF_OPEN
    await expect(fastCb.execute(() => Promise.reject(new Error('fail')))).rejects.toThrow();
    expect(fastCb.getStats().state).toBe(CircuitState.OPEN);
  });

  it('resets consecutive failures on success', async () => {
    const failOp = () => Promise.reject(new Error('x'));
    await expect(cb.execute(failOp)).rejects.toThrow();
    await expect(cb.execute(failOp)).rejects.toThrow();
    await cb.execute(() => Promise.resolve('ok'));
    expect(cb.getStats().consecutiveFailures).toBe(0);
  });

  it('calls onStateChange when transitioning', () => {
    const onStateChange = jest.fn();
    const tracked = new CircuitBreaker({ failureThreshold: 1, resetTimeoutMs: 9999, onStateChange });
    tracked.forceState(CircuitState.OPEN);
    expect(onStateChange).toHaveBeenCalledWith(CircuitState.CLOSED, CircuitState.OPEN, expect.any(Object));
  });
});
