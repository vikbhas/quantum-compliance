/** Shared e2e constants. Redis DB 15 is reserved for e2e; only tlscheck:* keys are cleared. */
export const APP_PORT = 3100;
export const APP_ORIGIN = `http://127.0.0.1:${APP_PORT}`;
export const WORKER_PORT = 18081;
export const E2E_REDIS_URL = "redis://127.0.0.1:6379/15";
export const PQ_HOST = "pq.e2e-fixture.eu";
export const CLASSICAL_HOST = "classical.e2e-fixture.eu";
