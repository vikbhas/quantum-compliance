import type { Kv } from "./store";

/** In-memory Kv with TTL bookkeeping, for unit tests only. */
export class MemoryKv implements Kv {
  data = new Map<string, string>();
  ttls = new Map<string, number>();
  failing = false;

  private guard() {
    if (this.failing) throw new Error("redis down");
  }
  async get(key: string) {
    this.guard();
    return this.data.get(key) ?? null;
  }
  async setEx(key: string, value: string, ttlSeconds: number) {
    this.guard();
    this.data.set(key, value);
    this.ttls.set(key, ttlSeconds);
  }
  async setNxEx(key: string, value: string, ttlSeconds: number) {
    this.guard();
    if (this.data.has(key)) return false;
    await this.setEx(key, value, ttlSeconds);
    return true;
  }
  async incrEx(key: string, ttlSeconds: number) {
    this.guard();
    const n = Number(this.data.get(key) ?? "0") + 1;
    this.data.set(key, String(n));
    if (!this.ttls.has(key)) this.ttls.set(key, ttlSeconds);
    return n;
  }
  async del(key: string) {
    this.guard();
    this.data.delete(key);
    this.ttls.delete(key);
  }
}
