import { MemoryKv } from "../tls-check/testing";
import { ledgerContract } from "./ledger-contract";
import { storeContract } from "./store-contract";
import { MemorySendLedger, memoryStores } from "./testing";

storeContract("memory fakes", async () => {
  const m = memoryStores();
  return { ...m, requestCount: async (id: string) => m.state.requests.filter((r) => r.id === id).length };
});

ledgerContract("memory fake", async () => {
  const kv = new MemoryKv();
  return {
    ledger: new MemorySendLedger(kv),
    setGlobal: async (key, value) => void kv.data.set(key, String(value)),
    getGlobal: async (key) => Number(kv.data.get(key) ?? "0"),
  };
});
