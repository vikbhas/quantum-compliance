import { randomBytes } from "node:crypto";
import { once } from "node:events";
import net, { type AddressInfo, type Socket } from "node:net";
import path from "node:path";
import { loadEnv } from "@/lib/env";
import { migrate } from "./migrate";
import { createDb, type Db } from "./pool";

/**
 * Integration-test helper: creates a fresh, uniquely named database on the server in
 * DATABASE_URL, migrates it from empty and drops it afterwards. Requires DATABASE_URL (a role
 * that may CREATE DATABASE and CREATE ROLE); `npm run test:int` fails without it.
 */
export const DB_DIR = path.resolve(__dirname, "../../../../../db");

export interface TestDb {
  db: Db;
  url: string;
  name: string;
  drop(): Promise<void>;
}

/**
 * A pool for the tests' own work. The 2 s limit of createDb() protects visitors from waiting for a database that does not
 * answer; a test must not fail because this machine is slow for a moment (JUDGE-checker-ui-p5-4).
 */
export function testPool(url: string, opts: { max?: number } = {}): Db {
  return createDb(url, { ...opts, connectionTimeoutMillis: 20_000 });
}

/**
 * p5-4: the name `localhost` is looked up for every new connection, and on macOS that sometimes took 5 s, whatever the server did.
 * So it is looked up once, and the tests (also the commands they start) use the address that answered.
 */
export async function withoutLookup(url: string): Promise<string> {
  const u = new URL(url);
  if (u.hostname !== "localhost") return url;
  const s = net.connect({ host: u.hostname, port: Number(u.port || 5432) });
  await once(s, "connect");
  u.hostname = net.isIPv6(s.remoteAddress!) ? `[${s.remoteAddress}]` : s.remoteAddress!;
  s.destroy();
  return u.toString();
}

export async function createTestDb(opts: { migrate?: boolean } = {}): Promise<TestDb> {
  const configured = loadEnv().DATABASE_URL;
  if (!configured) throw new Error("integration tests need DATABASE_URL (see README: npm run test:int)");
  const base = await withoutLookup(configured);
  const admin = testPool(base, { max: 1 });
  const name = `qr_int_${randomBytes(6).toString("hex")}`;
  // Identifier is generated above from hex only; CREATE DATABASE cannot take a parameter.
  await admin.query(`CREATE DATABASE ${name}`);
  const u = new URL(base);
  u.pathname = `/${name}`;
  const db = testPool(u.toString());
  const drop = async () => {
    await db.end();
    await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    await admin.end();
  };
  if (opts.migrate !== false) {
    try {
      await migrate(db, { migrationsDir: path.join(DB_DIR, "migrations"), rolesFile: path.join(DB_DIR, "roles.sql") });
    } catch (e) {
      await drop();
      throw e;
    }
  }
  return {
    db,
    url: u.toString(),
    name,
    drop,
  };
}

/** Both ends of one proxied connection. */
export interface Link {
  client: Socket;
  server: Socket;
}

export interface DbProxy {
  url: string;
  /** From now on every packet is lost in both directions, also the end of a connection; the sockets stay open. */
  silence(): void;
  /** Silence begins with the first message to the server that contains this text; `delivered`: the server still gets that one. */
  silenceFrom(text: string, delivered?: boolean): void;
  isSilent(): boolean;
  /** New connections work again. One that lost packets stays silent, as after a failover. */
  restore(): void;
  /** Like a stopped server: open connections are reset, new ones are refused. */
  stop(): void;
  close(): Promise<void>;
}

/**
 * A TCP proxy in front of the test server (PostgreSQL or Redis). The hooks replace plain forwarding, to lose or change messages.
 * `silentFrom` and `delivered`: see silenceFrom().
 */
export async function dbProxy(
  target: string,
  hooks: {
    connectDelayMs?: number;
    silentFrom?: string;
    delivered?: boolean;
    toServer?: (data: Buffer, link: Link) => void;
    toClient?: (data: Buffer, link: Link) => void;
  } = {},
): Promise<DbProxy> {
  const t = new URL(target);
  const upstream = { host: t.hostname.replace(/^\[|\]$/g, ""), port: Number(t.port || (t.protocol === "redis:" ? 6379 : 5432)) };
  let silent = false;
  let trigger = hooks.silentFrom;
  let delivered = hooks.delivered;
  const sockets = new Set<Socket>();
  const track = (s: Socket) => {
    sockets.add(s);
    s.on("error", () => {});
    s.on("close", () => sockets.delete(s));
  };
  // allowHalfOpen: otherwise this process would answer the end of a connection even while the network is silent.
  const proxy = net.createServer({ allowHalfOpen: true }, (client) => {
    track(client);
    client.pause();
    setTimeout(() => {
      const server = net.connect({ ...upstream, allowHalfOpen: true });
      track(server);
      const link = { client, server };
      let dead = false;
      const lost = () => (dead ||= silent);
      client.on("data", (d: Buffer) => {
        if (lost()) return;
        if (trigger !== undefined && d.includes(trigger)) {
          trigger = undefined;
          silent = dead = true;
          if (delivered) server.write(d);
          return;
        }
        if (hooks.toServer) hooks.toServer(d, link);
        else server.write(d);
      });
      server.on("data", (d: Buffer) => {
        if (lost()) return;
        if (hooks.toClient) hooks.toClient(d, link);
        else client.write(d);
      });
      for (const [from, to] of [[client, server], [server, client]] as const) {
        from.on("end", () => void (lost() || (from.end(), to.end())));
        from.on("close", () => void (lost() || to.destroy()));
      }
      client.resume();
    }, hooks.connectDelayMs ?? 0);
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.hostname = "127.0.0.1";
  t.port = String((proxy.address() as AddressInfo).port);
  const stop = () => {
    if (proxy.listening) proxy.close();
    for (const s of sockets) s.destroy();
  };
  return {
    url: t.toString(),
    silence: () => void (silent = true),
    silenceFrom: (text, reachesServer) => {
      trigger = text;
      delivered = reachesServer;
    },
    isSilent: () => silent,
    restore: () => void (silent = false),
    stop,
    async close() {
      silent = false;
      const closed = proxy.listening ? once(proxy, "close") : undefined;
      stop();
      await closed;
    },
  };
}

/** The message with which the server ends a session (57P01), as it is sent on the wire. */
export function fatalMessage(): Buffer {
  const fields = Buffer.from("SFATAL\0VFATAL\0C57P01\0Mterminating connection due to administrator command\0\0");
  const head = Buffer.alloc(5);
  head.write("E");
  head.writeInt32BE(4 + fields.length, 1);
  return Buffer.concat([head, fields]);
}
