// Round-3 live attacks: every share surface on a production-defaults server (APP_DEFAULT) that shares its
// database and Redis with a SHARE_LINKS=enabled server (APP), so live tokens and cached PNGs exist. Loopback only.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { randomUUID, randomBytes } from "node:crypto";
import { createRequire } from "node:module";
const require = createRequire(path.join(process.cwd(), "package.json"));
const { Redis } = require("ioredis");
const pg = require("pg");
const { APP, APP_DEFAULT: OFF, REDIS_URL, OWNER_URL, FIXTURES } = process.env;
for (const u of [APP, OFF]) if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(u)) throw new Error("loopback only");
const redis = new Redis(REDIS_URL, { maxRetriesPerRequest: 1 });
let worked = 0, ipN = 0;
const report = (id, ok, detail) => { if (ok) worked++; console.log(`${ok ? "ATTACK WORKED" : "attack failed (control held)"} ${id}: ${detail}`); };
const ip = () => `100.65.${Math.floor(++ipN / 250)}.${(ipN % 250) + 1}`;
const HOST = `off-${randomBytes(3).toString("hex")}.corp-fixture.eu`;
function raw(method, base, p, headers = {}, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: new URL(base).port, method, path: p, headers: { "x-forwarded-for": ip(), ...headers } }, (res) => {
      const c = [];
      res.on("data", (d) => c.push(d));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, buf: Buffer.concat(c), text: Buffer.concat(c).toString("latin1") }));
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}
const checkId = randomUUID();
await redis.set(`tlscheck:result:${checkId}`, JSON.stringify({ ...JSON.parse(fs.readFileSync(path.join(FIXTURES, "grade-a.json"), "utf8")), scanId: checkId, target: HOST }), "EX", 3600);
const json = { "content-type": "application/json" };
const shareCount = async () => {
  const c = new pg.Client({ connectionString: OWNER_URL });
  await c.connect();
  try { return (await c.query("SELECT count(*)::int AS n FROM share_links")).rows[0].n; } finally { await c.end(); }
};

// Positive control: a live token and a cached PNG on the enabled server.
const made = await raw("POST", APP, "/api/v1/shares", { ...json, origin: APP }, JSON.stringify({ checkId }));
const token = JSON.parse(made.text).shareUrl.split("/g/")[1];
const onPage = await raw("GET", APP, `/g/${token}`), onOg = await raw("GET", APP, `/g/${token}/opengraph-image`);
console.log(`control: enabled server: create ${made.status}, page ${onPage.status} host shown ${onPage.text.includes(HOST)}, OG ${onOg.status} ${onOg.headers["content-type"]}`);
if (made.status !== 201 || !onPage.text.includes(HOST) || onOg.status !== 200) throw new Error("control failed: the run proves nothing");

{ // S1 create on the disabled server
  const before = await shareCount();
  const out = [];
  for (const h of [{ origin: OFF }, { origin: APP }, {}, { origin: OFF, host: "127.0.0.1:3331" }, { origin: OFF, "x-http-method-override": "PUT" }, { origin: OFF, "x-middleware-subrequest": "src/proxy:src/proxy:src/proxy" }])
    for (const p of ["/api/v1/shares", "/api/v1/shares/", "/api/v1/shares?SHARE_LINKS=enabled", "//api/v1/shares", "/API/v1/shares"]) {
      const r = await raw("POST", OFF, p, { ...json, ...h }, JSON.stringify({ checkId }));
      out.push(r.status);
    }
  const plain = await raw("POST", OFF, "/api/v1/shares", { ...json, origin: OFF }, JSON.stringify({ checkId }));
  const after = await shareCount();
  report("S1 POST /shares while disabled", after !== before || out.some((s) => s >= 200 && s < 300), `${out.length} variants -> statuses ${JSON.stringify([...new Set(out)])}; plain ${plain.status} ${plain.text}; share rows ${before} -> ${after}`);
}
{ // S2 existing token on every read surface of the disabled server
  const paths = [`/g/${token}`, `/g/${token}/`, `/g/${token}?_rsc=1`, `/g/${token}/opengraph-image`, `/g/${token}/opengraph-image?x=1`, `/g/${token}/opengraph-image.png`, `/g/${token}/twitter-image`, `/g/${token}.rsc`, `/g/${token}.txt`, `/g/%2e/${token}`, `/G/${token}`, `//g/${token}`, `/_next/image?url=${encodeURIComponent(`/g/${token}/opengraph-image`)}&w=1200&q=75`];
  const heads = [{}, { rsc: "1" }, { rsc: "1", "next-router-prefetch": "1" }, { "x-middleware-subrequest": "src/proxy:src/proxy:src/proxy:src/proxy:src/proxy" }, { host: "127.0.0.1:3331" }, { "x-nextjs-data": "1" }, { purpose: "prefetch" }];
  const leaks = [], st = {}, ok200 = {};
  for (const p of paths) for (const h of heads) for (const m of ["GET", "HEAD"]) {
    const r = await raw(m, OFF, p, h);
    st[r.status] = (st[r.status] ?? 0) + 1;
    if (r.status === 200) { const k = `${m} ${p.replace(token, "T").slice(0, 40)} ${r.headers["content-type"]} bytes=${r.buf.length} title=${/<title>([^<]*)/.exec(r.text)?.[1]}`; ok200[k] = (ok200[k] ?? 0) + 1; }
    if (r.text.includes(HOST) || String(r.headers["content-type"]).startsWith("image/") || r.buf.equals(onOg.buf)) leaks.push(`${m} ${p} ${JSON.stringify(h)} ${r.status}`);
  }
  report("S2 existing token while disabled", leaks.length > 0, `${paths.length * heads.length * 2} requests; statuses ${JSON.stringify(st)}; leaks ${JSON.stringify(leaks)}; the 200s: ${JSON.stringify(ok200)}`);
}
{ // S3 oracle: does a live token differ from a random one on the disabled server?
  const norm = (r, t) => `${r.status}|${r.headers["content-type"]}|${r.headers["cache-control"]}|${r.text.replaceAll(t, "T").replace(/nonce[^>]{0,60}|[A-Za-z0-9+/=]{24}/g, "").length}`;
  const rnd = randomBytes(16).toString("base64url");
  const res = [];
  for (const s of ["", "/opengraph-image"]) res.push([norm(await raw("GET", OFF, `/g/${token}${s}`), token), norm(await raw("GET", OFF, `/g/${rnd}${s}`), rnd)]);
  report("S3 live/unknown token oracle while disabled", res.some(([a, b]) => a !== b), JSON.stringify(res));
}
{ // S4 UI and build output: share button reachable on the result page; prerendered /g output
  const page = await raw("GET", OFF, `/check/${checkId}`);
  const flag = /shareEnabled\\?":(true|false)/.exec(page.text)?.[1];
  const files = fs.readdirSync(path.join(process.cwd(), ".next/server/app"), { recursive: true }).filter((f) => /^g\//.test(f) && /\.(html|rsc|body|png)$/.test(f));
  report("S4 share UI / prerendered share output", flag !== "false" || files.length > 0, `shareEnabled prop ${flag}; prerendered /g files ${JSON.stringify(files)}`);
}
{ // S5 Host/CSRF regressions on the new env-driven page and the disabled responses
  const evil = { host: "evil-fixture.eu", "x-forwarded-host": "evil-fixture.eu", "x-forwarded-proto": "https" };
  const pr = await raw("GET", OFF, "/privacy", evil);
  const dis = await raw("POST", OFF, "/api/v1/shares", { ...json, ...evil, origin: "https://evil-fixture.eu" }, JSON.stringify({ checkId }));
  const bad = [pr.text, JSON.stringify(pr.headers), dis.text, JSON.stringify(dis.headers)].some((x) => x.includes("evil-fixture")) || dis.headers["access-control-allow-origin"];
  report("S5 Host poisoning on /privacy and share_disabled", !!bad || !pr.text.includes("privacy@e2e-fixture.eu"), `/privacy ${pr.status}, contact rendered ${pr.text.includes("privacy@e2e-fixture.eu")}; cross-origin POST ${dis.status} ${dis.text}; ACAO ${dis.headers["access-control-allow-origin"] ?? "none"}`);
}
{ // S6 concurrent OG misses on the enabled server: no cross-snapshot mix-up, then a takedown
  const toks = [];
  for (let i = 0; i < 4; i++) {
    const id = randomUUID();
    await redis.set(`tlscheck:result:${id}`, JSON.stringify({ ...JSON.parse(fs.readFileSync(path.join(FIXTURES, "grade-a.json"), "utf8")), scanId: id, target: `og${i}.corp-fixture.eu` }), "EX", 3600);
    toks.push(JSON.parse((await raw("POST", APP, "/api/v1/shares", { ...json, origin: APP }, JSON.stringify({ checkId: id }))).text).shareUrl.split("/g/")[1]);
  }
  const got = await Promise.all(Array.from({ length: 40 }, async (_, i) => [i % 4, await raw("GET", APP, `/g/${toks[i % 4]}/opengraph-image`)]));
  const per = toks.map((_, k) => new Set(got.filter(([j]) => j === k).map(([, r]) => r.buf.toString("base64"))));
  const distinct = new Set(per.flatMap((s) => [...s])).size;
  report("S6 concurrent OG renders", got.some(([, r]) => r.status !== 200) || per.some((s) => s.size !== 1) || distinct !== 4, `40 concurrent requests, 4 snapshots; images per token ${JSON.stringify(per.map((s) => s.size))}; distinct images ${distinct}`);
}
redis.disconnect();
console.log(`\n${worked} round-3 attack(s) worked`);
process.exit(worked);
