// Live red-team PoC, checker-ui round 2. Targets ONLY the loopback servers started by run-live.sh.
// Every attack prints "ATTACK WORKED" or "attack failed (control held)". Lines tagged [residual] are
// round-1 findings the judge accepted or deferred; they do not count toward the exit code.
// Exit code = number of NEW attacks that worked.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { randomUUID, randomBytes } from "node:crypto";
import { createRequire } from "node:module";
const require = createRequire(path.join(process.cwd(), "package.json"));
const { Redis } = require("ioredis");
const pg = require("pg");

const APP = process.env.APP;
const APP_OWNER = process.env.APP_OWNER;
const OUTBOX = process.env.OUTBOX;
const REDIS_URL = process.env.REDIS_URL;
const OWNER_URL = process.env.OWNER_URL;
const FIXTURES = process.env.FIXTURES;
for (const u of [APP, APP_OWNER]) if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(u)) throw new Error("loopback only");
if (!/^redis:\/\/127\.0\.0\.1:6379\/11$/.test(REDIS_URL)) throw new Error("scratch redis only");

let worked = 0;
const report = (id, ok, detail, { residual = false } = {}) => {
  if (ok && !residual) worked++;
  console.log(`${ok ? "ATTACK WORKED" : "attack failed (control held)"}${residual ? " [residual]" : ""} ${id}: ${detail}`);
};

let ipN = 0;
const freshIp = () => `100.64.${Math.floor(++ipN / 250) % 250}.${(ipN % 250) + 1}`;
const redis = new Redis(REDIS_URL, { maxRetriesPerRequest: 1 });

async function seed(fixture, over = {}) {
  const checkId = randomUUID();
  const result = { ...JSON.parse(fs.readFileSync(path.join(FIXTURES, fixture), "utf8")), scanId: checkId, ...over };
  await redis.set(`tlscheck:result:${checkId}`, JSON.stringify(result), "EX", 3600);
  return checkId;
}

async function post(base, p, body, { ip = freshIp(), origin = base, ct = "application/json", headers = {} } = {}) {
  const h = { "content-type": ct, "x-forwarded-for": ip, ...headers };
  if (origin !== null) h.origin = origin;
  const t = performance.now();
  const res = await fetch(base + p, { method: "POST", headers: h, body: typeof body === "string" ? body : JSON.stringify(body), redirect: "manual" });
  const buf = Buffer.from(await res.arrayBuffer());
  return { status: res.status, headers: res.headers, buf, text: buf.toString("latin1"), ms: performance.now() - t };
}

/** Raw HTTP to 127.0.0.1 with an arbitrary Host header (fetch does not allow overriding Host). */
function raw(method, base, p, headers = {}, body) {
  const u = new URL(base);
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: u.port, method, path: p, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString("latin1") }));
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

const mails = () =>
  fs.existsSync(OUTBOX) ? fs.readdirSync(OUTBOX).map((f) => JSON.parse(fs.readFileSync(path.join(OUTBOX, f), "utf8"))) : [];
const reportBody = (checkId, email, over = {}) => ({ checkId, email, locale: "en", consentTextVersion: "2026-12-v2", ...over });
const tokenOf = (t) => /#t=([A-Za-z0-9_-]{43})/.exec(t ?? "")?.[1];

async function sql(text, params = []) {
  const c = new pg.Client({ connectionString: OWNER_URL });
  await c.connect();
  try {
    return (await c.query(text, params)).rows;
  } finally {
    await c.end();
  }
}

const checkA = await seed("grade-a.json");

// ---------------------------------------------------------------- round-1 attacks re-run
// L1: +tag / case recipient-cap bypass
{
  const before = mails().length;
  const st = [];
  for (let c = 0; c < 2; c++) {
    const ip = freshIp();
    for (let i = 0; i < 5; i++) st.push((await post(APP, "/api/v1/report-requests", reportBody(checkA, `${i % 2 ? "VICTIM" : "victim"}+${c}${i}@Corp-Fixture.eu`), { ip })).status);
  }
  const got = mails().slice(before).filter((m) => m.to.toLowerCase().replace(/\+[^@]*@/, "@") === "victim@corp-fixture.eu").length;
  report("L1 recipient cap via +tag/case", got > 2, `10 requests -> ${JSON.stringify(st)}; emails to victim@corp-fixture.eu: ${got} (cap 2)`);
}

// L2: marketing consent field
{
  const r = await post(APP, "/api/v1/report-requests", reportBody(checkA, "dsgvo@corp-fixture.eu", { marketingConsent: true }));
  const legacy = await post(APP, "/api/v1/report-requests", reportBody(checkA, "dsgvo2@corp-fixture.eu", { consentTextVersion: "2026-12-v1" }));
  const tables = await sql("SELECT table_name FROM information_schema.tables WHERE table_schema='public' ORDER BY 1");
  const cols = await sql("SELECT table_name, column_name FROM information_schema.columns WHERE table_schema='public' AND column_name ~* 'mail|lead|marketing'");
  const unsub = await post(APP, "/api/v1/leads/unsubscribe", { token: "A".repeat(43) });
  report("L2 marketing consent / leads", r.status !== 400 || legacy.status !== 400 || cols.length > 0 || unsub.status < 400, `marketingConsent -> ${r.status}; v1 consent text -> ${legacy.status}; tables ${JSON.stringify(tables.map((t) => t.table_name))}; email-ish columns ${JSON.stringify(cols)}; old unsubscribe route -> ${unsub.status}`);
}

// L3: Host / X-Forwarded-Host / Forwarded link poisoning (raw HTTP, real Host header)
{
  const evil = { host: "evil-fixture.eu", "x-forwarded-host": "evil-fixture.eu", "x-forwarded-proto": "https", forwarded: "host=evil-fixture.eu;proto=https", "x-forwarded-for": freshIp(), origin: APP, "content-type": "application/json" };
  const s = await raw("POST", APP, "/api/v1/shares", evil, JSON.stringify({ checkId: checkA }));
  const shareUrl = JSON.parse(s.text).shareUrl ?? "";
  const victim = `host-${randomBytes(3).toString("hex")}@corp-fixture.eu`;
  const rr = await raw("POST", APP, "/api/v1/report-requests", { ...evil, "x-forwarded-for": freshIp() }, JSON.stringify(reportBody(checkA, victim)));
  const mailText = mails().find((m) => m.to === victim)?.text ?? "";
  const token = shareUrl.split("/g/")[1];
  const page = await raw("GET", APP, `/g/${token}`, { host: "evil-fixture.eu", "x-forwarded-host": "evil-fixture.eu", "x-forwarded-for": freshIp() });
  const metas = [...page.text.matchAll(/<meta[^>]+(?:og:|twitter:)[^>]+>/g)].map((m) => m[0]).join(" ");
  const slash = await raw("GET", APP, `/g/${token}/`, { host: "evil-fixture.eu", "x-forwarded-host": "evil-fixture.eu", "x-forwarded-for": freshIp() });
  const loc = slash.headers.location ?? "(none)";
  const confirmPage = await raw("GET", APP, "/report/confirm", { host: "evil-fixture.eu", "x-forwarded-host": "evil-fixture.eu" });
  const poisoned = [shareUrl, mailText, metas, loc, page.text, confirmPage.text].some((x) => x.includes("evil-fixture"));
  report("L3 Host/X-Forwarded-Host poisoning", poisoned, `share ${s.status} ${shareUrl}; report ${rr.status}; email link ok: ${mailText.includes(`${APP}/report/confirm#t=`)}; og/twitter metas: ${metas.slice(0, 300)}; trailing slash ${slash.status} -> ${loc}`);
}

// L4: CSRF / Origin
{
  const victim = `csrf-${randomBytes(3).toString("hex")}@corp-fixture.eu`;
  const variants = [
    [null, "application/json"],
    ["null", "application/json"],
    [`${APP}.evil-fixture.eu`, "application/json"],
    [`${APP}/`, "application/json"],
    [APP.replace("127.0.0.1", "localhost"), "application/json"],
    [APP.toUpperCase(), "application/json"],
    [APP, "text/plain"],
    [APP, "application/x-www-form-urlencoded"],
    [APP, "multipart/form-data; boundary=x"],
  ];
  const res = [];
  for (const [origin, ct] of variants) {
    for (const [p, b] of [
      ["/api/v1/shares", { checkId: checkA }],
      ["/api/v1/report-requests", reportBody(checkA, victim)],
      ["/api/v1/report-requests/confirm", { token: "A".repeat(43) }],
    ]) {
      res.push(`${origin}|${ct}|${p}=${(await post(APP, p, b, { origin, ct })).status}`);
    }
  }
  const bad = res.filter((x) => /=(2\d\d)$/.test(x));
  report("L4 CSRF/Origin", bad.length > 0 || mails().some((m) => m.to === victim), `${res.length} requests; 2xx: ${JSON.stringify(bad)}; email sent: ${mails().some((m) => m.to === victim)}`);
}

// L5: header injection
{
  const before = mails().length;
  const payloads = ["a@corp-fixture.eu\r\nBcc: v@corp-fixture.eu", "a@corp-fixture.eu\nSubject: x", "a@corp-fixture.eu%0d%0aBcc:v@corp-fixture.eu", '"x\\r\\nBcc:v"@corp-fixture.eu', "A <a@corp-fixture.eu>", "a@corp-fixture.eu,v@corp-fixture.eu", '"victim"@corp-fixture.eu', "victim@corp-fixture.eu.", "vıctim@corp-fixture.eu"];
  const st = [];
  for (const e of payloads) st.push((await post(APP, "/api/v1/report-requests", reportBody(checkA, e))).status);
  report("L5 email header injection / canonicalisation tricks", st.some((s) => s !== 400) || mails().length !== before, `statuses ${JSON.stringify(st)}; new outbox files ${mails().length - before}`);
}

// L6: share-token enumeration
{
  const ip = freshIp();
  const codes = {};
  for (let i = 0; i < 125; i++) {
    const r = await fetch(`${APP}/g/${randomBytes(16).toString("base64url")}`, { headers: { "x-forwarded-for": ip } });
    const body = await r.text();
    const k = `${r.status}${body.includes("Too many requests") ? "(rate-limited page)" : ""}`;
    codes[k] = (codes[k] ?? 0) + 1;
  }
  const og = await fetch(`${APP}/g/${randomBytes(16).toString("base64url")}/opengraph-image`, { headers: { "x-forwarded-for": ip } });
  report("L6 share-token enumeration", Object.keys(codes).some((k) => k.startsWith("200") && !k.includes("rate-limited")), `125 random tokens, one client -> ${JSON.stringify(codes)}; OG after limit ${og.status}`);
}

// L8: timing oracle (RED-6, DEFERRED to G-3)
{
  const capped = `cap-${randomBytes(3).toString("hex")}@corp-fixture.eu`;
  for (let i = 0; i < 2; i++) await post(APP, "/api/v1/report-requests", reportBody(checkA, capped));
  const t = { capped: [], fresh: [] };
  for (let i = 0; i < 15; i++) {
    t.capped.push((await post(APP, "/api/v1/report-requests", reportBody(checkA, capped))).ms);
    t.fresh.push((await post(APP, "/api/v1/report-requests", reportBody(checkA, `fresh-${i}-${randomBytes(3).toString("hex")}@corp-fixture.eu`))).ms);
  }
  const med = (a) => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)];
  const sep = Math.max(...t.capped) < Math.min(...t.fresh);
  report("L8 recipient-cap timing oracle", med(t.fresh) > med(t.capped) * 1.5 && sep, `median capped ${med(t.capped).toFixed(1)} ms vs fresh ${med(t.fresh).toFixed(1)} ms; fully separated: ${sep}`, { residual: true });
}

// L9: PDF via a real confirm (content + caveat + headers)
{
  const me = `pdf-${randomBytes(3).toString("hex")}@corp-fixture.eu`;
  await post(APP, "/api/v1/report-requests", reportBody(checkA, me, { locale: "de" }));
  const r = await post(APP, "/api/v1/report-requests/confirm", { token: tokenOf(mails().find((m) => m.to === me)?.text) });
  const forbidden = ["/JavaScript", "/JS ", "/URI", "/Launch", "/OpenAction", "/AA ", "/EmbeddedFile", "/AcroForm", "/XFA", "/GoToR", "/SubmitForm"].filter((k) => r.text.includes(k));
  const cd = r.headers.get("content-disposition");
  report("L9 PDF active content / header injection", forbidden.length > 0 || cd !== 'attachment; filename="quantumready-tls-report.pdf"' || r.status !== 200, `${r.status} ${r.headers.get("content-type")} ${r.buf.length} bytes; CD=${cd}; forbidden=${JSON.stringify(forbidden)}`);
}

// ---------------------------------------------------------------- new round-2 attacks
// L10: OG image served past share expiry / after takedown (in-process PNG cache, L-3)
{
  const checkB = await seed("grade-a.json", { target: "takedown.corp-fixture.eu" });
  const s = JSON.parse((await post(APP, "/api/v1/shares", { checkId: checkB })).text);
  const token = s.shareUrl.split("/g/")[1];
  const og = () => fetch(`${APP}/g/${token}/opengraph-image`, { headers: { "x-forwarded-for": freshIp() } });
  const page = () => fetch(`${APP}/g/${token}`, { headers: { "x-forwarded-for": freshIp() } });
  const a1 = await og();
  const a1cc = a1.headers.get("cache-control");
  await a1.arrayBuffer();
  const a2 = await og(); // now cached in process
  await a2.arrayBuffer();
  await sql("UPDATE share_links SET expires_at = now() - interval '1 second' WHERE snapshot_id IN (SELECT id FROM check_snapshots WHERE host = $1)", ["takedown.corp-fixture.eu"]);
  const b = await og();
  const bp = await page();
  // Takedown runbook on a second share of the same host
  const s2 = JSON.parse((await post(APP, "/api/v1/shares", { checkId: checkB })).text);
  const t2 = s2.shareUrl?.split("/g/")[1];
  let c = { status: "n/a" }, cp = { status: "n/a" };
  if (t2) {
    await (await fetch(`${APP}/g/${t2}/opengraph-image`, { headers: { "x-forwarded-for": freshIp() } })).arrayBuffer();
    await sql("DELETE FROM check_snapshots WHERE host = $1", ["takedown.corp-fixture.eu"]);
    c = await fetch(`${APP}/g/${t2}/opengraph-image`, { headers: { "x-forwarded-for": freshIp() } });
    cp = await fetch(`${APP}/g/${t2}`, { headers: { "x-forwarded-for": freshIp() } });
  }
  report(
    "L10 OG image past expiry / after takedown",
    a1.status !== 200 || b.status === 200 || bp.status === 200 || c.status === 200 || cp.status === 200 || a1cc !== "no-store",
    `before: ${a1.status} ${a1.headers.get("content-type")} cache-control=${a1cc}, cached ${a2.status}; after share expiry: OG ${b.status}, page ${bp.status}; second share ${s2.shareUrl ? "created" : JSON.stringify(s2)}; after takedown DELETE: OG ${c.status}, page ${cp.status}`,
  );
}

// L11: OG cache poisoning: header-driven variants of the same token must produce identical bytes, not stored by shared caches
{
  const checkC = await seed("grade-a.json", { target: "poison.corp-fixture.eu" });
  const token = JSON.parse((await post(APP, "/api/v1/shares", { checkId: checkC })).text).shareUrl.split("/g/")[1];
  const variants = [{}, { host: "evil-fixture.eu" }, { "accept-language": "de" }, { "x-forwarded-host": "evil-fixture.eu" }, { "user-agent": "facebookexternalhit/1.1" }, { rsc: "1" }, { "next-router-prefetch": "1" }];
  const bodies = new Set();
  const ccs = new Set();
  for (const v of variants) {
    const r = await raw("GET", APP, `/g/${token}/opengraph-image`, { "x-forwarded-for": freshIp(), ...v });
    bodies.add(r.text);
    ccs.add(`${JSON.stringify(v)}=>${r.status}:${r.headers["cache-control"]}${r.headers.location ? ` loc=${r.headers.location}` : ""}`);
  }
  report("L11 OG cache poisoning", [...ccs].some((c) => !/:no-store( loc=\/[^/]|$)/.test(c) || /loc=https?:\/\/(?!127\.0\.0\.1:)/.test(c)), `${variants.length} header variants -> ${bodies.size} distinct bodies; status:cache-control ${JSON.stringify([...ccs])}`);
}

// L12: role guard live: the owner-role server must refuse every checker-ui request
{
  const s = await post(APP_OWNER, "/api/v1/shares", { checkId: checkA });
  const r = await post(APP_OWNER, "/api/v1/report-requests", reportBody(checkA, "owner-srv@corp-fixture.eu"));
  const g = await fetch(`${APP_OWNER}/g/${"A".repeat(22)}`, { headers: { "x-forwarded-for": freshIp() } });
  const gt = await g.text();
  report("L12 role guard (owner login)", s.status !== 503 || r.status !== 503 || !gt.includes("temporarily unavailable"), `owner server: share ${s.status}, report ${r.status}, /g ${g.status} unavailable-page=${gt.includes("temporarily unavailable")}`);
}

// L13: confirm flow frees slots only as specified (live, P-RCPT)
{
  const me = `slot-${randomBytes(3).toString("hex")}@corp-fixture.eu`;
  const sends = [];
  for (let i = 0; i < 10; i++) {
    const before = mails().filter((m) => m.to.startsWith(me.split("@")[0])).length;
    await post(APP, "/api/v1/report-requests", reportBody(checkA, me.replace("@", `+${i}@`)));
    const mine = mails().filter((m) => m.to.startsWith(me.split("@")[0]));
    if (mine.length > before) {
      const last = mine.find((m) => m.to === me.replace("@", `+${i}@`));
      await post(APP, "/api/v1/report-requests/confirm", { token: tokenOf(last?.text) });
    }
    sends.push(mine.length);
  }
  const total = mails().filter((m) => m.to.startsWith(me.split("@")[0])).length;
  report("L13 confirm frees more than the 6/7-day backstop", total > 6, `owner confirming every email: ${total} emails delivered over 10 requests (backstop 6); running count ${JSON.stringify(sends)}`);
}

// L14: global-ceiling oracle (residual of RT-6). Simulates the UTC-midnight reset by deleting today's global key.
{
  const day = new Date().toISOString().slice(0, 10);
  const gkey = `report:global:${day}`;
  const target = `oracle-${randomBytes(3).toString("hex")}@corp-fixture.eu`;
  for (let i = 0; i < 2; i++) await post(APP, "/api/v1/report-requests", reportBody(checkA, target)); // someone asked twice: target is capped
  async function countUntilFull(probeEmail, net) {
    await redis.del(gkey); // "00:00 UTC"
    const probe = (await post(APP, "/api/v1/report-requests", reportBody(checkA, probeEmail))).status;
    let ok = 0;
    for (let n = 0; n < 400; n++) {
      // 5 requests per client per day: rotate the client every 5 requests
      const ip = `2001:db8:${net}:${Math.floor(n / 5).toString(16)}::1`;
      const st = (await post(APP, "/api/v1/report-requests", reportBody(checkA, `o${n}-${randomBytes(2).toString("hex")}@attacker-fixture.eu`), { ip })).status;
      if (st === 503) break;
      if (st === 202) ok++;
    }
    return { probe, ok };
  }
  const capped = await countUntilFull(target, 77);
  const fresh = await countUntilFull(`oracle-fresh-${randomBytes(3).toString("hex")}@corp-fixture.eu`, 78);
  await redis.del(gkey);
  report("L14 global-ceiling oracle on the recipient cap", capped.probe === fresh.probe && capped.ok !== fresh.ok, `probe status capped ${capped.probe} / fresh ${fresh.probe}; attacker 202s before first 503: capped target ${capped.ok}, fresh target ${fresh.ok}`);
}

// L15: confirm-token handling on the wire: 404 uniformity, no token in any response, page never confirms on GET
{
  const me = `tok-${randomBytes(3).toString("hex")}@corp-fixture.eu`;
  await post(APP, "/api/v1/report-requests", reportBody(checkA, me));
  const token = tokenOf(mails().find((m) => m.to === me)?.text);
  const get1 = await fetch(`${APP}/report/confirm#t=${token}`);
  const getHtml = await get1.text();
  const getQ = await fetch(`${APP}/report/confirm?t=${token}`);
  await getQ.text();
  const rows = await sql("SELECT status, downloads FROM report_requests WHERE confirm_token_hash = sha256(convert_to($1, 'UTF8'))", [token]);
  const ref = get1.headers.get("referrer-policy");
  const variants = await Promise.all(["A".repeat(43), token.slice(0, 42) + (token.at(-1) === "A" ? "B" : "A"), token.toUpperCase() === token ? token.toLowerCase() : token.toUpperCase()].map(async (t) => {
    const r = await post(APP, "/api/v1/report-requests/confirm", { token: t });
    return `${r.status}:${r.text}`;
  }));
  report(
    "L15 confirm-token handling",
    rows[0]?.status !== "pending" || rows[0]?.downloads !== 0 || getHtml.includes(token) || ref !== "no-referrer" || new Set(variants).size !== 1,
    `after GET with fragment and ?t=: row ${JSON.stringify(rows[0])}; token echoed in HTML: ${getHtml.includes(token)}; Referrer-Policy ${ref}; wrong-token answers ${JSON.stringify([...new Set(variants)])}`,
  );
}

redis.disconnect();
console.log(`\n${worked} new attack(s) worked`);
process.exit(worked);
