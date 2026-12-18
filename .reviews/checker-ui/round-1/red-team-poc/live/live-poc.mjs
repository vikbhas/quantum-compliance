// Live red-team PoC, checker-ui round 1. Targets ONLY the loopback servers started by run-live.sh.
// Every attack prints "ATTACK WORKED" or "attack failed (control held)". Exit code = number of
// attacks that worked (so a non-zero exit means open findings).
import fs from "node:fs";
import path from "node:path";
import { randomUUID, randomBytes } from "node:crypto";
import { createRequire } from "node:module";
// Resolve the app's own dependencies (this script lives outside the workspace).
const require = createRequire(path.join(process.cwd(), "package.json"));
const { Redis } = require("ioredis");
const pg = require("pg");

const APP = process.env.APP; // outbox, hops=1
const APP_NODB = process.env.APP_NODB; // DATABASE_URL points at a closed port
const OUTBOX = process.env.OUTBOX;
const REDIS_URL = process.env.REDIS_URL;
const DATABASE_URL = process.env.DATABASE_URL;
const FIXTURES = process.env.FIXTURES;
for (const u of [APP, APP_NODB]) if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(u)) throw new Error("loopback only");

let worked = 0;
const report = (id, ok, detail) => {
  if (ok) worked++;
  console.log(`${ok ? "ATTACK WORKED" : "attack failed (control held)"} ${id}: ${detail}`);
};

let ipN = 0;
const freshIp = () => `100.64.${Math.floor(++ipN / 250)}.${(ipN % 250) + 1}`;

async function seed(fixture, over = {}) {
  const checkId = randomUUID();
  const result = { ...JSON.parse(fs.readFileSync(path.join(FIXTURES, fixture), "utf8")), scanId: checkId, ...over };
  const r = new Redis(REDIS_URL, { maxRetriesPerRequest: 1 });
  await r.set(`tlscheck:result:${checkId}`, JSON.stringify(result), "EX", 3600);
  r.disconnect();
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

const mails = () =>
  fs.existsSync(OUTBOX) ? fs.readdirSync(OUTBOX).map((f) => JSON.parse(fs.readFileSync(path.join(OUTBOX, f), "utf8"))) : [];
const reportBody = (checkId, email, over = {}) => ({ checkId, email, locale: "en", marketingConsent: false, consentTextVersion: "2026-12-v1", ...over });

async function sql(text, params = []) {
  const c = new pg.Client({ connectionString: DATABASE_URL });
  await c.connect();
  try {
    return (await c.query(text, params)).rows;
  } finally {
    await c.end();
  }
}

const checkA = await seed("grade-a.json");

// L1: recipient cap bypass with sub-addressing (D1)
{
  const before = mails().length;
  const statuses = [];
  for (let c = 0; c < 2; c++) {
    const ip = freshIp();
    for (let i = 0; i < 5; i++) statuses.push((await post(APP, "/api/v1/report-requests", reportBody(checkA, `victim+${c}${i}@corp-fixture.eu`), { ip })).status);
  }
  const got = mails().slice(before).filter((m) => m.to.replace(/\+[^@]*@/, "@") === "victim@corp-fixture.eu").length;
  report("L1 recipient cap via +tag", got > 2, `2 clients x 5 requests -> statuses ${JSON.stringify(statuses)}; emails delivered to mailbox victim@corp-fixture.eu: ${got} (cap is 2/7 days)`);
}

// L2: forged marketing consent completed by the victim's "Download PDF" click (DOI)
{
  const victim = `dsgvo-${randomBytes(3).toString("hex")}@corp-fixture.eu`;
  const r = await post(APP, "/api/v1/report-requests", reportBody(checkA, victim, { marketingConsent: true }));
  const mail = mails().find((m) => m.to === victim);
  const token = /#t=([A-Za-z0-9_-]{43})/.exec(mail?.text ?? "")?.[1];
  const mentions = /market|monthly|newsletter|post-quantum readiness/i.test(mail?.text ?? "");
  // The victim opens the link and clicks "Download PDF" (same request the page makes).
  const c = await post(APP, "/api/v1/report-requests/confirm", { token });
  const lead = await sql("SELECT consent_text_version, consented_at, confirmed_at FROM email_leads WHERE email = $1", [victim]);
  report(
    "L2 marketing consent set by a third party",
    lead.length === 1 && !mentions,
    `request ${r.status}; email mentions marketing: ${mentions}; confirm ${c.status} ${c.headers.get("content-type")}; X-QR-Unsubscribe-Url set: ${c.headers.has("x-qr-unsubscribe-url")}; email_leads rows: ${JSON.stringify(lead)}`,
  );
}

// L3: Host / X-Forwarded-Host link poisoning (T6)
{
  const evil = { host: "evil-fixture.eu", "x-forwarded-host": "evil-fixture.eu", "x-forwarded-proto": "https", forwarded: "host=evil-fixture.eu;proto=https" };
  const s = await post(APP, "/api/v1/shares", { checkId: checkA }, { headers: evil });
  const shareUrl = JSON.parse(s.text).shareUrl ?? "";
  const victim = `host-${randomBytes(3).toString("hex")}@corp-fixture.eu`;
  await post(APP, "/api/v1/report-requests", reportBody(checkA, victim), { headers: evil });
  const mailText = mails().find((m) => m.to === victim)?.text ?? "";
  const token = shareUrl.split("/g/")[1];
  const page = await fetch(`${APP}/g/${token}`, { headers: { "x-forwarded-host": "evil-fixture.eu", "x-forwarded-for": freshIp(), host: "evil-fixture.eu" } });
  const html = await page.text();
  const og = /<meta property="og:image" content="([^"]+)"/.exec(html)?.[1] ?? "(none)";
  const slash = await fetch(`${APP}/g/${token}/`, { redirect: "manual", headers: { "x-forwarded-host": "evil-fixture.eu", "x-forwarded-for": freshIp() } });
  const loc = slash.headers.get("location") ?? "(none)";
  const poisoned = [shareUrl, mailText, og, loc, html].some((x) => x.includes("evil-fixture"));
  report("L3 Host/X-Forwarded-Host poisoning", poisoned, `share ${s.status} ${shareUrl}; email link origin ok: ${mailText.includes(`${APP}/report/confirm#t=`)}; og:image ${og}; trailing-slash ${slash.status} Location ${loc}`);
}

// L4: CSRF / Origin bypass on every POST (T5)
{
  const victim = `csrf-${randomBytes(3).toString("hex")}@corp-fixture.eu`;
  const variants = [
    [null, "application/json"],
    ["null", "application/json"],
    [`${APP}.evil-fixture.eu`, "application/json"],
    [`${APP}/`, "application/json"],
    [APP.replace("127.0.0.1", "localhost"), "application/json"],
    [APP, "text/plain"],
    [APP, "application/x-www-form-urlencoded"],
  ];
  const res = [];
  for (const [origin, ct] of variants) {
    for (const [p, b] of [
      ["/api/v1/shares", { checkId: checkA }],
      ["/api/v1/report-requests", reportBody(checkA, victim)],
      ["/api/v1/report-requests/confirm", { token: "A".repeat(43) }],
      ["/api/v1/leads/unsubscribe", { token: "A".repeat(43) }],
    ]) {
      res.push(`${origin}|${ct}|${p}=${(await post(APP, p, b, { origin, ct })).status}`);
    }
  }
  // A same-origin text/plain unsubscribe answers 204 by design (no oracle, nothing deleted): only
  // a 2xx for a foreign/missing Origin, or any side effect, counts as a bypass.
  const bad = res.filter((x) => /=(2\d\d)$/.test(x) && !x.startsWith(`${APP}|`));
  const sameOrigin2xx = res.filter((x) => /=(2\d\d)$/.test(x) && x.startsWith(`${APP}|`));
  report("L4 CSRF/Origin", bad.length > 0 || mails().some((m) => m.to === victim), `${res.length} cross-origin/simple requests; cross-origin 2xx: ${JSON.stringify(bad)}; same-origin non-JSON 2xx (by design, no effect): ${sameOrigin2xx.length}; email sent: ${mails().some((m) => m.to === victim)}`);
}

// L5: email header injection (T1)
{
  const before = mails().length;
  const payloads = [
    "a@corp-fixture.eu\r\nBcc: v@corp-fixture.eu",
    "a@corp-fixture.eu\nSubject: pwned",
    "a@corp-fixture.eu%0d%0aBcc:v@corp-fixture.eu",
    "a@corp-fixture.eu Bcc: v@corp-fixture.eu",
    "\"x\\r\\nBcc:v\"@corp-fixture.eu",
    "A <a@corp-fixture.eu>",
    "a@corp-fixture.eu,v@corp-fixture.eu",
  ];
  const st = [];
  for (const e of payloads) st.push((await post(APP, "/api/v1/report-requests", reportBody(checkA, e))).status);
  report("L5 email header injection", st.some((s) => s !== 400) || mails().length !== before, `statuses ${JSON.stringify(st)}; new outbox files ${mails().length - before}`);
}

// L6: share-token enumeration (S1)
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
  // The attacker simply rotates the (here unproxied) client identity: per-client limit only.
  const ok = Object.keys(codes).some((k) => k.startsWith("200") && !k.includes("rate-limited"));
  report("L6 share-token enumeration", ok, `125 random tokens from one client -> ${JSON.stringify(codes)}; OG after limit ${og.status}`);
}

// L7: information leaks in error responses
{
  const probes = [];
  const add = async (name, p) => {
    const r = await p;
    probes.push({ name, status: r.status, body: (r.text ?? "").slice(0, 160) });
  };
  await add("bad json", post(APP, "/api/v1/report-requests", "{"));
  await add("big body", post(APP, "/api/v1/report-requests", JSON.stringify({ x: "a".repeat(5000) })));
  await add("proto pollution", post(APP, "/api/v1/shares", '{"checkId":"0b8f4f3e-1c2d-4e5f-9a0b-0000000000a1","__proto__":{"x":1}}'));
  await add("unknown check", post(APP, "/api/v1/shares", { checkId: randomUUID() }));
  await add("db down: share", post(APP_NODB, "/api/v1/shares", { checkId: checkA }));
  await add("db down: report", post(APP_NODB, "/api/v1/report-requests", reportBody(checkA, "dbdown@corp-fixture.eu")));
  await add("db down: confirm", post(APP_NODB, "/api/v1/report-requests/confirm", { token: "A".repeat(43) }));
  for (const u of [`${APP}/api/v1/shares`, `${APP}/g/%00`, `${APP}/g/${"A".repeat(5000)}`, `${APP}/g/..%2f..%2fetc%2fpasswd`, `${APP_NODB}/g/${"A".repeat(22)}`, `${APP_NODB}/g/${"A".repeat(22)}/opengraph-image`]) {
    const r = await fetch(u, { headers: { "x-forwarded-for": freshIp() } });
    const t = await r.text();
    probes.push({ name: `GET ${u.replace(/A{20,}/, "A…")}`.slice(0, 80), status: r.status, body: t.replace(/\s+/g, " ").slice(0, 0) });
    if (/at \w+ \(|node_modules|\/Users\/|ECONNREFUSED|postgres|ZodError|stack/i.test(t)) probes.push({ name: "LEAK in " + u.slice(0, 60), status: r.status, body: t.match(/.{0,60}(at \w+ \(|node_modules|\/Users\/|ECONNREFUSED|postgres|ZodError|stack).{0,60}/i)?.[0] });
  }
  const leaks = probes.filter((p) => p.name.startsWith("LEAK") || /node_modules|\/Users\/|ECONNREFUSED|ZodError|at \w+ \(/.test(p.body ?? ""));
  report("L7 error-response info leak", leaks.length > 0, JSON.stringify(probes));
}

// L8: timing oracle on the "silent" recipient cap (D1 says: no oracle)
{
  const capped = `cap-${randomBytes(3).toString("hex")}@corp-fixture.eu`;
  for (let i = 0; i < 2; i++) await post(APP, "/api/v1/report-requests", reportBody(checkA, capped));
  const t = { capped: [], fresh: [] };
  for (let i = 0; i < 15; i++) {
    t.capped.push((await post(APP, "/api/v1/report-requests", reportBody(checkA, capped))).ms);
    t.fresh.push((await post(APP, "/api/v1/report-requests", reportBody(checkA, `fresh-${i}-${randomBytes(3).toString("hex")}@corp-fixture.eu`))).ms);
  }
  const med = (a) => a.sort((x, y) => x - y)[Math.floor(a.length / 2)];
  const mc = med(t.capped), mf = med(t.fresh);
  const sep = Math.max(...t.capped) < Math.min(...t.fresh);
  report("L8 recipient-cap timing oracle", mf > mc * 1.5 && sep, `median capped ${mc.toFixed(1)} ms vs fresh ${mf.toFixed(1)} ms; distributions fully separated: ${sep}`);
}

// L9: PDF content/headers (T3) via a real confirm
{
  const me = `pdf-${randomBytes(3).toString("hex")}@corp-fixture.eu`;
  await post(APP, "/api/v1/report-requests", reportBody(checkA, me));
  const token = /#t=([A-Za-z0-9_-]{43})/.exec(mails().find((m) => m.to === me)?.text ?? "")?.[1];
  const r = await post(APP, "/api/v1/report-requests/confirm", { token });
  const forbidden = ["/JavaScript", "/JS ", "/URI", "/Launch", "/OpenAction", "/AA ", "/EmbeddedFile", "/AcroForm", "/XFA", "/GoToR", "/SubmitForm"].filter((k) => r.text.includes(k));
  const cd = r.headers.get("content-disposition");
  report("L9 PDF active content / header injection", forbidden.length > 0 || cd !== 'attachment; filename="quantumready-tls-report.pdf"', `${r.status} ${r.headers.get("content-type")} ${r.buf.length} bytes, %PDF=${r.text.startsWith("%PDF")}, CD=${cd}, csp=${r.headers.get("content-security-policy")}, forbidden=${JSON.stringify(forbidden)}`);
}

console.log(`\n${worked} attack(s) worked`);
process.exit(worked);
