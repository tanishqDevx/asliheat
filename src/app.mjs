import { readFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey, sign, verify, randomBytes, randomInt, createHash } from 'node:crypto';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, UpdateCommand, PutCommand, ScanCommand, BatchWriteCommand } from '@aws-sdk/lib-dynamodb';

const TABLE = process.env.TABLE;
const local = process.env.DDB_ENDPOINT;
const db = DynamoDBDocumentClient.from(
  new DynamoDBClient(local ? { endpoint: local, region: 'local', credentials: { accessKeyId: 'x', secretAccessKey: 'x' } } : {}),
  { marshallOptions: { removeUndefinedValues: true } },
);

// ponytail: signing key lives in a NoEcho env var; move to Secrets Manager / KMS for production.
const priv = createPrivateKey({ key: Buffer.from(process.env.SIGNING_KEY, 'base64'), format: 'der', type: 'pkcs8' });
const pub = createPublicKey(priv);
const PUB_RAW = pub.export({ format: 'jwk' }).x; // raw Ed25519 key, base64url — browser verifies offline with it
const HTML = readFileSync(new URL('./index.html', import.meta.url), 'utf8').replace('__PUBKEY__', PUB_RAW);
const SW = `self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(clients.claim()));
self.addEventListener('fetch',e=>{if(e.request.mode!=='navigate')return;
e.respondWith(fetch(e.request).then(r=>{const c=r.clone();caches.open('asli').then(x=>x.put('/',c));return r}).catch(()=>caches.match('/')))});`;

const PIN_CHARS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // no 0/O/1/I/L
const MAX_FAILS = 5;
const FLAGS = new Set(['forged', 'unknown', 'clone', 'clone_far', 'spread', 'report', 'locked']);

const json = (statusCode, body) => ({ statusCode, headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
const b64u = (b) => Buffer.from(b).toString('base64url');
const hashPin = (id, pin) => createHash('sha256').update(`${id}:${pin}`).digest('hex');
const key = (id) => ({ pk: `unit#${id}` });
const str = (v, n = 40) => String(v ?? '').trim().slice(0, n);

export function makeToken(p) {
  const body = b64u(JSON.stringify(p));
  return `${body}.${b64u(sign(null, Buffer.from(body), priv))}`;
}

export function readToken(t) {
  const [body, sig, extra] = String(t ?? '').split('.');
  if (!body || !sig || extra !== undefined) return null;
  try {
    if (!verify(null, Buffer.from(body), pub, Buffer.from(sig, 'base64url'))) return null;
    return JSON.parse(Buffer.from(body, 'base64url'));
  } catch {
    return null;
  }
}

// Round to ~1 km so we never store a customer's exact location.
function loc(b) {
  const lat = Number(b.lat), lng = Number(b.lng);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180) return null;
  return { lat: Math.round(lat * 100) / 100, lng: Math.round(lng * 100) / 100 };
}

function km(a, b) {
  if (!a || !b) return 0;
  const r = Math.PI / 180, dLat = (b.lat - a.lat) * r, dLng = (b.lng - a.lng) * r;
  const h = Math.sin(dLat / 2) ** 2 + Math.cos(a.lat * r) * Math.cos(b.lat * r) * Math.sin(dLng / 2) ** 2;
  return 12742 * Math.asin(Math.sqrt(h));
}

function logEvent(kind, p, where) {
  return db.send(new PutCommand({
    TableName: TABLE,
    Item: { pk: `evt#${Date.now()}#${randomBytes(3).toString('hex')}`, kind, unit: p?.i, model: p ? `${p.b} ${p.m}` : undefined, batch: p?.n, loc: where, at: new Date().toISOString() },
  }));
}

async function issue(b, headers) {
  if (!process.env.ADMIN_KEY || headers['x-admin-key'] !== process.env.ADMIN_KEY) return json(401, { error: 'That manufacturer key is wrong.' });
  const p = { b: str(b.brand, 24), m: str(b.model, 24), w: str(b.watts, 6), l: str(b.bis, 24), n: str(b.batch, 16) };
  if (!p.b || !p.m || !p.w || !p.l) return json(400, { error: 'Fill in brand, model, wattage and ISI licence number.' });
  const count = Math.min(Math.max(parseInt(b.count, 10) || 1, 1), 48);
  const issuedAt = new Date().toISOString();
  const labels = [];
  for (let k = 0; k < count; k++) {
    const id = randomBytes(6).toString('base64url');
    const pin = Array.from({ length: 6 }, () => PIN_CHARS[randomInt(PIN_CHARS.length)]).join('');
    labels.push({ id, pin, token: makeToken({ i: id, ...p, d: issuedAt.slice(0, 10) }) });
  }
  for (let k = 0; k < labels.length; k += 25) {
    await db.send(new BatchWriteCommand({
      RequestItems: { [TABLE]: labels.slice(k, k + 25).map(({ id, pin }) => ({ PutRequest: { Item: { ...key(id), ...p, pinHash: hashPin(id, pin), issuedAt, scans: 0 } } })) },
    }));
  }
  return json(200, { labels });
}

async function check(b) {
  const p = readToken(b.t), where = loc(b), dev = str(b.device, 64) || 'anon';
  if (!p) { await logEvent('forged', null, where); return json(200, { status: 'forged' }); }
  let u;
  try {
    ({ Attributes: u } = await db.send(new UpdateCommand({
      TableName: TABLE, Key: key(p.i),
      UpdateExpression: 'ADD scans :one, devices :d',
      ConditionExpression: 'attribute_exists(pk)',
      ExpressionAttributeValues: { ':one': 1, ':d': new Set([dev]) },
      ReturnValues: 'ALL_NEW',
    })));
  } catch (e) {
    if (e.name !== 'ConditionalCheckFailedException') throw e;
    // Valid signature but not in the registry: the signing key may have leaked.
    await logEvent('unknown', p, where);
    return json(200, { status: 'unknown', product: p });
  }
  let status;
  if (u.claimedAt) {
    status = u.claimDevice === dev ? 'yours' : 'taken';
    if (status === 'taken') await logEvent(km(u.claimLoc, where) > 100 ? 'clone_far' : 'clone', p, where);
  } else {
    status = 'unclaimed';
    if (u.devices.size >= 5) await logEvent('spread', p, where);
  }
  return json(200, { status, product: p, scans: u.scans, claimedAt: u.claimedAt, issuedAt: u.issuedAt });
}

async function claim(b) {
  const p = readToken(b.t), where = loc(b), dev = str(b.device, 64) || 'anon';
  if (!p) return json(400, { error: 'This label was not issued by a registered manufacturer.' });
  const pin = String(b.pin ?? '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  const claimedAt = new Date().toISOString();
  try {
    await db.send(new UpdateCommand({
      TableName: TABLE, Key: key(p.i),
      UpdateExpression: 'SET claimedAt = :now, claimDevice = :d, claimLoc = :l',
      ConditionExpression: 'attribute_exists(pk) AND attribute_not_exists(claimedAt) AND pinHash = :h AND (attribute_not_exists(fails) OR fails < :max)',
      ExpressionAttributeValues: { ':now': claimedAt, ':d': dev, ':l': where, ':h': hashPin(p.i, pin), ':max': MAX_FAILS },
    }));
  } catch (e) {
    if (e.name !== 'ConditionalCheckFailedException') throw e;
    const { Item } = await db.send(new GetCommand({ TableName: TABLE, Key: key(p.i) }));
    if (!Item) return json(404, { error: 'This label is not in the registry.' });
    if (Item.claimedAt) return json(409, { status: Item.claimDevice === dev ? 'yours' : 'taken', error: 'This heater is already registered.' });
    if ((Item.fails ?? 0) >= MAX_FAILS) return json(429, { error: 'Too many wrong codes. This label is now locked. Contact the manufacturer.' });
    const { Attributes } = await db.send(new UpdateCommand({ TableName: TABLE, Key: key(p.i), UpdateExpression: 'ADD fails :one', ExpressionAttributeValues: { ':one': 1 }, ReturnValues: 'UPDATED_NEW' }));
    const left = MAX_FAILS - Attributes.fails;
    if (left <= 0) await logEvent('locked', p, where);
    return json(400, { error: left > 0 ? `That code doesn't match the panel. ${left} ${left === 1 ? 'try' : 'tries'} left.` : 'Too many wrong codes. This label is now locked. Contact the manufacturer.' });
  }
  await logEvent('claim', p, where);
  return json(200, { status: 'yours', claimedAt });
}

async function report(b) {
  await logEvent('report', readToken(b.t), loc(b));
  return json(200, { ok: true });
}

async function stats() {
  const rows = [];
  let ExclusiveStartKey;
  do { // ponytail: full table scan, fine for a pilot; add a GSI on event kind past ~100k rows.
    const r = await db.send(new ScanCommand({ TableName: TABLE, ExclusiveStartKey }));
    rows.push(...r.Items);
    ExclusiveStartKey = r.LastEvaluatedKey;
  } while (ExclusiveStartKey);
  const units = rows.filter((r) => r.pk.startsWith('unit#'));
  const events = rows.filter((r) => r.pk.startsWith('evt#')).sort((a, b) => (a.pk < b.pk ? 1 : -1)).map(({ kind, unit, model, batch, loc, at }) => ({ kind, unit, model, batch, loc, at }));
  return json(200, {
    issued: units.length,
    claimed: units.filter((u) => u.claimedAt).length,
    scans: units.reduce((s, u) => s + (u.scans ?? 0), 0),
    alerts: events.filter((e) => FLAGS.has(e.kind)).slice(0, 200),
    recent: events.slice(0, 40),
  });
}

export const handler = async (e) => {
  const method = e.requestContext.http.method, path = e.rawPath;
  try {
    if (method === 'GET' && path === '/sw.js') return { statusCode: 200, headers: { 'content-type': 'text/javascript' }, body: SW };
    if (method === 'GET' && path === '/api/stats') return await stats();
    if (method === 'GET' && !path.startsWith('/api/')) return { statusCode: 200, headers: { 'content-type': 'text/html; charset=utf-8' }, body: HTML };
    if (method !== 'POST') return json(404, { error: 'Not found.' });
    let b;
    try { b = JSON.parse(e.isBase64Encoded ? Buffer.from(e.body ?? '', 'base64').toString() : e.body || '{}'); } catch { return json(400, { error: 'Request body must be JSON.' }); }
    const headers = Object.fromEntries(Object.entries(e.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
    if (path === '/api/issue') return await issue(b, headers);
    if (path === '/api/verify') return await check(b);
    if (path === '/api/claim') return await claim(b);
    if (path === '/api/report') return await report(b);
    return json(404, { error: 'Not found.' });
  } catch (err) {
    console.error(err);
    return json(500, { error: 'The server hit an error. Try again in a moment.' });
  }
};
