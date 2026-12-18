// End-to-end check of the trust logic against DynamoDB Local. Run: npm run db && npm run test
import assert from 'node:assert/strict';
import { DynamoDBClient, CreateTableCommand } from '@aws-sdk/client-dynamodb';

process.env.TABLE = `asliheat-test-${Date.now()}`;
const ddb = new DynamoDBClient({ endpoint: process.env.DDB_ENDPOINT, region: 'local', credentials: { accessKeyId: 'x', secretAccessKey: 'x' } });
await ddb.send(new CreateTableCommand({
  TableName: process.env.TABLE, BillingMode: 'PAY_PER_REQUEST',
  AttributeDefinitions: [{ AttributeName: 'pk', AttributeType: 'S' }], KeySchema: [{ AttributeName: 'pk', KeyType: 'HASH' }],
}));
const { handler, makeToken } = await import('../src/app.mjs');
const call = async (path, body, headers = {}) => {
  const r = await handler({ rawPath: path, requestContext: { http: { method: body ? 'POST' : 'GET' } }, headers, body: body && JSON.stringify(body) });
  return { code: r.statusCode, ...JSON.parse(r.body) };
};

assert.equal((await call('/api/issue', { brand: 'X' }, { 'x-admin-key': 'nope' })).code, 401);
const { labels } = await call('/api/issue', { brand: 'Usha', model: 'HC 423', watts: '2000', bis: 'CM/L-1234567', batch: 'B1', count: 2 }, { 'x-admin-key': process.env.ADMIN_KEY });
assert.equal(labels.length, 2);
const [a, b] = labels;
const near = { lat: 28.61, lng: 77.2 }, far = { lat: 13.08, lng: 80.27 };

assert.equal((await call('/api/verify', { t: a.token, device: 'shop', ...near })).status, 'unclaimed');
assert.equal((await call('/api/claim', { t: a.token, pin: 'WRONG1', device: 'buyer' })).code, 400);
assert.equal((await call('/api/claim', { t: a.token, pin: a.pin.toLowerCase(), device: 'buyer', ...near })).status, 'yours');
assert.equal((await call('/api/claim', { t: a.token, pin: a.pin, device: 'cloner' })).code, 409);
assert.equal((await call('/api/verify', { t: a.token, device: 'buyer' })).status, 'yours');
assert.equal((await call('/api/verify', { t: a.token, device: 'cloner', ...far })).status, 'taken');

// tampered payload, forged signature, signed-but-unregistered
const [body, sig] = b.token.split('.');
const tampered = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(body, 'base64url')), w: '3000' })).toString('base64url');
assert.equal((await call('/api/verify', { t: `${tampered}.${sig}` })).status, 'forged');
assert.equal((await call('/api/verify', { t: 'garbage' })).status, 'forged');
assert.equal((await call('/api/verify', { t: makeToken({ i: 'ghost', b: 'Usha', m: 'X', w: '1', l: 'x' }) })).status, 'unknown');

// lockout after 5 bad PINs, even with the right one afterwards
for (let k = 0; k < 5; k++) await call('/api/claim', { t: b.token, pin: 'AAAAAA', device: 'x' });
assert.equal((await call('/api/claim', { t: b.token, pin: b.pin, device: 'x' })).code, 429);

const s = await call('/api/stats');
assert.equal(s.issued, 2);
assert.equal(s.claimed, 1);
assert.deepEqual(new Set(s.alerts.map((e) => e.kind)), new Set(['clone_far', 'forged', 'unknown', 'locked']));
console.log('all checks passed');
