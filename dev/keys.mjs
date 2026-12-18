// Writes .env with a fresh Ed25519 signing key and a manufacturer key for local dev + `sam deploy`.
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { existsSync, writeFileSync } from 'node:fs';

if (existsSync('.env')) { console.log('.env already exists, keeping it (delete it to rotate keys).'); process.exit(0); }
const { privateKey } = generateKeyPairSync('ed25519');
const signing = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
const admin = randomBytes(9).toString('base64url');
writeFileSync('.env', `SIGNING_KEY=${signing}\nADMIN_KEY=${admin}\nTABLE=asliheat\nDDB_ENDPOINT=http://localhost:8000\n`);
console.log(`Wrote .env. Manufacturer key: ${admin}`);
