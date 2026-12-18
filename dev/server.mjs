// Local runner: wraps the Lambda handler in a plain HTTP server, backed by DynamoDB Local.
import http from 'node:http';
import { DynamoDBClient, CreateTableCommand } from '@aws-sdk/client-dynamodb';

const ddb = new DynamoDBClient({ endpoint: process.env.DDB_ENDPOINT, region: 'local', credentials: { accessKeyId: 'x', secretAccessKey: 'x' } });
await ddb.send(new CreateTableCommand({
  TableName: process.env.TABLE, BillingMode: 'PAY_PER_REQUEST',
  AttributeDefinitions: [{ AttributeName: 'pk', AttributeType: 'S' }], KeySchema: [{ AttributeName: 'pk', KeyType: 'HASH' }],
})).catch((e) => { if (e.name !== 'ResourceInUseException') throw e; });

const { handler } = await import('../src/app.mjs');
const port = process.env.PORT || 3000;
http.createServer(async (req, res) => {
  let body = '';
  for await (const c of req) body += c;
  const url = new URL(req.url, 'http://x');
  const r = await handler({ rawPath: url.pathname, requestContext: { http: { method: req.method } }, headers: req.headers, body });
  res.writeHead(r.statusCode, r.headers).end(r.body);
}).listen(port, () => console.log(`AsliHeat on http://localhost:${port}`));
