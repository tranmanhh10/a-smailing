import { readFile, readdir } from 'node:fs/promises';
import { createClient } from '@libsql/client';

try { process.loadEnvFile('.env'); } catch {}

const url = process.env.TURSO_DATABASE_URL;
const authToken = process.env.TURSO_AUTH_TOKEN;
if (!url || !authToken) {
  console.error('Set TURSO_DATABASE_URL and TURSO_AUTH_TOKEN first.');
  process.exit(1);
}
const client = createClient({ url, authToken });

const files = [
  ...(await readdir('drizzle')).filter(name => name.endsWith('.sql')).sort().map(name => 'drizzle/' + name),
  'auth/schema.sql',
  'auth/challenges.sql'
];

function statements(sql) {
  return sql.replace(/-->\s*statement-breakpoint/g, '')
    .split(/;\s*\n/)
    .map(part => part.trim().replace(/;+$/, ''))
    .filter(Boolean);
}

await client.execute('CREATE TABLE IF NOT EXISTS turso_migrations (name TEXT PRIMARY KEY)');
const applied = new Set((await client.execute('SELECT name FROM turso_migrations')).rows.map(row => row.name));

for (const file of files) {
  if (applied.has(file)) {
    console.log('skip (already applied):', file);
    continue;
  }
  const parts = statements(await readFile(file, 'utf8'));
  for (const statement of parts) await client.execute(statement);
  await client.execute({ sql: 'INSERT INTO turso_migrations VALUES (?)', args: [file] });
  console.log('applied:', file, `(${parts.length} statements)`);
}
client.close();
