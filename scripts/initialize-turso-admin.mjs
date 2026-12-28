import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { createClient } from '@libsql/client';
import { emailOf, encodePassword, nextId } from '../auth/secrets.mjs';

try { process.loadEnvFile('.env'); } catch {}

const url = process.env.TURSO_DATABASE_URL;
const authToken = process.env.TURSO_AUTH_TOKEN;
if (!url || !authToken) {
  console.error('Set TURSO_DATABASE_URL and TURSO_AUTH_TOKEN first.');
  process.exit(1);
}
const client = createClient({ url, authToken });
const exists = executor => executor.execute("SELECT 1 FROM memberships WHERE role='admin' LIMIT 1")
  .then(result => result.rows.length > 0);

async function setup() {
  if (await exists(client)) throw new Error('An administrator already exists.');
  if (!process.stdin.isTTY) throw new Error('Use an interactive terminal for initial setup.');
  let hideInput = false;
  const output = new Writable({
    write(data, encoding, done) {
      if (hideInput) done();
      else process.stdout.write(data, encoding, done);
    }
  });
  const terminal = createInterface({ input: process.stdin, output, terminal: true });
  let email, encoded;
  try {
    email = emailOf(await terminal.question('Administrator email: '));
    if (!email) throw new Error('Enter a valid email address.');
    hideInput = true;
    console.log('Initial password (hidden, minimum 15 characters):');
    const password = await terminal.question('');
    console.log('Repeat initial password (hidden):');
    if (password !== await terminal.question('')) throw new Error('Passwords do not match.');
    encoded = await encodePassword(password);
  } finally { terminal.close(); }
  const id = nextId();
  const tx = await client.transaction('write');
  try {
    if (await exists(tx)) throw new Error('An administrator already exists.');
    await tx.execute({ sql: 'INSERT INTO accounts (id,email,password_hash) VALUES (?,?,?)', args: [id, email, encoded] });
    await tx.execute({ sql: "INSERT INTO memberships (user_id,role) VALUES (?,'admin')", args: [id] });
    await tx.commit();
  } catch (error) {
    await tx.rollback().catch(() => {});
    throw error;
  }
  console.log('Administrator created.\nEmail: ' + email + '\nUser ID: ' + id);
}

setup().catch(error => { console.error(error.message); process.exitCode = 1; }).finally(() => client.close());
