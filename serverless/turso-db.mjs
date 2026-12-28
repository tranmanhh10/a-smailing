import { createClient } from '@libsql/client';

const bound = Symbol('bound-statement');

function wrap(result) {
  return {
    results: result.rows,
    success: true,
    meta: {
      changes: result.rowsAffected ?? 0,
      last_row_id: result.lastInsertRowid === undefined ? undefined : Number(result.lastInsertRowid),
      duration: 0,
      served_by: 'turso'
    }
  };
}

function facade(executor) {
  function prepare(sql) {
    let values = [];
    const statement = {
      bind(...args) {
        values = args;
        return statement;
      },
      async first(key) {
        const { rows } = await executor.execute({ sql, args: values });
        const row = rows[0];
        if (row === undefined) return null;
        return key === undefined ? row : row[key] ?? null;
      },
      all: async () => wrap(await executor.execute({ sql, args: values })),
      run: async () => ({ meta: { changes: (await executor.execute({ sql, args: values })).rowsAffected ?? 0 } }),
      [bound]: () => ({ sql, args: values })
    };
    return statement;
  }
  return {
    prepare,
    batch: async statements => {
      const steps = statements.map(statement => statement[bound]());
      return (await executor.batch(steps)).map(wrap);
    }
  };
}

let cached;

function client(env) {
  const url = env.TURSO_DATABASE_URL;
  const authToken = env.TURSO_AUTH_TOKEN;
  if (!url || !authToken) return null;
  if (!cached || cached.url !== url || cached.token !== authToken) {
    cached?.client.close?.();
    cached = { url, token: authToken, client: createClient({ url, authToken }) };
  }
  return cached.client;
}

export function connect(env) {
  const raw = client(env);
  if (!raw) return null;
  return {
    DB: facade({
      execute: step => raw.execute(step),
      batch: steps => raw.batch(steps, 'write')
    }),
    async transaction(work) {
      const tx = await raw.transaction('write');
      try {
        const result = await work(facade({
          execute: step => tx.execute(step),
          batch: async steps => {
            if (typeof tx.batch === 'function') return (await tx.batch(steps)).map(wrap);
            const results = [];
            for (const step of steps) results.push(wrap(await tx.execute(step)));
            return results;
          }
        }));
        await tx.commit();
        return result;
      } catch (error) {
        await tx.rollback().catch(() => {});
        throw error;
      }
    }
  };
}
