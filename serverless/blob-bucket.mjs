import { put, get, head, del } from '@vercel/blob';

export function blobBucket(env) {
  const token = env.BLOB_READ_WRITE_TOKEN;
  if (!token) return null;
  const command = { token };
  return {
    async put(key, value, options) {
      const body = typeof value === 'string' || value instanceof ReadableStream || value instanceof Blob ?
        value : new Blob([value]);
      await put(key, body, {
        ...command, access: 'private', addRandomSuffix: false, allowOverwrite: true,
        contentType: options?.httpMetadata?.contentType
      });
    },
    async get(key) {
      const result = await get(key, { ...command, access: 'private' });
      if (!result || result.statusCode !== 200) return null;
      const { stream, blob } = result;
      return {
        body: stream,
        httpMetadata: { contentType: blob.contentType },
        httpEtag: blob.etag,
        size: blob.size,
        text: async () => new Response(stream).text()
      };
    },
    async head(key) {
      try {
        const meta = await head(key, command);
        if (!meta) return null;
        return {
          httpMetadata: { contentType: meta.contentType },
          httpEtag: meta.etag,
          size: meta.size
        };
      } catch {
        return null;
      }
    },
    async delete(keys) {
      const list = [keys].flat().filter(Boolean);
      if (list.length) await del(list, command);
    }
  };
}
