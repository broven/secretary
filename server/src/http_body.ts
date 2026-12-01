// Shared request-body readers for the broker's two browser-facing forms (the
// Entry Form and the Repo Grants page) and its JSON API.
//
// The byte cap is enforced WHILE reading: a chunked body must not buffer past
// the limit before being rejected.

export const MAX_BODY_BYTES = 256 * 1024;

/** Read the request body, throwing as soon as the byte count passes maxBytes. */
export async function readBodyLimited(request: Request, maxBytes: number): Promise<string> {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new Error("body too large");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

/** Parse a bounded `application/x-www-form-urlencoded` (or multipart) body. */
export async function readFormBodyLimited(request: Request): Promise<FormData> {
  const lengthHeader = Number(request.headers.get("content-length") ?? 0);
  if (lengthHeader > MAX_BODY_BYTES) throw new Error("body too large");

  const text = await readBodyLimited(request, MAX_BODY_BYTES);
  const contentType = request.headers.get("content-type");
  const headers = contentType ? { "Content-Type": contentType } : undefined;
  return new Response(text, { headers }).formData();
}
