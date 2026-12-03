// Shared request-body readers for the broker's two browser-facing forms (the
// Entry Form and the Repo Grants page) and its JSON API.
//
// The byte cap is enforced WHILE reading: a chunked body must not buffer past
// the limit before being rejected.

export const MAX_BODY_BYTES = 256 * 1024;

/**
 * How far past the cap a body is drained before the request is aborted.
 *
 * Answering while the peer is still uploading leaves bytes in the pipe; the
 * server closes the connection, but the client can race its next request onto
 * it (observed as a follow-up GET receiving the previous 413/400 response).
 * Draining a bounded slack lets a body that only just exceeds the cap finish
 * first, so its rejection never races the next request. Anything larger is
 * still cut off at cap + slack, so the read stays bounded.
 */
export const BODY_DRAIN_SLACK_BYTES = 64 * 1024;

/** Read the request body, throwing once it passes maxBytes (+ bounded slack). */
export async function readBodyLimited(request: Request, maxBytes: number): Promise<string> {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let overLimit = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) {
        overLimit = true;
        if (size > maxBytes + BODY_DRAIN_SLACK_BYTES) {
          await reader.cancel().catch(() => undefined);
          throw new Error("body too large");
        }
        // Drop the bytes (never buffer past the cap) but keep reading until the
        // peer finishes, then reject above.
        continue;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  if (overLimit) throw new Error("body too large");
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
