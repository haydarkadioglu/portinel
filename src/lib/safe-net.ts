// ============================================================================
// safe-net.ts — Outgoing connections to addresses chosen by users.
//
// A hostname says nothing about where it leads, and its DNS answer can change
// between a check and the connection. So the check happens inside the lookup
// that the socket itself uses: the address that was checked is the address that
// gets connected. Private ranges stay allowed (see isSsrfBlocked).
// ============================================================================
import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { Readable, pipeline } from "node:stream";
import zlib from "node:zlib";
import { isSsrfBlocked, isUrlSsrfBlocked } from "./validation";

export class BlockedAddressError extends Error {
  code = "ESSRFBLOCKED";
  constructor(host: string) {
    super(`Blocked target: ${host} points to a metadata, loopback or link-local address.`);
  }
}

/** Drop-in `lookup` for net, tls and http that only returns permitted addresses. */
export const guardedLookup: net.LookupFunction = (hostname, options, callback) => {
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err, "", 0);
    const allowed = addresses.filter((a) => !isSsrfBlocked(a.address));
    if (!allowed.length) return callback(new BlockedAddressError(hostname), "", 0);
    if (options.all) return callback(null, allowed);
    callback(null, allowed[0].address, allowed[0].family);
  });
};

// Pooled sockets were checked when they were opened.
const agentOptions = { keepAlive: true, maxSockets: 32, maxFreeSockets: 8, timeout: 30000 };
const httpAgent = new http.Agent(agentOptions);
const httpsAgent = new https.Agent(agentOptions);

export interface SafeFetchInit {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  redirect?: "manual" | "follow";
  signal?: AbortSignal;
}

function send(url: string, init: SafeFetchInit, retry = true): Promise<Response> {
  return new Promise((resolve, reject) => {
    // Sockets skip the lookup for literal addresses, so those are checked here.
    if (isUrlSsrfBlocked(url)) return reject(new BlockedAddressError(url));
    const secure = url.toLowerCase().startsWith("https:");
    const method = init.method ?? "GET";
    const req = (secure ? https : http).request(url, {
      method,
      agent: secure ? httpsAgent : httpAgent,
      lookup: guardedLookup,
      signal: init.signal,
      headers: {
        accept: "*/*",
        "accept-encoding": "gzip, deflate, br",
        ...Object.fromEntries(Object.entries(init.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])),
        ...(init.body !== undefined && { "content-length": String(Buffer.byteLength(init.body)) }),
      },
    });
    req.once("error", (e: NodeJS.ErrnoException) => {
      // The server may close an idle pooled socket just as it is reused.
      if (retry && req.reusedSocket && e.code === "ECONNRESET" && method !== "POST") send(url, init, false).then(resolve, reject);
      else reject(e);
    });
    req.once("response", (res) => {
      try {
        resolve(toResponse(res, method));
      } catch (e) {
        res.destroy();
        reject(e);
      }
    });
    req.end(init.body);
  });
}

function toResponse(res: http.IncomingMessage, method: string): Response {
  const headers = new Headers();
  for (let i = 0; i < res.rawHeaders.length; i += 2) {
    try {
      headers.append(res.rawHeaders[i], res.rawHeaders[i + 1]);
    } catch {
      /* a malformed header must not hide the rest of the response */
    }
  }
  const status = res.statusCode ?? 0;
  const init = { status, statusText: res.statusMessage, headers };
  if (method === "HEAD" || status === 204 || status === 205 || status === 304) {
    res.resume();
    return new Response(null, init);
  }
  const encoding = headers.get("content-encoding")?.trim().toLowerCase();
  const decoder =
    encoding === "gzip" || encoding === "x-gzip" ? zlib.createGunzip()
    : encoding === "deflate" ? zlib.createInflate()
    : encoding === "br" ? zlib.createBrotliDecompress()
    : null;
  const body: Readable = decoder ? pipeline(res, decoder, () => {}) : res;
  return new Response(Readable.toWeb(body) as ReadableStream<Uint8Array>, init);
}

/** fetch() for user-supplied URLs. Every hop is checked at connection time. */
export async function safeFetch(url: string, init: SafeFetchInit = {}): Promise<Response> {
  let current = url;
  let request = init;
  for (let hop = 0; hop < 6; hop++) {
    const resp = await send(current, request);
    const location = resp.headers.get("location");
    if (request.redirect !== "follow" || !location || ![301, 302, 303, 307, 308].includes(resp.status)) return resp;
    discard(resp);
    current = new URL(location, current).href;
    if (request.method === "POST" && resp.status < 304) request = { ...request, method: "GET", body: undefined };
  }
  throw new Error("Too many redirects");
}

/** The client used for user-supplied URLs; tests replace `fetch`. */
export const outbound = { fetch: safeFetch };

/** Frees the connection when the body is not needed. */
export function discard(resp: Response): void {
  resp.body?.cancel().catch(() => {});
}

/**
 * Reads at most `maxBytes` (after decompression) so that a hostile server
 * cannot exhaust memory.
 */
export async function readBody(resp: Response, maxBytes: number): Promise<{ data: Buffer; truncated: boolean }> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = resp.body?.getReader();
  while (reader) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    size += value.byteLength;
    if (size > maxBytes) {
      reader.cancel().catch(() => {});
      return { data: Buffer.concat(chunks).subarray(0, maxBytes), truncated: true };
    }
  }
  return { data: Buffer.concat(chunks), truncated: false };
}
