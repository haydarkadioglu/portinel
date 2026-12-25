// SSRF tests: names that point at the server itself must never be contacted.
// DNS is simulated; the HTTP server and the sockets are real.
import assert from "node:assert/strict";
import dns from "node:dns";
import dnsPromises from "node:dns/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import { afterEach, mock, test } from "node:test";
import zlib from "node:zlib";
import { outbound, readBody } from "./safe-net";
import { probeWebIntel, runScan } from "./scanner";
import { isSsrfBlocked, isUrlSsrfBlocked } from "./validation";

const realFetch = globalThis.fetch;
afterEach(() => { mock.restoreAll(); globalThis.fetch = realFetch; });

/** Simulates DNS. A function value is asked again on every system lookup. */
function fakeDns(hosts: Record<string, string | (() => string)>) {
  const find = (h: string) => { const v = net.isIP(h) ? h : hosts[h]; return typeof v === "function" ? v() : v; };
  const missing = (h: string) => Object.assign(new Error(`ENOTFOUND ${h}`), { code: "ENOTFOUND" });
  const proto = dnsPromises.Resolver.prototype;
  mock.method(proto, "resolve4", async (h: string) => { const ip = find(h); if (!ip || !net.isIPv4(ip)) throw missing(h); return [ip]; });
  mock.method(proto, "resolve6", async (h: string) => { const ip = find(h); if (!ip || !net.isIPv6(ip)) throw missing(h); return [ip]; });
  mock.method(dns, "lookup", (h: string, o: unknown, cb?: (...a: unknown[]) => void) => {
    const done = (cb ?? o) as (...a: unknown[]) => void;
    const ip = find(h);
    process.nextTick(() => {
      if (!ip) return done(missing(h));
      const family = net.isIP(ip);
      return (o as { all?: boolean })?.all ? done(null, [{ address: ip, family }]) : done(null, ip, family);
    });
  });
}

/** Records outgoing connections without letting any of them leave. */
function recordConnections(): string[] {
  const seen: string[] = [];
  mock.method(net.Socket.prototype, "connect", function (this: net.Socket, ...a: unknown[]) {
    const first = (Array.isArray(a[0]) ? a[0][0] : a[0]) as { host?: string } | number;
    seen.push(String(typeof first === "object" ? first.host : a[1]));
    process.nextTick(() => this.destroy(Object.assign(new Error("refused"), { code: "ECONNREFUSED" })));
    return this;
  });
  return seen;
}

for (const [label, ip] of [["loopback", "127.0.0.1"], ["the cloud metadata service", "169.254.169.254"], ["IPv4-mapped loopback", "::ffff:127.0.0.1"]]) {
  test(`a domain resolving to ${label} is rejected before any connection`, async () => {
    fakeDns({ "evil.example.com": ip });
    globalThis.fetch = (async () => { throw new Error("offline"); }) as typeof fetch;
    const seen = recordConnections();
    const outcome = await runScan({ target: "evil.example.com", scanTypes: ["service", "ssl", "http"], ports: "80" }).then(() => "scanned", (e: Error) => e.message);
    assert.deepEqual(seen, []);
    assert.match(outcome, /blocked/i);
  });
}

test("an internal name known only to the system resolver is checked too", async () => {
  fakeDns({ localhost: "127.0.0.1" });
  mock.method(dnsPromises.Resolver.prototype, "resolve4", async () => { throw new Error("NXDOMAIN"); });
  globalThis.fetch = (async () => { throw new Error("offline"); }) as typeof fetch;
  const seen = recordConnections();
  await assert.rejects(runScan({ target: "localhost", scanTypes: ["service"], ports: "80" }), /blocked/i);
  assert.deepEqual(seen, []);
});

// Private addresses are allowed by design, so the machine's own LAN address
// plays the public site while 127.0.0.1 plays the forbidden one.
const lan = Object.values(os.networkInterfaces()).flat().find((i) => i && i.family === "IPv4" && !i.internal && !i.address.startsWith("169.254."))?.address;

async function site(handler: http.RequestListener) {
  const reached: { host: string; address: string }[] = [];
  const srv = http.createServer((req, res) => {
    reached.push({ host: req.headers.host!.split(":")[0], address: req.socket.localAddress!.replace("::ffff:", "") });
    handler(req, res);
  });
  await new Promise<void>((ok) => srv.listen(0, "0.0.0.0", ok));
  return { reached, port: (srv.address() as net.AddressInfo).port, close: () => { srv.close(); srv.closeAllConnections(); } };
}

test("a redirect to a domain resolving to a blocked address is not followed", { skip: !lan }, async () => {
  fakeDns({ "site.example.com": lan!, "evil.example.com": "127.0.0.1" });
  const s = await site((_q, res) => { res.writeHead(302, { location: `http://evil.example.com:${s.port}/secret`, allow: "GET" }); res.end(); });
  try { await probeWebIntel(`http://site.example.com:${s.port}`, "site.example.com"); } finally { s.close(); }
  assert.ok(s.reached.some((r) => r.host === "site.example.com"), "the allowed host was contacted");
  assert.deepEqual(s.reached.filter((r) => r.host === "evil.example.com" || r.address === "127.0.0.1"), []);
});

test("DNS rebinding between two lookups never reaches loopback", { skip: !lan }, async () => {
  let n = 0;
  fakeDns({ "rebind.example.com": () => (n++ % 2 === 0 ? lan! : "127.0.0.1") });
  const s = await site((_q, res) => { res.writeHead(200, { connection: "close", allow: "GET, TRACE" }); res.end("hello"); });
  try { await probeWebIntel(`http://rebind.example.com:${s.port}`, "rebind.example.com"); } finally { s.close(); }
  assert.ok(s.reached.length > 0);
  assert.deepEqual(s.reached.filter((r) => r.address === "127.0.0.1"), []);
});

test("blocked addresses are recognised in every notation; private ones stay allowed", () => {
  for (const ip of ["127.0.0.1", "127.9.9.9", "0.0.0.0", "169.254.169.254", "100.100.100.200", "::", "::1", "0:0:0:0:0:0:0:1", "::ffff:127.0.0.1", "::ffff:a9fe:a9fe", "::127.0.0.1", "2002:7f00:1::", "fe80::1", "fe81::1", "fe80::1%eth0", "fd00:ec2::254"])
    assert.equal(isSsrfBlocked(ip), true, ip);
  for (const ip of ["10.0.0.1", "192.168.1.1", "172.16.0.1", "8.8.8.8", "::ffff:8.8.8.8", "2606:4700::1111"])
    assert.equal(isSsrfBlocked(ip), false, ip);
  for (const url of ["http://[::ffff:127.0.0.1]/", "http://2130706433/", "http://localhost./", "file:///etc/passwd"])
    assert.equal(isUrlSsrfBlocked(url), true, url);
});

test("the client refuses blocked names and literals, also after a redirect", { skip: !lan }, async () => {
  fakeDns({ "site.example.com": lan!, "evil.example.com": "127.0.0.1" });
  const s = await site((_q, res) => { res.writeHead(302, { location: `http://evil.example.com:${s.port}/` }); res.end(); });
  try {
    for (const url of [`http://127.0.0.1:${s.port}/`, `http://evil.example.com:${s.port}/`]) await assert.rejects(outbound.fetch(url), { code: "ESSRFBLOCKED" });
    assert.equal(s.reached.length, 0);
    await assert.rejects(outbound.fetch(`http://site.example.com:${s.port}/`, { redirect: "follow" }), { code: "ESSRFBLOCKED" });
    assert.deepEqual(s.reached.map((r) => r.host), ["site.example.com"]);
  } finally { s.close(); }
});

test("the client decodes compressed bodies, keeps cookies apart and caps the size", { skip: !lan }, async () => {
  fakeDns({ "site.example.com": lan! });
  const s = await site((q, res) => {
    const br = q.url === "/br";
    res.writeHead(200, { "content-encoding": br ? "br" : "gzip", "set-cookie": ["a=1", "b=2"] });
    res.end(br ? zlib.brotliCompressSync("héllo") : zlib.gzipSync(Buffer.alloc(20_000_000)));
  });
  try {
    const small = await outbound.fetch(`http://site.example.com:${s.port}/br`);
    assert.deepEqual(small.headers.getSetCookie(), ["a=1", "b=2"]);
    assert.equal(await small.text(), "héllo");
    const bomb = await readBody(await outbound.fetch(`http://site.example.com:${s.port}/bomb`), 1000);
    assert.deepEqual([bomb.data.length, bomb.truncated], [1000, true]);
  } finally { s.close(); }
});

test("a CIDR scan says that only the typed address was tested", async () => {
  fakeDns({});
  globalThis.fetch = (async () => { throw new Error("offline"); }) as typeof fetch;
  const r = await runScan({ target: "192.0.2.1/30", scanTypes: ["dns"] });
  assert.ok(r.meta.errors.some((e) => /Only 192\.0\.2\.1 was scanned/.test(e)));
});

test("an IP target gets the web checks", { skip: !lan }, async () => {
  fakeDns({});
  globalThis.fetch = (async () => { throw new Error("offline"); }) as typeof fetch;
  const asked: string[] = [];
  const real = outbound.fetch;
  outbound.fetch = async (u) => { asked.push(u); if (u.startsWith("https")) throw new Error("no TLS"); return new Response("<html><title>Index of /</title>", { headers: { "content-type": "text/html" } }); };
  try {
    const r = await runScan({ target: "192.0.2.1", scanTypes: ["http"] });
    assert.deepEqual(asked, ["https://192.0.2.1", "http://192.0.2.1"]);
    assert.ok(r.findings.some((f) => f.title === "Directory listing enabled"));
    assert.ok(!r.findings.some((f) => /redirect to HTTPS/.test(f.title)));
  } finally { outbound.fetch = real; }
});
