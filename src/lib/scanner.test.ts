// End-to-end web probe tests against simulated sites (no network).
import assert from "node:assert/strict";
import net from "node:net";
import { afterEach, test } from "node:test";
import { outbound, type SafeFetchInit } from "./safe-net";
import { probePort, probeWebIntel } from "./scanner";

const realFetch = outbound.fetch;
afterEach(() => { outbound.fetch = realFetch; });

type Handler = (path: string, headers: Headers) => Response;
const serve = (h: Handler) => {
  outbound.fetch = async (u: string, o?: SafeFetchInit) => h(new URL(u).pathname, new Headers(o?.headers));
};
const html = (body: string, status = 200, headers = {}) => new Response(body, { status, headers: { "content-type": "text/html", ...headers } });
const scan = () => probeWebIntel("https://site.example", "site.example");
const SHELL = '<!doctype html><title>My Shop</title><p content="a=b">Welcome to the shop, enjoy great products</p><script src="/app.js"></script>';

test("a catch-all SPA produces no exposures", async () => {
  serve((p) => (p === "/app.js" ? new Response("console.log(1)", { headers: { "content-type": "text/javascript" } }) : html(SHELL)));
  const w = await scan();
  assert.deepEqual([w.discoveredPaths, w.sourceDisclosure, w.loginPanels], [[], [], []]);
  assert.equal(w.robotsTxt?.found, false);
  assert.equal(w.securityTxt, undefined);
  assert.deepEqual(w.sitemaps, []);
});

test("a site that blocks everything with 403 produces no discoveries", async () => {
  serve((p) => (p === "/" ? html(SHELL) : html("Forbidden", 403)));
  assert.deepEqual((await scan()).discoveredPaths, []);
});

test("/admin that redirects to the login page is not an exposed admin panel", async () => {
  serve((p) => p === "/" ? html(SHELL) : p === "/admin" ? new Response(null, { status: 302, headers: { location: "/login" } }) : p === "/login" ? html('<form>Sign in<input type="password"></form>') : html("Not found", 404));
  const w = await scan();
  assert.deepEqual(w.discoveredPaths.map((p) => p.path), ["/login"]);
  assert.deepEqual(w.loginPanels?.map((p) => p.path), ["/login"]);
});

test("real exposures are reported once, with proof and without secrets", async () => {
  const files: Record<string, string> = { "/.env": "DB_PASSWORD=hunter2secret\n", "/.git/HEAD": "ref: refs/heads/main\n", "/.git/config": "[core]\n\trepositoryformatversion = 0\n" };
  serve((p) => (p === "/" ? html(SHELL) : files[p] ? new Response(files[p], { headers: { "content-type": "text/plain" } }) : html("Not found", 404)));
  const w = await scan();
  assert.deepEqual(w.sourceDisclosure.map((d) => d.type).sort(), ["Environment file", "Git repository"]);
  for (const d of w.sourceDisclosure) {
    assert.equal(d.confidence, "confirmed");
    assert.ok(d.proof?.request && d.proof.response && d.proof.checks?.length && d.proof.reproduce);
  }
  assert.doesNotMatch(JSON.stringify(w), /hunter2/);
});

test("CORS: only repeated reflection counts, and * never carries credentials", async () => {
  const cors = async (acao: (o: string) => string) => {
    serve((_p, h) => html(SHELL, 200, { "access-control-allow-origin": acao(h.get("origin") ?? ""), "access-control-allow-credentials": "true" }));
    const { allowed, credentials, reflected } = (await scan()).cors;
    return { allowed, credentials, reflected };
  };
  assert.deepEqual(await cors(() => "*"), { allowed: true, credentials: false, reflected: false });
  assert.deepEqual(await cors(() => "https://app.site.example"), { allowed: false, credentials: false, reflected: false });
  assert.deepEqual(await cors((o) => o), { allowed: true, credentials: true, reflected: true });
});

test("ports: a greeting verifies the service, silence does not", async () => {
  const listen = (greet?: string) => new Promise<net.Server>((ok) => {
    const srv = net.createServer((c) => { c.on("error", () => {}); if (greet) c.write(greet); });
    srv.listen(0, "127.0.0.1", () => ok(srv));
  });
  const port = (s: net.Server) => (s.address() as net.AddressInfo).port;
  const [ssh, silent, gone] = await Promise.all([listen("SSH-2.0-OpenSSH_9.6p1\r\n"), listen(), listen()]);
  const closedPort = port(gone);
  await new Promise((r) => gone.close(r));
  const [a, b, c] = await Promise.all([port(ssh), port(silent), closedPort].map((p) => probePort("127.0.0.1", p)));
  ssh.close(); silent.close();
  assert.deepEqual([a.state, a.id.service, a.id.verified, a.id.version], ["open", "ssh", true, "9.6p1"]);
  assert.deepEqual([b.state, b.id.verified], ["open", false]);
  assert.equal(c.state, "closed");
});
