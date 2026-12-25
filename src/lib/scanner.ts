// ============================================================================
// scanner.ts — Portinel reconnaissance engine.
//
// Performs REAL network reconnaissance using Node's built-in modules:
//   • DNS resolution & record enumeration (A/AAAA/MX/NS/TXT/SOA/CAA/CNAME)
//   • Reverse DNS
//   • TCP connect port scanning with banner grabbing + service detection
//   • TLS/SSL certificate & cipher analysis
//   • HTTP/HTTPS header, redirect, cookie & technology fingerprinting
//   • Subdomain enumeration via DNS brute force
//   • RDAP (modern WHOIS) lookups
//   • IP geolocation
//
// Every probe is individually fault-tolerant: a failure is recorded as a
// finding/error rather than aborting the whole scan.
// ============================================================================
import systemDns from "node:dns";
import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";
import { parseTarget, parsePorts, isSsrfBlocked, isUrlSsrfBlocked } from "./validation";
import { BlockedAddressError, discard, guardedLookup, outbound, readBody } from "./safe-net";
import type {
  DnsRecord,
  Confidence,
  DetectedVuln,
  DiscoveredPath,
  Finding,
  HttpResult,
  OsGuess,
  PortResult,
  Proof,
  RawScanData,
  ScanType,
  SslResult,
  Severity,
  SubdomainResult,
  WafResult,
  WebIntel,
  WhoisResult,
  GeoResult,
} from "./types";
import { findVulnerabilities } from "./cve-db";
import { createHash } from "crypto";
import http from "node:http";
import https from "node:https";
import {
  certExpiryStatus,
  classifyCipher,
  cookieIssues,
  cspWeaknesses,
  detectEdge,
  detectTechnologies,
  domainAncestry,
  findJsSecrets,
  identifyService,
  isDefaultPage,
  isDistroPackage,
  isGenericResponse,
  isLoginPanel,
  isSourceMap,
  looksLikeHtml,
  matchSensitivePath,
  metaGenerator,
  pageTitle,
  parseAxfr,
  parseCookies,
  parseDmarc,
  parseSpf,
  rawHead,
  shellQuote,
  type ProbeResponse,
  type ServiceId,
} from "./detection";

const UA =
  "Mozilla/5.0 (compatible; Portinel/1.0; +https://portinel.io) Cyber Reconnaissance";

const resolver = new dns.Resolver();
try {
  resolver.setServers(["8.8.8.8", "1.1.1.1", "8.8.4.4"]);
} catch {
  /* ignore */
}

// ---------------------------------------------------------------------------
// Concurrency + timeout helpers
// ---------------------------------------------------------------------------
export async function pool<T, R>(
  items: T[],
  limit: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;
  const workers = Array.from(
    { length: Math.min(limit, items.length) || 0 },
    async () => {
      while (cursor < items.length) {
        const idx = cursor++;
        results[idx] = await worker(items[idx], idx);
      }
    },
  );
  await Promise.all(workers);
  return results;
}

function withTimeout<T>(p: Promise<T>, ms: number, fallback: T): Promise<T> {
  return Promise.race([
    p,
    new Promise<T>((resolve) => setTimeout(() => resolve(fallback), ms)),
  ]);
}

// ---------------------------------------------------------------------------
// Port knowledge
// ---------------------------------------------------------------------------
const SERVICE_MAP: Record<number, string> = {
  21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 26: "smtp", 53: "dns",
  80: "http", 81: "http", 110: "pop3", 111: "rpcbind", 113: "ident",
  135: "msrpc", 139: "netbios-ssn", 143: "imap", 179: "bgp", 199: "smux",
  389: "ldap", 443: "https", 444: "snpp", 445: "microsoft-ds", 465: "smtps",
  513: "login", 514: "shell", 515: "printer", 543: "klogin", 544: "kshell",
  548: "afp", 554: "rtsp", 587: "submission", 631: "ipp", 646: "ldp",
  873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s", 1025: "NFS-or-IIS",
  1080: "socks", 1433: "mssql", 1720: "H.323/Q.931", 1723: "pptp",
  1900: "upnp", 2000: "cisco-sccp", 2049: "nfs", 2121: "ftp", 2375: "docker",
  2376: "docker", 3000: "ppp/node", 3128: "squid", 3306: "mysql",
  3389: "rdp", 4369: "epmd", 5000: "upnp", 5060: "sip", 5432: "postgresql",
  5601: "kibana", 5666: "nrpe", 5800: "vnc-http", 5900: "vnc", 6000: "X11",
  6379: "redis", 6660: "irc", 7001: "weblogic", 8000: "http-alt",
  8008: "http-alt", 8009: "ajp13", 8080: "http-proxy", 8081: "http-alt",
  8443: "https-alt", 8500: "consul", 8888: "http-alt", 9000: "http-alt",
  9042: "cassandra", 9100: "jetdirect", 9200: "elasticsearch", 9300: "elasticsearch",
  9418: "git", 9999: "abyss", 10000: "snet-sensor-mgmt", 11211: "memcached",
  15672: "rabbitmq", 25565: "minecraft", 27017: "mongodb", 27018: "mongodb",
  50070: "hadoop", 61613: "activemq",
};

// Services that should not normally be reachable. Web ports (3000, 8000, 8080,
// 8443) and mail ports are absent: being open is their normal state.
const RISKY_PORTS = new Set([
  21, 23, 111, 135, 139, 389, 445, 512, 513, 514, 873, 1433, 1521, 2049, 2375,
  2376, 3306, 3389, 5432, 5900, 6379, 9042, 9200, 9300, 11211, 27017, 27018,
]);
const DATA_STORE_PORTS = new Set([1433, 1521, 3306, 5432, 6379, 9042, 9200, 9300, 11211, 27017, 27018]);

const TOP20 = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 587, 993, 995, 3306, 3389, 5432, 6379, 8080];

const TOP100 = [
  21, 22, 23, 25, 26, 53, 80, 81, 110, 111, 113, 135, 139, 143, 144, 179, 199,
  389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631,
  646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1080, 1110, 1433,
  1720, 1723, 1900, 2000, 2001, 2049, 2121, 2375, 2376, 3000, 3128, 3306,
  3389, 32768, 3986, 49152, 4899, 5000, 5060, 5432, 5666, 5800, 5900, 6000,
  6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200, 9999,
  10000, 11211, 27017, 6379, 9042, 25565, 9300, 4369, 5601, 8500, 9418,
  5984, 4040, 7077, 9090, 61613,
];

const SUBDOMAIN_WORDS = [
  // Core / web
  "www", "www2", "www3", "www4", "web", "app", "apps", "portal", "site",
  "home", "main", "secure", "login", "auth", "sso", "id", "account",
  "dashboard", "console", "panel", "control", "admin", "administrator",
  "manage", "manager", "internal", "intranet", "extranet", "private",
  // API & services
  "api", "api2", "apiv1", "apiv2", "rest", "graphql", "gateway", "gw",
  "service", "services", "backend", "worker", "rpc", "soap", "ws", "wss",
  // Mail & comms
  "mail", "mail2", "mx", "mx1", "mx2", "smtp", "imap", "pop", "pop3",
  "webmail", "exchange", "owa", "autodiscover", "autoconfig", "email",
  // DNS & infra
  "ns", "ns1", "ns2", "ns3", "ns4", "dns", "dns1", "dns2", "bind",
  // Dev & CI/CD
  "dev", "dev1", "dev2", "test", "test1", "qa", "stage", "staging",
  "staging1", "staging2", "sandbox", "preprod", "uat", "beta", "alpha",
  "ci", "cd", "jenkins", "gitlab", "github", "gitea", "bitbucket",
  "build", "deploy", "release", "artifactory", "nexus", "sonar", "sonarqube",
  // Monitoring & ops
  "monitor", "monitoring", "grafana", "kibana", "elastic", "elasticsearch",
  "prometheus", "status", "health", "metrics", "stats", "analytics",
  "log", "logs", "logging", "splunk", "graylog", "zipkin", "jaeger",
  // Cloud & containers
  "cloud", "aws", "azure", "gcp", "k8s", "kubernetes", "docker", "registry",
  "consul", "vault", "nomad", "rancher", "portainer", "traefik",
  // Data stores
  "db", "mysql", "postgres", "redis", "mongo", "mongodb", "elastic", "couch",
  "cassandra", "influx", "grafana", "phpmyadmin", "adminer", "pma",
  // Dev tools
  "jira", "confluence", "wiki", "docs", "documentation", "help",
  "redmine", "youtrack", "trello", "asana",
  // Commerce & content
  "shop", "store", "checkout", "pay", "payment", "cart", "ecommerce",
  "blog", "news", "press", "media", "cdn", "static", "assets", "images",
  "img", "video", "stream", "download", "files", "uploads",
  // Mobile & misc
  "m", "mobile", "wap", "touch", "ios", "android",
  // Network & access
  "vpn", "remote", "ssh", "ftp", "sftp", "webdav", "proxy", "relay",
  "sip", "voip", "meet", "conference", "webex", "zoom",
  // Misc common
  "old", "new", "legacy", "backup", "bak", "archive", "temp", "tmp",
  "config", "conf", "settings", "setup", "install",
  "cpanel", "whm", "plesk", "directadmin", "webmin",
  "mysql", "phpmyadmin", "sql", "database",
  "crm", "erp", "sap", "salesforce", "hubspot",
  "forum", "community", "chat", "slack", "support", "help", "ticket",
  "ldap", "ad", "saml", "oauth", "keycloak",
];

const HTTP_PORTS = new Set([80, 81, 3000, 4567, 5000, 7001, 8000, 8008, 8080, 8081, 8082, 8088, 8443, 8888, 9000, 9090, 9999, 10000]);
const isHttpPort = (p: number) => p === 80 || p === 443 || HTTP_PORTS.has(p);

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------
async function safeResolve<T>(fn: () => Promise<T>): Promise<T | null> {
  try {
    return await withTimeout(fn(), 2000, null);
  } catch {
    return null;
  }
}

async function resolveIps(host: string): Promise<string[]> {
  const [a, aaaa] = await Promise.all([
    safeResolve(() => resolver.resolve4(host)),
    safeResolve(() => resolver.resolve6(host)),
  ]);
  return [...(a ?? []), ...(aaaa ?? [])];
}

/** Names from the hosts file or a private DNS server, which public DNS cannot see. */
function resolveLocally(host: string): Promise<string[]> {
  return new Promise((resolve) =>
    systemDns.lookup(host, { all: true }, (err, found) => resolve(err ? [] : found.map((a) => a.address))),
  );
}

type Lookup<T> = { status: "ok"; records: T } | { status: "none" } | { status: "error"; reason: string };

// "No such record" and "the lookup failed" are different facts. Only the first
// one may be reported as a missing record.
async function lookup<T>(fn: () => Promise<T>): Promise<Lookup<T>> {
  let reason = "timeout";
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const records = await withTimeout<T | null>(fn(), 2500, null);
      if (records !== null) return { status: "ok", records };
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code ?? "unknown";
      if (code === "ENODATA" || code === "ENOTFOUND") return { status: "none" };
      reason = code;
    }
  }
  return { status: "error", reason };
}

function formatDnsRecord(v: unknown): string {
  if (typeof v === "string") return v;
  if (Array.isArray(v)) return v.join("");
  if (!v || typeof v !== "object") return String(v);
  const o = v as Record<string, unknown>;
  if ("exchange" in o) return `${o.priority ?? ""} ${o.exchange}`.trim();
  if ("nsname" in o) return `${o.nsname} ${o.hostmaster} ${o.serial}`;
  const tag = Object.keys(o).find((k) => k !== "critical" && k !== "type"); // CAA
  return tag ? `${o.critical ?? 0} ${tag} "${o[tag]}"` : JSON.stringify(o);
}

async function enumerateDns(domain: string): Promise<{ records: DnsRecord[]; failed: string[] }> {
  const tasks: { type: string; fn: () => Promise<unknown> }[] = [
    { type: "A", fn: () => resolver.resolve4(domain) },
    { type: "AAAA", fn: () => resolver.resolve6(domain) },
    { type: "MX", fn: () => resolver.resolveMx(domain) },
    { type: "NS", fn: () => resolver.resolveNs(domain) },
    { type: "TXT", fn: () => resolver.resolveTxt(domain) },
    { type: "SOA", fn: () => resolver.resolveSoa(domain) },
    { type: "CNAME", fn: () => resolver.resolveCname(domain) },
  ];
  const records: DnsRecord[] = [];
  const failed: string[] = [];
  const collect = (type: string, r: Lookup<unknown>, from = domain) => {
    if (r.status === "error") failed.push(type);
    if (r.status !== "ok") return false;
    const values = (Array.isArray(r.records) ? r.records : [r.records]).map(formatDnsRecord).filter(Boolean);
    if (values.length) records.push({ type, values, ...(from !== domain && { inheritedFrom: from }) });
    return values.length > 0;
  };
  // CAA and DMARC are inherited from parent domains, so walk up the tree.
  const climb = async (type: string, fn: (d: string) => Promise<unknown>, valid: (r: unknown) => boolean) => {
    for (const d of domainAncestry(domain)) {
      const r = await lookup(() => fn(d));
      if (r.status === "error" || (r.status === "ok" && valid(r.records))) return void collect(type, r, d);
    }
  };
  await Promise.all([
    ...tasks.map(async ({ type, fn }) => void collect(type, await lookup(fn))),
    climb("CAA", (d) => resolver.resolveCaa(d), (r) => Array.isArray(r) && r.length > 0),
    climb("DMARC", (d) => resolver.resolveTxt(`_dmarc.${d}`), (r) => parseDmarc((r as string[][]).map((c) => c.join(""))) !== null),
  ]);
  return { records, failed };
}

async function reverseDns(ip: string): Promise<string[]> {
  const r = await safeResolve(() => resolver.reverse(ip));
  return r ?? [];
}

// ---------------------------------------------------------------------------
// DNS zone transfer (AXFR) test — a classic, serious misconfiguration.
// If an authoritative NS allows AXFR to anyone, an attacker can dump the
// entire zone (internal hostnames, records) with a single query.
// ---------------------------------------------------------------------------
function buildDnsAxfrQuery(domain: string, txId: number): Buffer {
  const labels = domain
    .toLowerCase()
    .replace(/\.$/, "")
    .split(".")
    .filter(Boolean)
    .map((label) => {
      const b = Buffer.from(label, "ascii");
      return Buffer.concat([Buffer.from([b.length]), b]);
    });
  const qname = Buffer.concat([...labels, Buffer.from([0])]);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(txId, 0);
  header.writeUInt16BE(0x0000, 2); // standard query
  header.writeUInt16BE(1, 4);      // QDCOUNT = 1
  const trailer = Buffer.alloc(4);
  trailer.writeUInt16BE(252, 0);   // QTYPE = AXFR
  trailer.writeUInt16BE(1, 2);     // QCLASS = IN
  const msg = Buffer.concat([header, qname, trailer]);
  const len = Buffer.alloc(2);
  len.writeUInt16BE(msg.length, 0);
  return Buffer.concat([len, msg]);
}

type AxfrAttempt = { answered: boolean; transferred: boolean; count: number; names: string[] };

function tryAxfrOnServer(domain: string, nsHost: string, timeoutMs = 4000): Promise<AxfrAttempt> {
  return new Promise((resolve) => {
    // NS records belong to the target, so they may name any address.
    if (isSsrfBlocked(nsHost)) return resolve({ answered: false, transferred: false, count: 0, names: [] });
    const txId = Math.floor(Math.random() * 0xffff);
    const socket = new net.Socket();
    let settled = false;
    let buf = Buffer.alloc(0);
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      socket.destroy();
      const r = parseAxfr(buf, txId);
      resolve({ answered: buf.length >= 14, transferred: r.transferred, count: r.count, names: r.names });
    };
    const deadline = setTimeout(finish, timeoutMs);
    socket.once("error", finish);
    socket.once("close", finish);
    socket.connect({ port: 53, host: nsHost, lookup: guardedLookup }, () => socket.write(buildDnsAxfrQuery(domain, txId)));
    socket.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const r = parseAxfr(buf, txId);
      if (r.refused || r.transferred || buf.length > 262144) finish();
    });
  });
}

async function testZoneTransfer(domain: string, dnsRecords: DnsRecord[]): Promise<RawScanData["zoneTransfer"]> {
  const nameservers = dnsRecords.find((r) => r.type === "NS")?.values.slice(0, 3) ?? [];
  const attempts = await Promise.all(nameservers.map(async (ns) => ({ ns, r: await tryAxfrOnServer(domain, ns) })));
  const open = attempts.find((a) => a.r.transferred);
  if (open)
    return { allowed: true, tested: true, server: open.ns, records: open.r.names.slice(0, 10) };
  return { allowed: false, tested: attempts.some((a) => a.r.answered) };
}

// ---------------------------------------------------------------------------
// Port scanning
// ---------------------------------------------------------------------------
// Build a protocol-appropriate, read-only probe. The answer is what proves which
// service is really listening; the port number alone proves nothing.
function buildProbe(port: number, host: string): Buffer | null {
  const get = (path: string) =>
    Buffer.from(`GET ${path} HTTP/1.0\r\nHost: ${host}\r\nUser-Agent: ${UA}\r\nConnection: close\r\n\r\n`);
  switch (port) {
    case 6379: return Buffer.from("PING\r\n");
    case 11211: return Buffer.from("version\r\n");
    case 2375: return get("/version");
    case 9200: return get("/");
    case 5432: return Buffer.from([0, 0, 0, 8, 4, 210, 22, 47]); // SSLRequest
    case 3389: return Buffer.from([3, 0, 0, 19, 14, 224, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0]); // X.224 CR
    case 27017:
    case 27018: { // OP_MSG { hello: 1, $db: "admin" }
      const doc = Buffer.concat([
        Buffer.from([0x10]), Buffer.from("hello\0"), Buffer.from([1, 0, 0, 0]),
        Buffer.from([0x02]), Buffer.from("$db\0"), Buffer.from([6, 0, 0, 0]), Buffer.from("admin\0"),
        Buffer.from([0]),
      ]);
      const msg = Buffer.alloc(25 + doc.length);
      msg.writeInt32LE(25 + doc.length, 0);
      msg.writeInt32LE(1, 4);
      msg.writeInt32LE(2013, 12);
      msg.writeInt32LE(doc.length + 4, 21);
      doc.copy(msg, 25);
      return msg;
    }
    // These speak first; writing would only provoke protocol errors.
    case 21: case 22: case 23: case 25: case 110: case 143: case 587: case 873: case 3306: case 5900:
      return null;
    default:
      return isHttpPort(port) ? get("/") : Buffer.from("\r\n");
  }
}

interface PortProbe { state: "open" | "closed" | "filtered"; banner?: string; id: ServiceId }

/** `host` must already be checked when it is a literal address; names are checked here. */
export function probePort(host: string, port: number, timeoutMs = 1500): Promise<PortProbe> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    let raw = "";
    let connected = false;
    let timer: NodeJS.Timeout | undefined;
    const done = (state: PortProbe["state"]) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve({ state, banner: cleanBanner(raw) || undefined, id: identifyService(port, raw) });
    };
    timer = setTimeout(() => done("filtered"), timeoutMs);
    socket.setEncoding("latin1");
    socket.once("connect", () => {
      connected = true;
      clearTimeout(timer);
      // Silent services stay "open" but unverified.
      timer = setTimeout(() => done("open"), 1500);
      const probe = buildProbe(port, host);
      if (probe) socket.write(probe);
    });
    socket.on("data", (d) => {
      raw += d;
      // HTTP answers need the headers (Server) and the start of the body.
      if (raw.startsWith("HTTP/") ? raw.length > 4096 : identifyService(port, raw).verified || raw.length > 4096) done("open");
    });
    socket.once("end", () => done("open"));
    socket.once("error", (e: NodeJS.ErrnoException) =>
      done(connected ? "open" : e.code === "ECONNREFUSED" ? "closed" : "filtered"),
    );
    socket.connect({ port, host, lookup: guardedLookup });
  });
}

/** Firewalls and tarpits that accept every port make "open" meaningless. */
async function acceptsEveryPort(host: string, timeoutMs: number): Promise<number[] | null> {
  const canaries = Array.from({ length: 3 }, () => 20011 + Math.floor(Math.random() * 7000));
  const states = await Promise.all(canaries.map((p) => probePort(host, p, timeoutMs)));
  return states.every((s) => s.state === "open" && !s.id.verified) ? canaries : null;
}

function cleanBanner(b: string): string {
  const lines = b.replace(/[^\x20-\x7e\n]/g, "").split("\n").map((l) => l.trim()).filter(Boolean);
  if (!lines.length) return "";
  const server = lines[0].startsWith("HTTP/") ? lines.find((l) => /^server:/i.test(l)) : lines[1];
  return [lines[0], server].filter(Boolean).join(" ").slice(0, 160);
}

// ---------------------------------------------------------------------------
// SSL / TLS
// ---------------------------------------------------------------------------
function gradeFromScore(score: number): string {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

// A dropped handshake must never look like a clean result, so retry transient
// failures and hand back the reason when it still does not work.
async function probeTls(host: string, port: number): Promise<SslResult | { failed: string }> {
  let failed = "unknown";
  for (let attempt = 0; attempt < 3; attempt++) {
    const r = await tlsHandshake(host, port);
    if (!("failed" in r)) return r;
    failed = r.failed;
    if (!/ECONNRESET|EPIPE|timeout/.test(failed)) break;
  }
  return { failed };
}

// The handshake above shows only the best version. A server that also completes
// a TLS 1.0/1.1 handshake still accepts old clients; a failure proves nothing.
export function acceptsLegacyTls(host: string, port: number): Promise<string | null> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host, port, ...(net.isIP(host) ? {} : { servername: host }), rejectUnauthorized: false, lookup: guardedLookup,
        minVersion: "TLSv1", maxVersion: "TLSv1.1", ciphers: "DEFAULT:@SECLEVEL=0",
      },
      () => {
        resolve(socket.getProtocol());
        socket.destroy();
      },
    );
    socket.setTimeout(4000, () => socket.destroy());
    socket.once("error", () => resolve(null));
    socket.once("close", () => resolve(null));
  });
}

function tlsHandshake(host: string, port: number): Promise<SslResult | { failed: string }> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (r: SslResult | { failed: string }) => {
      if (settled) return;
      settled = true;
      resolve(r);
    };
    const socket = tls.connect(
      // SNI must be a hostname (RFC 6066); certificate problems are recorded, not fatal.
      { host, port, ...(net.isIP(host) ? {} : { servername: host }), rejectUnauthorized: false, lookup: guardedLookup },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const protocol = socket.getProtocol() || "unknown";
          const cipher = socket.getCipher();
          if (!cert || !Object.keys(cert).length) {
            socket.destroy();
            return finish({ failed: "no certificate presented" });
          }
          const now = Date.now();
          const validTo = new Date(cert.valid_to).getTime();
          const validFrom = new Date(cert.valid_from).getTime();
          const daysUntilExpiry = Math.floor((validTo - now) / 86400000);
          const subject = cert.subject || {};
          const issuer = cert.issuer || {};
          const pickStr = (v: string | string[] | undefined): string =>
            Array.isArray(v) ? (v[0] ?? "") : v ?? "";
          const cn: string = pickStr(subject.CN);
          const sanRaw: string = (cert as { subjectaltname?: string }).subjectaltname || "";
          const san = sanRaw
            .split(",")
            .map((s) => s.replace(/DNS:/g, "").trim())
            .filter(Boolean);
          const rawCert = cert as { modulus?: string; bits?: number };
          const keyBits =
            rawCert.bits ||
            (rawCert.modulus ? rawCert.modulus.length * 4 : 0);
          const authError = socket.authorizationError as unknown as (Error & { code?: string }) | string | null;
          const trustError = authError ? (typeof authError === "string" ? authError : authError.code || authError.message) : undefined;
          const selfSigned = trustError === "DEPTH_ZERO_SELF_SIGNED_CERT";
          const nameError = net.isIP(host) ? undefined : tls.checkServerIdentity(host, cert);
          const wildcard = [cn, ...san].some((n) => n.startsWith("*."));
          const sigAlg =
            (cert as { sigalg?: string }).sigalg ||
            (cert as { signature_algorithm?: string }).signature_algorithm ||
            "unknown";

          const weakConfigs: string[] = [];
          let score = 100;
          if (protocol === "TLSv1" || protocol === "TLSv1.1") {
            weakConfigs.push(`Deprecated protocol negotiated (${protocol})`);
            score -= 30;
          }
          if (selfSigned) {
            weakConfigs.push("Self-signed certificate (untrusted)");
            score -= 25;
          }
          const expiry = certExpiryStatus(cert.valid_from, cert.valid_to, now);
          if (expiry === "expired") {
            weakConfigs.push("Certificate has expired");
            score -= 45;
          } else if (expiry !== "ok") {
            weakConfigs.push(`Certificate expires in ${daysUntilExpiry} days`);
            score -= expiry === "urgent" ? 18 : 8;
          }
          if (nameError) {
            weakConfigs.push(`Hostname mismatch (${host} not in certificate)`);
            score -= 20;
          }
          const cipherIssue = classifyCipher(cipher?.name || "", protocol, (cipher as { bits?: number })?.bits);
          if (cipherIssue) {
            weakConfigs.push(cipherIssue.reason);
            score -= cipherIssue.severity === "medium" ? 20 : 8;
          }
          if (/sha1|md5/i.test(sigAlg)) {
            weakConfigs.push(`Weak signature algorithm (${sigAlg})`);
            score -= 15;
          }
          const certMeta = cert as {
            modulus?: string;
            bits?: number;
            asn1Curve?: string;
            nistCurve?: string;
            publicKey?: { asymmetricKeyType?: string };
          };
          const keyType =
            certMeta.publicKey?.asymmetricKeyType ||
            (certMeta.asn1Curve || certMeta.nistCurve ? "ec" : certMeta.modulus ? "rsa" : "unknown");
          const isEc = /ec|ed25519|ed448/i.test(keyType) || Boolean(certMeta.asn1Curve || certMeta.nistCurve);
          const minKeyBits = isEc ? 256 : 2048;
          if (keyType !== "unknown" && keyBits && keyBits < minKeyBits) {
            weakConfigs.push(`Small key size (${keyBits} bits ${keyType.toUpperCase()})`);
            score -= 12;
          }
          score = Math.max(0, Math.min(100, score));
          socket.destroy();
          finish({
            host,
            port,
            subjectCN: cn || san[0] || host,
            issuerCN: pickStr(issuer.CN),
            issuerOrg: pickStr(issuer.O) || undefined,
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            daysUntilExpiry,
            isValid: now >= validFrom && now <= validTo,
            serialNumber: cert.serialNumber || "",
            signatureAlgorithm: sigAlg,
            keyType,
            keyBits,
            san,
            tlsVersion: protocol,
            cipherName: cipher?.name || "",
            cipherBits:
              (cipher as { bits?: number })?.bits ||
              (/AES[_-]256|CHACHA20/i.test(cipher?.name || "")
                ? 256
                : /AES[_-]128/i.test(cipher?.name || "")
                  ? 128
                  : 0),
            selfSigned,
            trustError,
            hostnameMismatch: !!nameError,
            wildcard,
            weakConfigs,
            score,
            grade: gradeFromScore(score),
          });
        } catch {
          socket.destroy();
          finish({ failed: "certificate could not be parsed" });
        }
      },
    );
    socket.setTimeout(6000);
    socket.once("timeout", () => {
      socket.destroy();
      finish({ failed: "timeout" });
    });
    socket.once("error", (e: NodeJS.ErrnoException) => finish({ failed: e.code || e.message }));
  });
}

// ---------------------------------------------------------------------------
// HTTP probing
// ---------------------------------------------------------------------------
const SECURITY_HEADERS = [
  "strict-transport-security",
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
  "cross-origin-opener-policy",
];

const MAX_BODY_BYTES = 5_000_000;
const decodeText = (data?: Buffer) => new TextDecoder().decode(data);

async function probeHttp(baseUrl: string): Promise<HttpResult | null> {
  const t0 = Date.now();
  const scheme = baseUrl.startsWith("https") ? "https" : "http";
  const redirects: { url: string; status: number; location?: string }[] = [];
  let current = baseUrl;
  let resp: Response | null = null;
  for (let i = 0; i < 6; i++) {
    if (isUrlSsrfBlocked(current)) return null;
    try {
      resp = await withTimeout(
        outbound.fetch(current, {
          redirect: "manual",
          headers: { "User-Agent": UA, Accept: "text/html,application/json,*/*" },
          signal: AbortSignal.timeout(14000),
        }),
        8000,
        null as Response | null,
      );
    } catch {
      return null;
    }
    if (!resp) return null;
    const status = resp.status;
    const location = resp.headers.get("location");
    if (status >= 300 && status < 400 && location) {
      redirects.push({ url: current, status, location });
      discard(resp);
      try {
        current = new URL(location, current).href;
      } catch {
        break;
      }
      continue;
    }
    break;
  }
  if (!resp) return null;
  const headersRaw = resp.headers;
  const headers: Record<string, string> = {};
  headersRaw.forEach((value, key) => {
    headers[key.toLowerCase()] = value;
  });
  let body = "";
  let bodyBytes = 0;
  try {
    const read = await withTimeout(readBody(resp, MAX_BODY_BYTES), 6000, null);
    bodyBytes = read?.data.length ?? 0;
    body = decodeText(read?.data).slice(0, 200000);
  } catch {
    /* ignore */
  }
  const setCookie = (headersRaw as unknown as { getSetCookie?: () => string[] }).getSetCookie?.() ?? [];
  const cookies = parseCookies(setCookie);
  const securityHeaders: Record<string, boolean> = {};
  for (const h of SECURITY_HEADERS) securityHeaders[h] = !!headers[h];
  const techEvidence = detectTechnologies(headers, body, cookies.map((c) => c.name));
  const metaCsp = /<meta\b[^>]*http-equiv=["']content-security-policy["'][^>]*>/i.exec(body)?.[0];
  if (metaCsp) securityHeaders["content-security-policy"] = true;
  return {
    scheme,
    url: baseUrl,
    finalUrl: current,
    redirects,
    statusCode: resp.status,
    statusText: resp.statusText,
    server: headers["server"],
    poweredBy: headers["x-powered-by"],
    contentType: headers["content-type"],
    title: pageTitle(body),
    isHtml: looksLikeHtml({ text: body, contentType: headers["content-type"] || "" }),
    headers,
    securityHeaders,
    cookies,
    technologies: Object.keys(techEvidence),
    techEvidence,
    cms: metaGenerator(body) ?? ["WordPress", "Drupal", "Joomla", "Shopify", "Ghost"].find((n) => techEvidence[n]),
    bodyBytes,
    compression: headers["content-encoding"],
    timingMs: Date.now() - t0,
    capturedAt: new Date(t0).toISOString(),
  };
}

// ---------------------------------------------------------------------------
// WAF / CDN detection — identify protective layers in front of the origin.
// ---------------------------------------------------------------------------
async function probeWaf(baseUrl: string): Promise<WafResult | null> {
  try {
    const resp = await withTimeout(
      outbound.fetch(baseUrl, { redirect: "manual", headers: { "User-Agent": UA }, signal: AbortSignal.timeout(8000) }),
      8000,
      null as Response | null,
    );
    if (!resp) return null;
    discard(resp);
    return detectEdge(headerMap(resp), parseCookies(resp.headers.getSetCookie()).map((c) => c.name));
  } catch {
    return null; // unreachable is not the same as "no WAF"
  }
}

function headerMap(resp: Response): Record<string, string> {
  const out: Record<string, string> = {};
  resp.headers.forEach((v, k) => (out[k.toLowerCase()] = v));
  return out;
}

// ---------------------------------------------------------------------------
// Web intelligence — robots.txt, sitemap, security.txt, directory brute-force,
// source-code disclosure, CORS, HTTP methods, favicon hash & JS files.
// ---------------------------------------------------------------------------
const INTERESTING_PATHS = [
  "/admin", "/administrator", "/login", "/wp-admin", "/wp-login.php",
  "/.env", "/.git/config", "/.git/HEAD", "/.svn/entries", "/.hg/requires",
  "/backup", "/backup.zip", "/backup.sql", "/db.sql", "/dump.sql",
  "/.DS_Store", "/phpinfo.php", "/info.php", "/test.php",
  "/config.php", "/config.json", "/configuration.yml", "/.htaccess",
  "/api", "/api/v1", "/graphql", "/swagger.json", "/api-docs",
  "/server-status", "/server-info", "/.well-known/security.txt",
  "/robots.txt", "/sitemap.xml", "/actuator", "/actuator/health",
  "/console", "/.aws/credentials", "/id_rsa", "/private.key",
  "/jenkins",
];

const EMPTY_WEB: WebIntel = {
  sitemaps: [], discoveredPaths: [], sourceDisclosure: [], loginPanels: [], allowedMethods: [], jsFiles: [],
  cors: { origin: "", allowed: false, credentials: false, reflected: false },
};

// Follows redirects by hand so that every hop is SSRF-checked and the caller
// can see where the answer really came from.
async function fetchPage(
  url: string,
  ms = 6000,
  opts: { maxChars?: number; headers?: Record<string, string> } = {},
): Promise<ProbeResponse | null> {
  const run = async (): Promise<ProbeResponse | null> => {
    let current = url;
    for (let hop = 0; hop < 6; hop++) {
      if (isUrlSsrfBlocked(current)) return null;
      const resp = await outbound.fetch(current, {
        redirect: "manual",
        headers: { "User-Agent": UA, ...opts.headers },
        signal: AbortSignal.timeout(ms),
      });
      const location = resp.headers.get("location");
      if (resp.status >= 300 && resp.status < 400 && location) {
        discard(resp);
        current = new URL(location, current).href;
        continue;
      }
      const maxChars = opts.maxChars ?? 50000;
      // A UTF-8 character takes up to 3 bytes per UTF-16 unit.
      const { data, truncated } = await readBody(resp, maxChars * 3);
      const text = decodeText(data).slice(0, maxChars);
      return { status: resp.status, text, bytes: data, truncated, contentType: resp.headers.get("content-type") || "", finalUrl: current, headers: headerMap(resp) };
    }
    return null;
  };
  return withTimeout(run().catch(() => null), ms, null);
}

const sha256 = (r: ProbeResponse) => createHash("sha256").update(r.bytes ?? r.text).digest("hex");

/** What was received, without the body: it may hold the very secrets we report. */
const evidenceOf = (r: ProbeResponse): Pick<Proof, "headers" | "sha256" | "capturedAt"> => ({
  headers: rawHead(r.status, r.headers),
  ...(!r.truncated && { sha256: sha256(r) }),
  capturedAt: new Date().toISOString(),
});

// fetch() forbids TRACE, so use the raw client. The marker coming back in the
// body is the proof that the method works.
function traceEchoes(url: string): Promise<boolean> {
  return new Promise((resolve) => {
    if (isUrlSsrfBlocked(url)) return resolve(false);
    const marker = randomHex(16);
    const client = url.startsWith("https") ? https : http;
    const req = client.request(url, { method: "TRACE", headers: { "X-Portinel-Trace": marker }, timeout: 4000, rejectUnauthorized: false, lookup: guardedLookup }, (res) => {
      let body = "";
      res.on("data", (d) => { if (body.length < 8192) body += d; });
      res.on("end", () => resolve(res.statusCode === 200 && body.includes(marker)));
      res.on("error", () => resolve(false));
    });
    req.on("timeout", () => req.destroy());
    req.on("error", () => resolve(false));
    req.end();
  });
}

export async function probeWebIntel(baseUrl: string, domain: string): Promise<WebIntel> {
  const web: WebIntel = structuredClone(EMPTY_WEB);

  // --- robots.txt ---
  const robots = await fetchPage(`${baseUrl}/robots.txt`);
  // Waiting for every path of a silent host would use up the whole scan time.
  if (!robots && !(await fetchPage(baseUrl))) return web;
  if (robots && robots.status === 200 && !looksLikeHtml(robots) && /^\s*(?:user-agent|disallow|allow|sitemap)\s*:/im.test(robots.text)) {
    const disallow: string[] = [];
    const sitemapUrls: string[] = [];
    for (const line of robots.text.split("\n")) {
      const m = line.match(/^\s*Disallow:\s*(.+)/i);
      if (m && m[1].trim() !== "") disallow.push(m[1].trim());
      const sm = line.match(/^\s*Sitemap:\s*(.+)/i);
      if (sm) sitemapUrls.push(sm[1].trim());
    }
    web.robotsTxt = { found: true, disallow, sitemap: sitemapUrls, raw: robots.text.slice(0, 2000) };
  } else {
    web.robotsTxt = { found: false, disallow: [] };
  }

  // --- sitemap.xml ---
  const sitemap = await fetchPage(`${baseUrl}/sitemap.xml`);
  const isSitemap = (r: ProbeResponse | null): r is ProbeResponse => r?.status === 200 && /<(?:urlset|sitemapindex)\b/i.test(r.text);
  if (isSitemap(sitemap)) {
    const urls = (sitemap.text.match(/<loc>([^<]+)<\/loc>/gi) || []).slice(0, 5000);
    web.sitemaps.push({ url: `${baseUrl}/sitemap.xml`, entries: urls.length });
  }
  if (web.robotsTxt?.sitemap) {
    for (const sm of web.robotsTxt.sitemap.slice(0, 3)) {
      if (!sm.includes("sitemap.xml") || isUrlSsrfBlocked(sm)) continue;
      const r = await fetchPage(sm);
      if (isSitemap(r)) {
        const count = (r.text.match(/<loc>([^<]+)<\/loc>/gi) || []).length;
        web.sitemaps.push({ url: sm, entries: count });
      }
    }
  }

  // --- security.txt (RFC 9116 requires a Contact field) ---
  for (const path of ["/.well-known/security.txt", "/security.txt"]) {
    const r = await fetchPage(`${baseUrl}${path}`);
    if (r?.status !== 200 || looksLikeHtml(r)) continue;
    const contacts = [...r.text.matchAll(/^Contact:\s*(.+)$/gim)].map((m) => m[1].trim()).slice(0, 8);
    if (!contacts.length) continue;
    web.securityTxt = { found: true, contacts, raw: r.text.slice(0, 1500) };
    break;
  }

  // --- CORS: only the real response matters, and one reflected origin could be
  // an allow-list entry, so reflection must repeat with a second random origin.
  const corsProbe = async () => {
    const origin = `https://${randomHex(10)}.example`;
    const r = await fetchPage(baseUrl, 6000, { headers: { Origin: origin } });
    return r && { origin, acao: r.headers["access-control-allow-origin"], acac: r.headers["access-control-allow-credentials"] };
  };
  const first = await corsProbe();
  if (first) {
    const second = first.acao === first.origin ? await corsProbe() : null;
    const reflected = !!second && second.acao === second.origin;
    web.cors = {
      origin: first.origin,
      allowed: reflected || first.acao === "*",
      // Browsers refuse credentials together with a literal "*".
      credentials: reflected && first.acac === "true" && second.acac === "true",
      reflected,
    };
  }

  // --- HTTP allowed methods (via OPTIONS) ---
  try {
    const optsResp = await withTimeout(
      outbound.fetch(baseUrl, { method: "OPTIONS", redirect: "follow", headers: { "User-Agent": UA }, signal: AbortSignal.timeout(6000) }),
      6000,
      null as Response | null,
    );
    if (optsResp) {
      discard(optsResp);
      const allow = optsResp.headers.get("allow");
      if (allow) web.allowedMethods = allow.split(",").map((m) => m.trim().toUpperCase()).filter(Boolean);
      if (web.allowedMethods.includes("TRACE")) web.traceConfirmed = await traceEchoes(baseUrl);
    }
  } catch {
    /* ignore */
  }

  // --- Path discovery. Learn first what this site answers for paths that
  // cannot exist; anything equal to that is not a discovery.
  const home = await fetchPage(baseUrl, 5000, { maxChars: 200000 });
  const baselines = (await Promise.all(
    [`/${randomHex(14)}`, `/.${randomHex(12)}`, `/${randomHex(12)}.php`].map((p) => fetchPage(`${baseUrl}${p}`, 5000)),
  )).filter((r): r is ProbeResponse => r !== null);
  const known = home ? [...baselines, { ...home, text: home.text.slice(0, 50000) }] : baselines;
  const verification = baselines.length
    ? `Control: ${baselines.length} random non-existent paths returned HTTP ${[...new Set(baselines.map((b) => b.status))].join("/")} with different content`
    : "Control requests got no answer; accepted on content signature alone";

  const pathResults = await pool(INTERESTING_PATHS, 12, async (path) => {
    const url = `${baseUrl}${path}`;
    const r = await fetchPage(url, 4000);
    if (!r || ![200, 401, 403].includes(r.status)) return null;
    if (isGenericResponse(r, url, known)) return null;
    const match = matchSensitivePath(path, r);
    // Without a baseline only a content signature can be trusted.
    if (!match && !baselines.length) return null;
    // A whole directory may share one answer, such as 401 for all of /api/*.
    const dir = path.slice(0, path.lastIndexOf("/"));
    if (!match && dir) {
      const sibling = await fetchPage(`${baseUrl}${dir}/${randomHex(14)}`, 4000);
      if (sibling && isGenericResponse(r, url, [sibling])) return null;
    }
    // Ask again: a one-off answer is not something others can check.
    const again = match && (await fetchPage(url, 4000));
    const repeated = !!again && matchSensitivePath(path, again)?.type === match!.type;
    return { path, url, r, match, repeated, same: repeated && sha256(again) === sha256(r), panel: isLoginPanel(path, r) };
  });
  const seenTypes = new Set<string>();
  for (const hit of pathResults) {
    if (!hit) continue;
    const { path, url, r, match, panel, repeated, same } = hit;
    web.discoveredPaths.push({ path, status: r.status, size: r.text.length, title: pageTitle(r.text), interesting: !!match && match.severity !== "info" });
    const proof: Proof = {
      request: `GET ${url}`,
      response: `HTTP ${r.status} · ${r.contentType || "no content-type"} · ${r.truncated ? "more than " : ""}${r.bytes?.length ?? r.text.length} bytes`,
      checks: [
        ...(match ? [match.check, same ? "Requested twice: both answers were identical" : repeated ? "Requested twice: the content matched both times" : "A second request did NOT return the same content; check by hand"] : []),
        verification,
      ],
      ...evidenceOf(r),
      reproduce: match && !r.truncated ? `curl -sS ${shellQuote(url)} | sha256sum` : `curl -sS -i ${shellQuote(url)}`,
      expect: match && !r.truncated ? `${sha256(r)} (as long as the file has not changed). To read it: curl -sS -i ${shellQuote(url)}` : `HTTP ${r.status}`,
    };
    if (panel) web.loginPanels!.push({ path, url, title: pageTitle(r.text), proof });
    // /.git/HEAD and /.git/config are one exposure, not two.
    if (!match || seenTypes.has(match.type)) continue;
    seenTypes.add(match.type);
    web.sourceDisclosure.push({ type: match.type, url, status: r.status, evidence: match.evidence, severity: match.severity, cvss: match.cvss, confidence: repeated ? (match.confidence ?? "confirmed") : "tentative", proof });
  }

  // --- JavaScript bundle discovery ---
  if (home && home.status === 200 && home.text) {
    const scriptUrls = new Set<string>();
    const re = /<script[^>]+src=["']([^"']+\.js(?:\?[^"']*)?)["']/gi;
    let m: RegExpExecArray | null;
    while ((m = re.exec(home.text)) !== null) {
      try {
        const resolved = new URL(m[1], baseUrl);
        if (!isUrlSsrfBlocked(resolved.href) && (resolved.hostname === domain || resolved.hostname.endsWith(`.${domain}`))) {
          scriptUrls.add(resolved.href);
        }
      } catch {
        /* ignore malformed src */
      }
      if (scriptUrls.size >= 25) break;
    }
    web.jsFiles = [...scriptUrls];
  }

  // --- Secrets and source maps in first-party JavaScript ---
  await pool(web.jsFiles.slice(0, 6), 4, async (jsUrl) => {
    const r = await fetchPage(jsUrl, 6000, { maxChars: 3_000_000 });
    if (r?.status !== 200 || looksLikeHtml(r)) return;
    for (const s of findJsSecrets(r.text)) {
      web.sourceDisclosure.push({
        type: `Secret in JS (${s.name})`, url: jsUrl, status: 200, evidence: s.redacted, severity: s.severity, cvss: s.cvss, confidence: s.confidence, note: s.note,
        proof: { request: `GET ${jsUrl}`, response: `HTTP 200 · ${r.contentType}`, checks: [`Value matches the ${s.name} format and is not a placeholder`, s.note], ...evidenceOf(r), reproduce: `curl -sS ${shellQuote(jsUrl)}`, expect: `A value that starts like ${s.redacted}` },
      });
    }
    const mapUrl = `${jsUrl.split("?")[0]}.map`;
    const map = await fetchPage(mapUrl, 5000, { maxChars: 3_000_000 });
    if (map?.status === 200 && isSourceMap(map.text) && !web.sourceDisclosure.some((d) => d.type === "JavaScript Source Map")) {
      const full = /"sourcesContent"\s*:\s*\[\s*"/.test(map.text);
      web.sourceDisclosure.push({
        type: "JavaScript Source Map", url: mapUrl, status: 200, severity: full ? "low" : "info", cvss: full ? 3.1 : 0, confidence: "confirmed",
        evidence: `Source map v3${full ? " including original source code (sourcesContent)" : " without embedded sources"}`,
        proof: { request: `GET ${mapUrl}`, response: `HTTP 200 · ${map.contentType}`, checks: ["Body is a version 3 source map"], ...evidenceOf(map), reproduce: `curl -sS ${shellQuote(mapUrl)} | head -c 300`, expect: 'JSON that contains "version":3' },
      });
    }
  });

  // --- Favicon hash (mmh3-style via md5 for fingerprinting) ---
  try {
    const fav = await outbound.fetch(`${baseUrl}/favicon.ico`, { redirect: "follow", headers: { "User-Agent": UA }, signal: AbortSignal.timeout(5000) });
    if (!fav.ok) discard(fav);
    else {
      const { data, truncated } = await readBody(fav, 1_000_000);
      if (!truncated) web.faviconHash = createHash("md5").update(data).digest("hex");
    }
  } catch {
    /* ignore */
  }

  return web;
}

// ---------------------------------------------------------------------------
// WHOIS via RDAP
// ---------------------------------------------------------------------------
async function probeWhois(host: string): Promise<WhoisResult | null> {
  // RDAP only knows registered domains, so climb from sub.example.com.
  for (const domain of domainAncestry(host)) {
    const r = await rdapLookup(domain);
    if (r) return r;
  }
  return null;
}

async function rdapLookup(domain: string): Promise<WhoisResult | null> {
  try {
    const resp = await withTimeout(
      fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
        headers: { Accept: "application/rdap+json" },
      }),
      8000,
      null as Response | null,
    );
    if (!resp) return null;
    // 404 also means "this TLD has no RDAP server", so it never proves that a
    // domain is available for registration.
    if (!resp.ok) return null;
    const j = (await resp.json()) as Record<string, unknown>;
    const events = (j.events as { eventAction: string; eventDate: string }[]) || [];
    const getEvent = (action: string) =>
      events.find((e) => e.eventAction === action)?.eventDate;
    const entities = (j.entities as { roles?: string[]; vcardArray?: unknown[]; handle?: string }[]) || [];
    const registrarEntity = entities.find((e) => e.roles?.includes("registrar"));
    const nameservers = ((j.nameservers as { ldhName: string }[]) || [])
      .map((n) => n.ldhName)
      .filter(Boolean);
    const statuses = (j.status as string[]) || [];
    return {
      domain,
      registrar: registrarEntity?.handle,
      createdDate: getEvent("registration"),
      updatedDate: getEvent("last changed") || getEvent("last update of RDAP database"),
      expiresDate: getEvent("expiration"),
      statuses,
      nameservers,
    };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Geolocation
// ---------------------------------------------------------------------------
async function probeGeo(ip: string): Promise<GeoResult | null> {
  try {
    const resp = await withTimeout(
      fetch(`http://ip-api.com/json/${ip}?fields=status,country,countryCode,regionName,city,lat,lon,isp,org,as,query`),
      6000,
      null as Response | null,
    );
    if (!resp) return null;
    const j = (await resp.json()) as { status: string; country: string; countryCode: string; regionName: string; city: string; lat: number; lon: number; isp: string; org: string; as: string; query: string };
    if (j.status !== "success") return null;
    return {
      ip: j.query || ip,
      country: j.country,
      countryCode: j.countryCode,
      region: j.regionName,
      city: j.city,
      lat: j.lat,
      lon: j.lon,
      isp: j.isp,
      org: j.org,
      as: j.as,
    };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Subdomain enumeration
// ---------------------------------------------------------------------------
// Detect DNS wildcards: if a random non-existent label resolves, every label
// "resolves" and brute-force results become meaningless. We return the wildcard
// IP set so those false positives can be filtered out.
async function detectWildcard(domain: string): Promise<string[] | null> {
  const probes = [
    `${randomHex(16)}.${domain}`,
    `${randomHex(16)}.${domain}`,
    `zzz-${randomHex(8)}.${domain}`,
  ];
  // Wildcards may rotate through several addresses, so collect all of them.
  const ips = (await Promise.all(probes.map(resolveIps))).flat();
  return ips.length ? [...new Set(ips)] : null;
}

function randomHex(n: number): string {
  let s = "";
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  for (let i = 0; i < n; i++) s += chars[Math.floor(Math.random() * chars.length)];
  return s;
}

// Passive subdomain discovery across multiple OSINT sources. Each is
// fault-tolerant — one source failing never blocks the others.
//
// Sources:
//   • crt.sh — Certificate Transparency logs (rich; finds internal/ephemeral hosts)
//   • CertSpotter — another CT-log aggregator with a clean JSON API
//   • HackerTarget — aggregated passive DNS (also returns IPs)
//
// Returns a map of hostname -> resolved IPs (HackerTarget provides IPs for free;
// the others are DNS-resolved later).
async function passiveSubdomainDiscovery(
  domain: string,
): Promise<Set<string>> {
  const names = new Set<string>();
  const apex = "." + domain;

  const acceptName = (raw: string) => {
    const h = raw.toLowerCase().trim().replace(/^\*\./, "");
    if (h.endsWith(apex) && /^[a-z0-9.-]+$/.test(h) && !h.includes(" ")) {
      names.add(h);
    }
  };

  const tasks: Promise<void>[] = [
    // --- crt.sh (Certificate Transparency) ---
    (async () => {
      try {
        // NOTE: crt.sh expects the raw '%' wildcard, NOT percent-encoded.
        const resp = await withTimeout(
          fetch(`https://crt.sh/?q=%.${domain}&output=json`, {
            headers: { Accept: "application/json", "User-Agent": UA },
          }),
          6000,
          null as Response | null,
        );
        if (!resp || !resp.ok) return;
        const data = (await resp.json()) as { name_value?: string }[];
        for (const row of data) {
          for (let raw of (row.name_value || "").split(/\n|,|;/)) acceptName(raw);
        }
      } catch {
        /* non-fatal */
      }
    })(),

    // --- CertSpotter (CT-log API) ---
    (async () => {
      try {
        const resp = await withTimeout(
          fetch(
            `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`,
            { headers: { Accept: "application/json", "User-Agent": UA } },
          ),
          6000,
          null as Response | null,
        );
        if (!resp || !resp.ok) return;
        const data = (await resp.json()) as { dns_names?: string[] }[];
        for (const cert of data) {
          for (const n of cert.dns_names || []) acceptName(n);
        }
      } catch {
        /* non-fatal */
      }
    })(),

    // --- HackerTarget (passive DNS with IPs) ---
    (async () => {
      try {
        const resp = await withTimeout(
          fetch(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`, {
            headers: { "User-Agent": UA },
          }),
          6000,
          null as Response | null,
        );
        if (!resp || !resp.ok) return;
        const text = await resp.text();
        for (const line of text.split("\n")) {
          const [host] = line.split(",");
          if (host && host.trim().endsWith(apex)) {
            acceptName(host);
          }
        }
      } catch {
        /* non-fatal */
      }
    })(),
  ];

  await Promise.all(tasks);
  return names;
}

async function probeSubdomains(domain: string): Promise<{ found: SubdomainResult[]; unresolved: string[] }> {
  const unresolved: string[] = [];
  const results = new Map<string, SubdomainResult>();
  const wildcardIps = await detectWildcard(domain);
  const isWildcard = !!wildcardIps;

  // Helper to filter out wildcard-DNS false positives.
  const passesWildcard = (ips: string[]) =>
    !(isWildcard && wildcardIps && ips.some((ip) => wildcardIps.includes(ip)));

  // --- Layer 1: passive OSINT discovery (crt.sh + CertSpotter + HackerTarget)
  const passiveHosts = await passiveSubdomainDiscovery(domain);
  if (passiveHosts.size) {
    const verified = await pool([...passiveHosts], 60, async (host) => {
      // Passive sources are historical: only report hosts that resolve today.
      const ips = await resolveIps(host);
      if (!ips.length) unresolved.push(host);
      if (!ips.length || !passesWildcard(ips)) return null;
      return { hostname: host, ips, source: "passive" };
    });
    for (const r of verified) if (r) results.set(r.hostname, r);
  }

  // --- Layer 2: active DNS brute-force with the expanded wordlist ---------
  const candidates = SUBDOMAIN_WORDS.map((w) => `${w}.${domain}`);
  const brute = await pool(candidates, 60, async (host) => {
    const ips = await resolveIps(host);
    if (!ips.length || !passesWildcard(ips)) return null;
    return { hostname: host, ips, source: "dns" };
  });
  for (const r of brute) if (r && !results.has(r.hostname)) results.set(r.hostname, r);

  return { found: [...results.values()].sort((a, b) => a.hostname.localeCompare(b.hostname)), unresolved };
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------
// Rough CVSS v3 base-score estimate from severity, used for prioritisation.
function estimateCvss(severity: Severity): number {
  switch (severity) {
    case "critical": return 9.5;
    case "high": return 7.8;
    case "medium": return 5.3;
    case "low": return 2.7;
    default: return 0;
  }
}
function createFindingFactory() {
  let seq = 0;
  return function makeFinding(
    severity: Severity,
    category: Finding["category"],
    title: string,
    description: string,
    recommendation: string,
    evidence?: string,
    impact?: string,
    cvss?: number,
    detectionMethod?: string,
    confidence: Confidence = "confirmed",
    proof?: Proof,
  ): Finding {
    return {
      id: `f${(++seq).toString(36)}${Math.random().toString(36).slice(2, 6)}`,
      severity,
      category,
      title,
      description,
      evidence,
      detectionMethod,
      recommendation,
      impact,
      cvss: cvss ?? estimateCvss(severity),
      confidence,
      proof,
    };
  };
}

// ---------------------------------------------------------------------------
// OS detection heuristics — infers the OS family from service banners, HTTP
// server headers and TLS fingerprints. Not a replacement for Nmap's OS scan,
// but a useful signal from the data we already collect.
// ---------------------------------------------------------------------------
function detectOs(
  ports: PortResult[],
  httpResults: HttpResult[],
): OsGuess | undefined {
  const evidence: string[] = [];
  const scores: Partial<Record<OsGuess["family"], number>> = {};
  const add = (family: OsGuess["family"], points: number, why: string) => {
    scores[family] = (scores[family] ?? 0) + points;
    evidence.push(why);
  };
  // nginx, Apache and OpenSSH run everywhere, so they are not evidence.
  const texts = [
    ...httpResults.map((h) => h.server && `Server: ${h.server}`),
    ...ports.map((p) => p.state === "open" && p.banner && `Port ${p.port}: ${p.banner.slice(0, 80)}`),
  ].filter((x): x is string => !!x);
  for (const text of new Set(texts)) {
    if (/ubuntu|debian|raspbian|centos|red ?hat|fedora|suse|amazon linux/i.test(text)) add("Linux", 3, text);
    else if (/freebsd|openbsd|netbsd/i.test(text)) add("BSD", 3, text);
    else if (/microsoft-iis|openssh_for_windows|microsoft (?:esmtp|ftp)/i.test(text)) add("Windows", 3, text);
  }
  if (ports.some((p) => p.port === 3389 && p.state === "open" && p.verified)) add("Windows", 2, "RDP handshake on port 3389");

  const ranked = Object.entries(scores).sort((a, b) => b[1] - a[1]);
  if (!ranked.length) return undefined;
  const [family, points] = ranked[0] as [OsGuess["family"], number];
  const total = ranked.reduce((a, [, v]) => a + v, 0);
  return {
    family,
    guess: family === "Windows" ? "Microsoft Windows" : `${family} (likely)`,
    confidence: Math.round(Math.min(0.9, (points / total) * Math.min(1, 0.4 + points * 0.1)) * 100) / 100,
    evidence: evidence.slice(0, 5),
  };
}

// Estimated CVSS v3 base score for a service that proved what it is. An open
// port by itself is not a vulnerability and gets no score.
function portCvss(p: PortResult): number | undefined {
  if (!p.verified || !RISKY_PORTS.has(p.port)) return undefined;
  if (p.unauthenticated) return 9.8;
  if (DATA_STORE_PORTS.has(p.port)) return p.authRequired ? 5.3 : 6.5;
  return p.port === 21 ? 3.7 : 5.3;
}

// ---------------------------------------------------------------------------
// Main orchestrator
// ---------------------------------------------------------------------------
export type ProgressFn = (stage: string, message: string, progress: number) => void;

export interface RunScanParams {
  target: string;
  scanTypes: ScanType[];
  ports?: string;
  intensity?: "light" | "normal" | "aggressive";
  onProgress?: ProgressFn;
}

export async function runScan(params: RunScanParams): Promise<RawScanData> {
  const makeFinding = createFindingFactory();
  const startedAt = new Date();
  const { target, scanTypes } = params;
  const intensity = params.intensity ?? "normal";
  const parsed = parseTarget(target);
  if (!parsed.ok || !parsed.target) throw new Error(parsed.error || "Invalid target");
  const t = parsed.target;
  const errors: string[] = [];
  let probes = 0;
  const emit: ProgressFn = params.onProgress ?? (() => {});

  const cap = {
    ports:
      scanTypes.includes("quick") ||
      scanTypes.includes("deep") ||
      scanTypes.includes("stealth") ||
      scanTypes.includes("service") ||
      scanTypes.includes("os"),
    ssl: scanTypes.includes("ssl") || scanTypes.includes("deep") || scanTypes.includes("quick"),
    dns: scanTypes.includes("dns") || scanTypes.includes("deep") || scanTypes.includes("quick"),
    whois: scanTypes.includes("whois") || scanTypes.includes("deep"),
    rdns: scanTypes.includes("rdns") || scanTypes.includes("deep") || scanTypes.includes("quick"),
    http:
      scanTypes.includes("http") ||
      scanTypes.includes("tech") ||
      scanTypes.includes("headers") ||
      scanTypes.includes("deep") ||
      scanTypes.includes("quick"),
    tech: scanTypes.includes("tech") || scanTypes.includes("deep") || scanTypes.includes("quick"),
    subdomains: scanTypes.includes("subdomains") || scanTypes.includes("deep"),
    waf: scanTypes.includes("waf") || scanTypes.includes("deep"),
    web:
      scanTypes.includes("web") ||
      scanTypes.includes("dirs") ||
      scanTypes.includes("cors") ||
      scanTypes.includes("headers") ||
      scanTypes.includes("deep"),
  };

  // Resolve addresses
  emit("resolve", `Resolving ${t.value}…`, 4);
  let ipAddresses: string[] = [];
  if (t.type === "ip") ipAddresses = [t.value];
  else if (t.type === "cidr") ipAddresses = t.cidrIps ?? [];
  else {
    ipAddresses = await resolveIps(t.host);
    if (ipAddresses.length === 0) ipAddresses = await resolveLocally(t.host);
    // parseTarget only sees the name. Later connections check again (safe-net).
    if (ipAddresses.some(isSsrfBlocked)) throw new BlockedAddressError(t.host);
    if (ipAddresses.length === 0)
      errors.push(`Could not resolve ${t.host} to any IP address.`);
  }
  const connectHost = ipAddresses[0] || t.host;
  const domain = t.type === "domain" || t.type === "hostname" ? t.host : undefined;
  const webHost = domain ?? (t.type === "ip" ? t.value : undefined);
  // parseTarget drops the prefix length, so say that the rest was not tested.
  const prefix = /^[\d.]+\/(\d{1,2})$/.exec(target.trim())?.[1];
  if (prefix && prefix !== "32")
    errors.push(`Only ${connectHost} was scanned. Ranges are not supported yet, so the other addresses in ${target.trim()} were not tested.`);

  // DNS records
  const dnsRecords: DnsRecord[] = [];
  let dnsFailed: string[] = [];
  if (cap.dns && domain) {
    emit("dns", "Enumerating DNS records", 9);
    probes++;
    const { records, failed } = await enumerateDns(domain);
    dnsRecords.push(...records);
    dnsFailed = failed;
    if (failed.length) errors.push(`DNS lookups failed for ${failed.join(", ")}; related checks were skipped.`);
  }

  // DNS zone transfer (AXFR) test — declared here, evaluated after the DNS
  // records and the findings array are both available.
  let zoneTransfer: RawScanData["zoneTransfer"] = { allowed: false, tested: false };

  // Reverse DNS
  let rdns: string[] = [];
  if (cap.rdns && ipAddresses[0]) {
    probes++;
    rdns = await reverseDns(ipAddresses[0]);
  }

  // Geo + ASN
  let geo: GeoResult | null = null;
  if (ipAddresses[0]) {
    probes++;
    geo = await probeGeo(ipAddresses[0]);
  }

  // WHOIS
  let whois: WhoisResult | null = null;
  if (cap.whois && domain) {
    probes++;
    whois = await probeWhois(domain);
  }

  // Ports
  let portList: number[] = [];
  if (cap.ports) {
    if (params.ports && params.ports.trim()) {
      portList = parsePorts(params.ports, 1024);
    } else if (scanTypes.includes("deep")) {
      portList = intensity === "aggressive" ? TOP100 : TOP100.slice(0, 80);
    } else if (scanTypes.includes("stealth")) {
      portList = TOP20;
    } else if (scanTypes.includes("quick")) {
      portList = TOP20;
    } else {
      portList = TOP100.slice(0, 50);
    }
  }
  const portTimeout = scanTypes.includes("stealth") ? 3000 : intensity === "light" ? 900 : 1500;
  const concurrency = scanTypes.includes("stealth") ? 8 : intensity === "aggressive" ? 100 : 40;

  const portResults: PortResult[] = [];
  if (portList.length && connectHost) {
    emit("ports", `Probing ${portList.length} ports…`, 12);
    probes += portList.length;
    let portDone = 0;
    const canaries = await acceptsEveryPort(connectHost, portTimeout);
    if (canaries)
      errors.push(`${connectHost} accepted connections on random ports (${canaries.join(", ")}), so a firewall or tarpit is answering. Ports that did not identify a service are reported as filtered.`);
    const raw = await pool(portList, concurrency, async (port) => {
      const probe = await probePort(connectHost, port, portTimeout);
      const { banner, id } = probe;
      const { product, version } = id;
      const state = canaries && probe.state === "open" && !id.verified ? ("filtered" as const) : probe.state;
      const service =
        id.service === "http" && (port === 443 || port === 8443)
          ? "https"
          : id.service || SERVICE_MAP[port] || "unknown";
      portDone++;
      if (portDone % 3 === 0 || portDone === portList.length) {
        const pct = Math.round(12 + (portDone / portList.length) * 40);
        emit("ports", `Probing ports (${portDone}/${portList.length})`, pct);
      }
      return {
        port,
        protocol: "tcp" as const,
        state,
        service,
        product,
        version,
        banner,
        verified: id.verified,
        unauthenticated: id.unauthenticated,
        authRequired: id.authRequired,
        proof: id.proof,
        confidence: state !== "open" ? 0.3 : id.verified ? 0.95 : 0.5,
      };
    });
    portResults.push(...raw.filter((p) => p.state !== "closed"));
  }

  // SSL — probe 443 plus any discovered open TLS-typical ports
  const sslResults: SslResult[] = [];
  if (cap.ssl && (domain || t.type === "ip")) {
    const tlsCandidates = new Set<number>([443]);
    for (const p of portResults) {
      if (p.state === "open" && [443, 8443, 465, 993, 995, 2376, 9200].includes(p.port)) {
        tlsCandidates.add(p.port);
      }
    }
    emit("ssl", `Inspecting TLS certificates & cipher suites (ports: ${[...tlsCandidates].slice(0, 4).join(", ")})`, 56);
    for (const port of [...tlsCandidates].slice(0, 4)) {
      probes++;
      const ssl = await probeTls(domain || connectHost, port);
      if (!("failed" in ssl)) {
        if (!/^TLSv1(\.1)?$/.test(ssl.tlsVersion)) {
          const legacy = await acceptsLegacyTls(domain || connectHost, port);
          if (legacy) {
            ssl.legacyTls = legacy;
            ssl.weakConfigs.push(`Still accepts ${legacy}`);
            ssl.score = Math.max(0, ssl.score - 10);
            ssl.grade = gradeFromScore(ssl.score);
          }
        }
        sslResults.push(ssl);
      }
      else if (ssl.failed !== "ECONNREFUSED")
        errors.push(`TLS check on port ${port} could not be completed (${ssl.failed}); its certificate was not assessed.`);
    }
  }

  // HTTP
  const httpResults: HttpResult[] = [];
  if (cap.http && webHost) {
    emit("http", "Testing HTTP→HTTPS redirect, HSTS, CSP, cookies & tech stack", 68);
    for (const scheme of ["https", "http"] as const) {
      probes++;
      const res = await probeHttp(`${scheme}://${webHost}`);
      if (res) httpResults.push(res);
      else errors.push(`${scheme}://${webHost} did not answer or its certificate was rejected; checks that need it were skipped.`);
    }
  }

  // WAF / CDN detection
  let waf: WafResult | null = null;
  if (cap.waf && webHost) {
    emit("waf", "Fingerprinting WAF / CDN headers & cookies", 74);
    probes++;
    const scheme = httpResults.find((h) => h.scheme === "https") ? "https" : "http";
    waf = await probeWaf(`${scheme}://${webHost}`);
  }

  // Web intelligence (robots, sitemap, dirs, CORS, source disclosure…)
  let web: WebIntel = structuredClone(EMPTY_WEB);
  if (cap.web && webHost) {
    emit("web", "Probing sensitive paths (.env, .git, backups), robots.txt, CORS, JS secrets & source maps", 78);
    probes += 30;
    const scheme = httpResults.find((h) => h.scheme === "https") ? "https" : "http";
    web = await probeWebIntel(`${scheme}://${webHost}`, webHost);
    if (!web.robotsTxt) errors.push(`${scheme}://${webHost} did not answer, so path, CORS and JavaScript checks were skipped.`);
  }

  // Subdomains
  let subdomains: SubdomainResult[] = [];
  let unresolvedHosts: string[] = [];
  if (cap.subdomains && domain) {
    emit("subdomains", `Discovering subdomains via CT logs & DNS wordlist (${SUBDOMAIN_WORDS.length} prefixes)`, 86);
    probes += SUBDOMAIN_WORDS.length;
    const discovered = await probeSubdomains(domain);
    subdomains = discovered.found;
    unresolvedHosts = discovered.unresolved;
  }

  // --- Raw findings ---------------------------------------------------------
  const findings: Finding[] = [];

  // Every finding goes through here so that evidence and confidence are never
  // forgotten.
  const report = (f: {
    severity: Severity;
    category: Finding["category"];
    title: string;
    description: string;
    fix: string;
    evidence: string;
    method: string;
    confidence?: Confidence;
    impact?: string;
    cvss?: number;
    proof?: Proof;
  }) =>
    findings.push(
      makeFinding(f.severity, f.category, f.title, f.description, f.fix, f.evidence, f.impact, f.cvss, f.method, f.confidence ?? "confirmed", f.proof && { capturedAt: new Date().toISOString(), ...f.proof }),
    );

  // Subdomain takeover: a CNAME to a claimable service whose target is
  // definitively NXDOMAIN. Timeouts prove nothing and are ignored.
  if (cap.subdomains && unresolvedHosts.length) {
    emit("subdomains", `Checking ${Math.min(unresolvedHosts.length, 60)} unresolved subdomain(s) for dangling CNAMEs`, 89);
    const claimable = /\.(?:github\.io|herokuapp\.com|herokudns\.com|azurewebsites\.net|cloudapp\.net|trafficmanager\.net|s3[.-][\w.-]*amazonaws\.com|netlify\.app|surge\.sh|pantheonsite\.io)$/;
    const dangling = await pool(unresolvedHosts.slice(0, 60), 10, async (host) => {
      const r = await lookup(() => resolver.resolveCname(host));
      const cname = r.status === "ok" ? r.records[0]?.toLowerCase().replace(/\.$/, "") : undefined;
      if (!cname || !claimable.test(cname)) return null;
      const target = await lookup(() => resolver.resolve4(cname));
      return target.status === "none" ? { host, cname } : null;
    });
    for (const d of dangling) {
      if (!d) continue;
      report({
        severity: "high", category: "dns", cvss: 8.2, confidence: "firm",
        title: `Potential subdomain takeover: ${d.host}`,
        description: `${d.host} points to ${d.cname}, which does not exist. Someone else may be able to register that name.`,
        fix: "Remove the dangling DNS record or re-claim the target resource.",
        impact: "Allows hosting content under your domain.",
        evidence: `CNAME ${d.host} → ${d.cname} (no such name)`,
        method: "Resolved the CNAME, then confirmed the DNS server authoritatively reports that the target has no address. Whether the name can be registered was not tested.",
        proof: { request: `CNAME ${d.host}`, response: d.cname, checks: ["Target is on a service where names can be claimed", "Target lookup returned no record (not a timeout)"], reproduce: `dig +short CNAME ${d.host}; dig ${d.cname}` },
      });
    }
  }

  emit("analysis", "Scoring risk & generating findings", 92);
  const technologies = Array.from(new Set(httpResults.flatMap((h) => h.technologies))).sort();

  // --- Exposed services --------------------------------------------------------
  for (const p of portResults.filter((p) => p.state === "open" && RISKY_PORTS.has(p.port))) {
    // Something else (a web app, say) is using this port number.
    const expected = SERVICE_MAP[p.port] === p.service;
    if (p.verified && !expected) continue;
    const isDb = DATA_STORE_PORTS.has(p.port);
    const severity: Severity = !p.verified ? "low" : p.unauthenticated ? "critical" : isDb && !p.authRequired ? "high" : p.port === 21 ? "low" : "medium";
    const name = p.service.toUpperCase();
    report({
      severity, category: "port", cvss: portCvss(p) ?? 2.7,
      confidence: p.verified ? "confirmed" : "tentative",
      title: p.unauthenticated ? `${name} accessible without authentication on port ${p.port}` : p.verified ? `${name} exposed on port ${p.port}` : `Port ${p.port} open (possibly ${name})`,
      description: p.verified
        ? `${name} answered on port ${p.port}${p.version ? ` (${p.product} ${p.version})` : ""}. ${p.unauthenticated ? "It served a command without asking for credentials." : p.authRequired ? "It asks for authentication." : "Its authentication settings were not tested."}`
        : `Port ${p.port} accepts connections but never identified itself. ${name} is only assumed from the port number.`,
      fix: isDb ? "Bind the service to a private interface and allow access only through a VPN or bastion host." : "Restrict access with a firewall allow-list, or disable the service if unused.",
      impact: p.unauthenticated ? "Anyone who can reach the port can use the service." : "Increases remote attack surface.",
      evidence: `tcp/${p.port} ${p.proof ?? "TCP handshake only, no protocol response"}${p.banner ? ` — ${p.banner}` : ""}`,
      method: `Connected to ${connectHost}:${p.port}${p.verified ? " and recognised the service from its own protocol response." : "; no recognisable response arrived."}`,
      proof: { request: `TCP connect ${connectHost}:${p.port}`, response: p.banner ?? p.proof ?? "no data", checks: [p.verified ? `Protocol verified: ${p.proof}` : "Not verified: service name guessed from port number"], reproduce: `nmap -sV -p ${p.port} ${connectHost}` },
    });
  }

  // --- TLS ---------------------------------------------------------------------
  for (const s of sslResults) {
    const at = `${s.host}:${s.port}`;
    const method = `Completed a TLS handshake with ${at} (${s.tlsVersion}, ${s.cipherName || "unknown cipher"}) and inspected the certificate (serial ${s.serialNumber || "n/a"}).`;
    const sni = net.isIP(s.host) ? "" : ` -servername ${s.host}`;
    const proof: Proof = {
      request: `TLS ClientHello → ${at}${sni ? ` (SNI ${s.host})` : ""}`,
      response: `${s.tlsVersion} · ${s.cipherName} · CN=${s.subjectCN} · issuer ${s.issuerCN} · ${s.validFrom} → ${s.validTo}`,
      checks: [s.trustError ? `Verification error: ${s.trustError}` : "Certificate chain verified"],
      reproduce: `openssl s_client -connect ${at}${sni} </dev/null | openssl x509 -noout -subject -issuer -dates -serial -ext subjectAltName`,
      expect: `serial=${s.serialNumber} · CN=${s.subjectCN} · notAfter ${s.validTo}`,
    };
    const tlsFinding = (f: Omit<Parameters<typeof report>[0], "category" | "method" | "proof">) => report({ ...f, category: "ssl", method, proof });
    const expiry = certExpiryStatus(s.validFrom, s.validTo);
    if (expiry === "expired")
      tlsFinding({ severity: "high", cvss: 7.5, title: `Expired TLS certificate for ${s.subjectCN}`, description: "The server presented a certificate that is past its validity period.", fix: "Renew and deploy a valid certificate immediately.", impact: "Browsers and API clients will reject the connection.", evidence: `Expired ${Math.abs(s.daysUntilExpiry)} days ago (NotAfter: ${s.validTo})` });
    else if (expiry !== "ok")
      tlsFinding({ severity: expiry === "urgent" ? "medium" : "low", title: `TLS certificate expiring soon (${s.subjectCN})`, description: `The certificate expires in ${s.daysUntilExpiry} days, which is late for its lifetime. Automatic renewal may have failed.`, fix: "Check that automatic renewal is working.", impact: "Outage and trust errors if renewal fails.", evidence: `NotBefore: ${s.validFrom} · NotAfter: ${s.validTo}` });
    if (s.selfSigned)
      tlsFinding({ severity: "medium", title: `Self-signed certificate on port ${s.port}`, description: "The certificate is signed by itself, not by a trusted CA.", fix: "Use a certificate from a trusted CA (Let's Encrypt, etc.).", evidence: `Verification error: ${s.trustError} · Subject CN=${s.subjectCN}, Issuer CN=${s.issuerCN}` });
    else if (/^(UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT(_LOCALLY)?|SELF_SIGNED_CERT_IN_CHAIN)$/.test(s.trustError ?? ""))
      tlsFinding({ severity: "medium", confidence: "firm", title: `TLS certificate chain is not trusted (port ${s.port})`, description: "The chain does not lead to a public CA. Usually the server is missing an intermediate certificate or uses a private CA.", fix: "Serve the full certificate chain, or use a publicly trusted CA.", evidence: `Verification error: ${s.trustError} · Issuer CN=${s.issuerCN}` });
    if (s.hostnameMismatch)
      // Shared mail/admin ports commonly present the provider's own certificate.
      tlsFinding({ severity: s.port === 443 ? "high" : "low", cvss: s.port === 443 ? 7.4 : 3.1, title: `TLS certificate hostname mismatch (${at})`, description: `The certificate is issued for ${s.san.slice(0, 6).join(", ") || s.subjectCN}, which does not cover ${s.host}.`, fix: `Install a certificate whose SAN includes ${s.host}.`, impact: "Browsers and strict clients reject the connection.", evidence: `Host: ${s.host} | CN: ${s.subjectCN} | SAN: ${s.san.slice(0, 10).join(", ") || "none"}` });
    if (s.tlsVersion === "TLSv1" || s.tlsVersion === "TLSv1.1")
      tlsFinding({ severity: "medium", title: `Deprecated TLS version (${s.tlsVersion})`, description: `The best version the server agreed to is ${s.tlsVersion}.`, fix: "Enable TLS 1.2 and 1.3, and disable older versions.", evidence: `Negotiated: ${s.tlsVersion} / ${s.cipherName}` });
    else if (s.legacyTls)
      tlsFinding({ severity: "low", title: `Old TLS version still accepted (${s.legacyTls})`, description: `Modern clients get ${s.tlsVersion}, but the server also completes a ${s.legacyTls} handshake.`, fix: "Disable TLS 1.0 and 1.1.", evidence: `Second handshake limited to TLS 1.1 and below succeeded with ${s.legacyTls}` });
    const cipher = classifyCipher(s.cipherName, s.tlsVersion, s.cipherBits);
    if (cipher)
      tlsFinding({ severity: cipher.severity, title: `Weak TLS cipher on port ${s.port}`, description: `${cipher.reason}.`, fix: "Prefer ECDHE suites with AES-GCM or ChaCha20-Poly1305.", evidence: `Negotiated: ${s.cipherName} (${s.cipherBits || "?"} bits, ${s.tlsVersion})` });
  }

  // --- HTTP --------------------------------------------------------------------
  const describe = (h: HttpResult) => `HTTP ${h.statusCode} from ${h.finalUrl}`;
  const httpProof = (h: HttpResult, checks: string[], expect?: string): Proof => ({
    request: `GET ${h.url}`,
    response: [...h.redirects.map((r) => `${r.status} → ${r.location}`), describe(h)].join(" · "),
    checks,
    headers: rawHead(h.statusCode, h.headers),
    capturedAt: h.capturedAt,
    reproduce: `curl -sSL -o /dev/null -D - ${shellQuote(h.url)}`,
    expect,
  });
  const onTarget = (url: string) => {
    const h = new URL(url).hostname;
    return !!webHost && (h === webHost || h === `www.${webHost}` || `www.${h}` === webHost);
  };
  const plainHttp = httpResults.find((h) => h.scheme === "http");
  // Certificates and HSTS are for names, so a bare IP is not expected to have them.
  if (domain && plainHttp && plainHttp.statusCode < 300 && !plainHttp.finalUrl.startsWith("https://"))
    report({
      severity: "medium", category: "misconfig", title: "HTTP does not redirect to HTTPS",
      description: "Content is served over unencrypted HTTP without sending visitors to HTTPS.",
      fix: "Configure a permanent 301/308 redirect from http:// to https://.",
      impact: "Traffic can be read or changed on the network.",
      evidence: `${plainHttp.url} → HTTP ${plainHttp.statusCode} at ${plainHttp.finalUrl}`,
      method: `Requested ${plainHttp.url} and followed redirects; the final page was still plain HTTP.`,
      proof: httpProof(plainHttp, ["Final URL is http://", "Status is 2xx, so real content is served"], "HTTP 200 and no Location header that points to https://"),
    });

  const primaryHttp = httpResults.find((h) => h.scheme === "https") || httpResults[0];
  // Block pages, challenges and other sites' responses do not describe the
  // target, so their headers must not be judged.
  const assessable = primaryHttp && primaryHttp.statusCode < 400 && !primaryHttp.headers["cf-mitigated"] && onTarget(primaryHttp.finalUrl);
  if (primaryHttp && !assessable)
    errors.push(`HTTP header, cookie and CSP checks were skipped: ${describe(primaryHttp)} is an error page, a bot challenge, or another site.`);
  if (primaryHttp && assessable) {
    const isHttps = primaryHttp.finalUrl.startsWith("https://");
    const csp = primaryHttp.headers["content-security-policy"] || "";
    const method = `Read the response headers of ${describe(primaryHttp)}.`;
    const missing: string[] = [];
    if (domain && isHttps && !primaryHttp.securityHeaders["strict-transport-security"]) missing.push("Strict-Transport-Security");
    if (primaryHttp.isHtml && !primaryHttp.securityHeaders["content-security-policy"]) missing.push("Content-Security-Policy");
    if (primaryHttp.isHtml && !primaryHttp.securityHeaders["x-frame-options"] && !/frame-ancestors\s/i.test(csp)) missing.push("X-Frame-Options / frame-ancestors");
    if (!/nosniff/i.test(primaryHttp.headers["x-content-type-options"] || "")) missing.push("X-Content-Type-Options");
    if (missing.length)
      report({ severity: missing.length > 2 ? "medium" : "low", category: "misconfig", title: `Missing security headers (${missing.length})`, description: `The response has no ${missing.join(", ")}. These are hardening measures; their absence is not a vulnerability by itself.`, fix: "Configure the web server to send the recommended headers.", evidence: `Absent from ${describe(primaryHttp)}: ${missing.join(", ")}`, method, proof: httpProof(primaryHttp, missing.map((m) => `${m}: not present`), `None of these headers in the output: ${missing.join(", ")}`) });
    const hsts = primaryHttp.headers["strict-transport-security"];
    const maxAge = Number(/max-age="?(\d+)/i.exec(hsts || "")?.[1] ?? 0);
    if (isHttps && hsts && maxAge < 15768000)
      report({ severity: "low", category: "misconfig", title: "Short HSTS max-age", description: `HSTS max-age is ${maxAge}s, below the recommended 6 months.`, fix: "Set max-age to at least 31536000 (1 year).", evidence: `Strict-Transport-Security: ${hsts}`, method, proof: httpProof(primaryHttp, [`max-age=${maxAge} < 15768000`]) });
    const cspIssues = csp ? cspWeaknesses(csp) : [];
    if (cspIssues.length)
      report({ severity: "low", category: "misconfig", title: "Weak Content-Security-Policy", description: `The policy still lets injected scripts run: ${cspIssues.join(", ")}.`, fix: "Use nonces or hashes for scripts and list trusted sources.", evidence: csp.slice(0, 200), method, proof: httpProof(primaryHttp, cspIssues) });
    const cookies = cookieIssues(primaryHttp.cookies, isHttps);
    if (cookies.length)
      report({ severity: "medium", category: "misconfig", confidence: "firm", title: `${cookies.length} session cookie(s) missing security flags`, description: "Cookies that look like session cookies lack flags that protect them from theft.", fix: "Set Secure and HttpOnly on session cookies.", evidence: cookies.map((c) => `${c.name}: missing ${c.missing.join(" + ")}`).slice(0, 5).join("; "), method: `Parsed Set-Cookie headers from ${describe(primaryHttp)}. Only session-like names are checked; CSRF and preference cookies are ignored.`, proof: httpProof(primaryHttp, cookies.map((c) => `${c.name} lacks ${c.missing.join(", ")}`)) });
    if (primaryHttp.poweredBy)
      report({ severity: "info", category: "info", title: "Technology disclosure via X-Powered-By", description: `The server names its stack: ${primaryHttp.poweredBy}.`, fix: "Remove the X-Powered-By header.", evidence: `X-Powered-By: ${primaryHttp.poweredBy}`, method, proof: httpProof(primaryHttp, ["Header is present"], `X-Powered-By: ${primaryHttp.poweredBy}`) });
    if (primaryHttp.server && /\d/.test(primaryHttp.server))
      report({ severity: "info", category: "info", title: "Server header discloses a version", description: `Server: ${primaryHttp.server}.`, fix: "Hide the version (e.g. server_tokens off).", evidence: `Server: ${primaryHttp.server}`, method, proof: httpProof(primaryHttp, ["Header contains a version number"], `Server: ${primaryHttp.server}`) });
    const title = primaryHttp.title || "";
    if (isDefaultPage(title))
      report({ severity: "low", category: "exposure", title: "Default web server page", description: `The host serves an unconfigured default page: "${title}".`, fix: "Deploy the intended site or take the host offline.", evidence: `<title>${title}</title>`, method, proof: httpProof(primaryHttp, ["Title is a known default page title"]) });
    if (/^index of \//i.test(title))
      report({ severity: "medium", category: "exposure", title: "Directory listing enabled", description: "The server lists the files in a directory.", fix: "Disable autoindex.", evidence: `<title>${title}</title>`, method, proof: httpProof(primaryHttp, ["Title is an auto-generated index"]) });
  }
  if (primaryHttp && primaryHttp.statusCode >= 500)
    report({ severity: "info", category: "misconfig", confidence: "firm", title: `Server error (${primaryHttp.statusCode})`, description: "The site answered with a server error during the scan. It may be temporary.", fix: "Check application health.", evidence: describe(primaryHttp), method: `Requested ${primaryHttp.url}.` });

  // --- DNS ---------------------------------------------------------------------
  if (cap.dns && domain) {
    const dig = (type: string, name: string): Proof => ({ request: `DNS ${type} ${name}`, response: "No such record (authoritative answer, not a timeout)", reproduce: `dig ${type} ${name}` });
    const values = (type: string) => dnsRecords.find((r) => r.type === type)?.values ?? [];
    // Mail policy only makes sense for a zone apex or a host that receives mail.
    const mailDomain = values("NS").length > 0 || values("MX").length > 0;
    if (mailDomain && !dnsFailed.includes("TXT")) {
      const spf = parseSpf(values("TXT"));
      if (!spf)
        report({ severity: "low", category: "dns", title: "No SPF record found", description: "The domain does not say which servers may send its email.", fix: values("MX").length ? "Publish an SPF TXT record." : "If the domain sends no email, publish \"v=spf1 -all\".", evidence: `${values("TXT").length} TXT record(s) at ${domain}, none starting with v=spf1`, method: `Queried TXT records of ${domain}.`, proof: dig("TXT", domain) });
      else if (spf.passAll)
        report({ severity: "medium", category: "dns", title: "Permissive SPF record (+all)", description: "The SPF record authorises any server to send email for the domain.", fix: "Replace +all with ~all or -all.", evidence: spf.record, method: `Queried TXT records of ${domain}.`, proof: { ...dig("TXT", domain), response: spf.record } });
    }
    if (mailDomain && !dnsFailed.includes("DMARC")) {
      const rec = dnsRecords.find((r) => r.type === "DMARC");
      const dmarc = rec && parseDmarc(rec.values);
      const policy = dmarc && (rec.inheritedFrom ? dmarc.subdomainPolicy : dmarc.policy);
      if (!dmarc)
        report({ severity: "low", category: "dns", title: "No DMARC record found", description: "Neither this domain nor a parent domain publishes a DMARC policy.", fix: `Publish a DMARC TXT record at _dmarc.${domain}.`, evidence: `No v=DMARC1 record at ${domainAncestry(domain).map((d) => `_dmarc.${d}`).join(", ")}`, method: "Queried _dmarc TXT records for the domain and its parents.", proof: dig("TXT", `_dmarc.${domain}`) });
      else if (policy === "none")
        report({ severity: "low", category: "dns", title: "DMARC policy is monitoring-only (p=none)", description: "Spoofed email is reported but not blocked.", fix: "Move to p=quarantine or p=reject once legitimate senders pass.", evidence: `_dmarc.${rec.inheritedFrom ?? domain}: ${dmarc.record.slice(0, 160)}`, method: "Parsed the tags of the published DMARC record.", proof: { ...dig("TXT", `_dmarc.${rec.inheritedFrom ?? domain}`), response: dmarc.record } });
    }
    if (!dnsFailed.includes("CAA") && !values("CAA").length && dnsRecords.length)
      report({ severity: "info", category: "dns", title: "No CAA record found", description: "No CAA record limits which CAs may issue certificates.", fix: "Publish a CAA record naming your certificate authorities.", evidence: `No CAA record at ${domainAncestry(domain).join(" or ")}`, method: "Queried CAA for the domain and its parents (RFC 8659).", proof: dig("CAA", domain) });
  }

  if (whois?.expiresDate) {
    const days = Math.floor((new Date(whois.expiresDate).getTime() - Date.now()) / 86400000);
    if (days < 30)
      report({ severity: days < 0 ? "medium" : "low", category: "info", confidence: "firm", title: days < 0 ? "Domain registration has expired" : `Domain registration expires in ${days} days`, description: "Many registrars renew automatically close to this date, so check with yours.", fix: "Enable auto-renewal with your registrar.", evidence: `RDAP expiration for ${whois.domain}: ${whois.expiresDate}`, method: "Read the expiration event from the RDAP record.", proof: { request: `GET https://rdap.org/domain/${whois.domain}`, response: whois.expiresDate, reproduce: `curl -sSL https://rdap.org/domain/${whois.domain}` } });
  }

  if (technologies.length) {
    const why = Object.assign({}, ...httpResults.map((h) => h.techEvidence ?? {})) as Record<string, string>;
    report({ severity: "info", category: "tech", confidence: "firm", title: `Detected ${technologies.length} technologies`, description: `Fingerprinted: ${technologies.slice(0, 12).join(", ")}${technologies.length > 12 ? "…" : ""}.`, fix: "Keep all components patched.", evidence: technologies.map((t) => `${t} (${why[t]})`).slice(0, 12).join("; "), method: "Matched headers, cookies and asset URLs. Words in page text are not used." });
  }

  if (waf?.detected)
    report({ severity: "info", category: "tech", confidence: "firm", title: `WAF/CDN detected: ${waf.name}`, description: `${waf.name} sits in front of the origin.`, fix: "A WAF should not replace host hardening.", evidence: waf.evidence.join(", "), method: "Matched vendor-specific response headers and cookies." });
  else if (waf)
    report({ severity: "info", category: "info", confidence: "tentative", title: "No WAF/CDN identified", description: "No known WAF/CDN marker was seen. Some products leave no visible trace.", fix: "Consider a WAF/CDN if the application needs one.", evidence: "No vendor-specific header or cookie in the response", method: "Compared response headers and cookies with known WAF/CDN markers." });

  // --- Web content -------------------------------------------------------------
  for (const leak of web.sourceDisclosure) {
    const isJsSecret = leak.type.startsWith("Secret in JS");
    report({
      severity: leak.severity ?? "medium", category: "exposure", cvss: leak.cvss, confidence: leak.confidence ?? "firm", proof: leak.proof,
      title: isJsSecret ? leak.type : `Exposed: ${leak.type}`,
      description: `${leak.url} returned real ${leak.type} content.${leak.note ? ` ${leak.note}` : ""}`,
      fix: isJsSecret ? "Revoke the credential and move it to the server. For public browser keys, restrict them by referrer and API." : "Remove the file from the web root or block access to it.",
      evidence: `${leak.url} (HTTP ${leak.status}) — ${leak.evidence}`,
      method: `Requested ${leak.url} and checked the body: ${leak.proof?.checks?.[0] ?? "signature matched"}.`,
    });
  }
  for (const p of web.loginPanels ?? [])
    report({ severity: "info", category: "exposure", title: `Login page reachable: ${p.path}`, description: "A login page is public. That is often intended, but admin panels are better kept private.", fix: "Limit admin panels by IP or VPN, and require MFA.", evidence: `${p.url}${p.title ? ` — "${p.title}"` : ""} contains a password field`, method: `Requested ${p.url} and found a password form that random paths do not return.`, proof: p.proof });
  if (web.cors.reflected)
    report({
      severity: web.cors.credentials ? "high" : "low", category: "misconfig", cvss: web.cors.credentials ? 7.5 : 3.1,
      title: web.cors.credentials ? "CORS allows any origin with credentials" : "CORS reflects any origin",
      description: web.cors.credentials ? "The server trusts any website and allows credentials, so other sites can read responses as the logged-in user." : "The server echoes any Origin, but without credentials only public data can be read.",
      fix: "Compare Origin with a strict allow-list.",
      evidence: `Origin: ${web.cors.origin} → Access-Control-Allow-Origin: ${web.cors.origin}${web.cors.credentials ? " + Access-Control-Allow-Credentials: true" : ""}`,
      method: "Sent GET requests with two different random origins; both were echoed back.",
      proof: { request: "GET / with a random Origin (sent twice)", response: `Access-Control-Allow-Origin: ${web.cors.origin}`, checks: ["Two unrelated random origins were both accepted"], reproduce: `curl -sSI -H ${shellQuote(`Origin: ${web.cors.origin}`)} ${shellQuote(`https://${webHost}/`)}` },
    });
  if (web.traceConfirmed)
    report({ severity: "low", category: "misconfig", title: "HTTP TRACE is enabled", description: "The server echoes requests back, including headers.", fix: "Disable the TRACE method.", evidence: "A random header value sent with TRACE came back in the body", method: "Sent a TRACE request with a random marker and found the marker in the response." });
  const writeMethods = web.allowedMethods.filter((m) => ["PUT", "DELETE", "PATCH", "CONNECT"].includes(m));
  if (writeMethods.length)
    report({ severity: "info", category: "info", confidence: "tentative", title: `Server advertises ${writeMethods.join(", ")}`, description: "These methods are normal for REST APIs. They were not tried, to avoid changing data.", fix: "Check that write methods require authentication.", evidence: `Allow: ${web.allowedMethods.join(", ")}`, method: "Read the Allow header of an OPTIONS response." });

  // --- Zone transfer -----------------------------------------------------------
  if (cap.dns && domain && dnsRecords.length) {
    emit("dns", "Testing zone transfer (AXFR) against authoritative nameservers", 94);
    zoneTransfer = await testZoneTransfer(domain, dnsRecords);
    if (zoneTransfer.allowed)
      report({ severity: "high", category: "dns", cvss: 7.5, title: "DNS zone transfer (AXFR) is allowed", description: `${zoneTransfer.server} gives the whole DNS zone to anyone who asks.`, fix: "Allow AXFR only from your secondary nameservers.", impact: "Reveals every hostname in the zone.", evidence: `${zoneTransfer.server} returned records for: ${zoneTransfer.records?.join(", ")}`, method: "Sent an AXFR query over TCP/53. The answer started with the zone's SOA and went on with other records.", proof: { request: `AXFR ${domain} @${zoneTransfer.server}`, response: zoneTransfer.records?.join(", "), checks: ["First record is SOA", "Further zone records follow"], reproduce: `dig AXFR ${domain} @${zoneTransfer.server}` } });
  }

  // --- CVEs: a version match is a lead, not proof ------------------------------
  const vulnerabilities: DetectedVuln[] = [];
  for (const p of portResults) {
    if (p.state !== "open" || !p.product) continue;
    const backportLikely = isDistroPackage(p.banner ?? "");
    for (const v of findVulnerabilities(p.product, p.version))
      vulnerabilities.push({ ...v, severity: backportLikely ? "info" : v.severity, port: p.port, confidence: "tentative", backportLikely });
  }
  for (const v of vulnerabilities.slice(0, 12)) {
    const banner = portResults.find((p) => p.port === v.port)?.banner ?? "";
    report({
      severity: v.severity, category: "tech", cvss: v.cvss, confidence: "tentative",
      title: `Possible ${v.cve}: ${v.title}`,
      description: `${v.description} The reported version ${v.version} is in the affected range.${v.requires ? ` Also needs: ${v.requires}.` : ""}${v.backportLikely ? " This is a Linux distribution package, which often gets the fix without a version change." : ""}`,
      fix: v.backportLikely ? `Check the installed package's changelog for ${v.cve}.` : `Upgrade ${v.product} to a fixed release.`,
      impact: v.exploit ? "Public exploit code exists." : undefined,
      evidence: `Port ${v.port}: ${banner}`,
      method: "Compared the version in the service banner with the affected range. The vulnerability itself was not tested.",
      proof: { request: `TCP connect ${connectHost}:${v.port}`, response: banner, checks: [`${v.product} ${v.version} is in the affected range`, "Not exploited or tested"], reproduce: `nmap -sV -p ${v.port} ${connectHost}` },
    });
  }

  const os = scanTypes.includes("os") || scanTypes.includes("deep") ? detectOs(portResults, httpResults) : undefined;
  for (const p of portResults) if (p.state === "open") p.cvss = portCvss(p);

  const finishedAt = new Date();

  return {
    meta: {
      target: t.value,
      normalizedTarget: domain || connectHost,
      targetType: t.type,
      scanTypes,
      ipAddresses,
      startedAt: startedAt.toISOString(),
      finishedAt: finishedAt.toISOString(),
      durationMs: finishedAt.getTime() - startedAt.getTime(),
      probes,
      errors,
    },
    host: {
      ips: ipAddresses,
      reverseDns: rdns,
      asn: geo ? { number: geo.as, org: geo.org } : undefined,
      geo: geo ?? undefined,
      whois: whois ?? undefined,
      os,
    },
    dns: dnsRecords,
    zoneTransfer,
    ports: portResults,
    ssl: sslResults,
    http: httpResults,
    subdomains,
    vulnerabilities,
    waf,
    web,
    technologies,
    findings,
  };
}
