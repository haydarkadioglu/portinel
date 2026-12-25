// ============================================================================
// detection.ts — Pure evidence rules used by the scanner.
//
// Nothing in here touches the network: every function takes an observed
// response and decides whether it PROVES something. Keeping the rules pure is
// what makes false positives testable (see detection.test.ts).
// ============================================================================
import type { Confidence, CookieInfo, Severity, WafResult } from "./types";

// ---------------------------------------------------------------------------
// HTTP responses & soft-404 detection
// ---------------------------------------------------------------------------
export interface ProbeResponse {
  status: number;
  text: string;
  contentType: string;
  finalUrl: string;
  headers: Record<string, string>;
  /** Raw body, for formats that text decoding would damage. */
  bytes?: Buffer;
  /** The body was longer than what was read. */
  truncated?: boolean;
}

/** Status line and headers as evidence. Cookie values could be live sessions. */
export function rawHead(status: number, headers: Record<string, string>): string {
  const lines = Object.entries(headers).map(([k, v]) => `${k}: ${k === "set-cookie" ? v.replace(/=[^;,]*/, "=<redacted>") : v.slice(0, 300)}`);
  return [`HTTP ${status}`, ...lines].join("\n").slice(0, 2500);
}

export function looksLikeHtml(r: Pick<ProbeResponse, "text" | "contentType">): boolean {
  return /text\/html|application\/xhtml/i.test(r.contentType) || /^\s*(?:<!doctype html|<html|<head|<body)/i.test(r.text);
}

export function pageTitle(html: string): string | undefined {
  return /<title[^>]*>([^<]*)<\/title>/i.exec(html)?.[1]?.trim() || undefined;
}

function wordSet(text: string): Set<string> {
  return new Set(
    text
      .toLowerCase()
      .split(/[^a-z0-9_-]+/)
      // Long mixed tokens are nonces / request ids that change per response.
      .filter((w) => w.length > 1 && !(w.length > 12 && /\d/.test(w))),
  );
}

/** Jaccard similarity of the words in two bodies (0..1). */
export function bodySimilarity(a: string, b: string): number {
  if (a === b) return 1;
  const wa = wordSet(a);
  const wb = wordSet(b);
  if (!wa.size && !wb.size) return 1;
  let shared = 0;
  for (const w of wa) if (wb.has(w)) shared++;
  return shared / (wa.size + wb.size - shared);
}

/** The path a response was really served from, ignoring a trailing slash. */
function normPath(url: string): string {
  try {
    return new URL(url).pathname.replace(/\/+$/, "") || "/";
  } catch {
    return url;
  }
}

/**
 * True when `r` is just the site's generic answer: the same thing it returns
 * for a random path that cannot exist, its homepage, or a redirect elsewhere.
 */
export function isGenericResponse(
  r: ProbeResponse,
  requestedUrl: string,
  baselines: ProbeResponse[],
): boolean {
  if (normPath(r.finalUrl) !== normPath(requestedUrl)) return true;
  return baselines.some((b) => {
    if (b.status !== r.status) return false;
    // A blanket 401/403 says nothing about whether this path exists.
    if (r.status === 401 || r.status === 403) return true;
    return bodySimilarity(b.text, r.text) >= 0.9;
  });
}

// ---------------------------------------------------------------------------
// Sensitive path rules — each requires a content signature, never just a 200.
// ---------------------------------------------------------------------------
export interface PathMatch {
  type: string;
  severity: Severity;
  cvss: number;
  /** Redacted, human-readable proof. Never contains a secret value. */
  evidence: string;
  /** The signature that matched, in words. */
  check: string;
  confidence?: Confidence;
}

const SECRET_NAME = /pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|database_url|credential|dsn/i;
const PEM_KEY = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\\nr]+[A-Za-z0-9+/=\s\\]{100,}/;

function envMatch(text: string): PathMatch | null {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  const pairs = lines
    .map((l) => /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(l))
    .filter((m): m is RegExpExecArray => m !== null);
  if (!pairs.length || pairs.length / lines.length < 0.6) return null;
  const secrets = pairs.filter((m) => SECRET_NAME.test(m[1]) && m[2].replace(/["']/g, "").length > 0);
  const shown = (secrets.length ? secrets : pairs).slice(0, 5).map((m) => `${m[1]}=<redacted>`);
  return {
    type: "Environment file",
    severity: secrets.length ? "critical" : "medium",
    cvss: secrets.length ? 9.1 : 5.3,
    evidence: `${pairs.length} variable(s): ${shown.join(", ")}`,
    check: "Body parses as KEY=value lines and is not HTML",
  };
}

function jsonBody(text: string): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(text);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function secretKeysIn(value: unknown, depth = 0): string[] {
  if (!value || typeof value !== "object" || depth > 5) return [];
  return Object.entries(value).flatMap(([k, v]) =>
    typeof v === "string" && v.length > 3 && SECRET_NAME.test(k) ? [k] : secretKeysIn(v, depth + 1),
  );
}

const rule = (
  test: (r: ProbeResponse) => string | null | false | undefined,
  type: string,
  severity: Severity,
  cvss: number,
  check: string,
) => (r: ProbeResponse): PathMatch | null => {
  const evidence = test(r);
  return evidence ? { type, severity, cvss, evidence, check } : null;
};

// Four magic bytes can start any file. A real archive also has a readable first
// entry and, when the whole file was read, an end-of-archive record.
function zipMatch(r: ProbeResponse): PathMatch | null {
  const b = r.bytes ?? Buffer.from(r.text, "latin1");
  if (b.length < 4 || b.readUInt32LE(0) !== 0x04034b50) return null;
  const nameLength = b.length >= 30 ? b.readUInt16LE(26) : 0;
  const name = b.subarray(30, 30 + nameLength).toString("utf8");
  const validEntry = nameLength > 0 && nameLength <= 1024 && name.length > 0 && b.length >= 30 + nameLength && !/[\x00-\x1f\ufffd]/.test(name) && [0, 8, 9, 12, 14, 93, 95, 98, 99].includes(b.readUInt16LE(8));
  const end = b.lastIndexOf(Buffer.from([0x50, 0x4b, 5, 6]));
  if (validEntry && (r.truncated || end > 0))
    return {
      type: "Backup archive", severity: "high", cvss: 7.5,
      evidence: `Valid ZIP archive, first entry: ${name.slice(0, 120)}${end > 0 && b.length >= end + 12 ? `, ${b.readUInt16LE(end + 10)} file(s)` : ""}`,
      check: end > 0 ? "ZIP entry header and end-of-archive record are both valid" : "ZIP entry header is valid (only the start of the file was read)",
    };
  return {
    type: "File named backup.zip (not a valid archive)", severity: "low", cvss: 2.7, confidence: "tentative",
    evidence: `${b.length} bytes that start like a ZIP file, but there is no valid archive structure`,
    check: "ZIP signature is present but the archive structure is not, so this may be a decoy or a damaged file. Open it to see what it contains",
  };
}

const sqlDump = rule(
  (r) => /^(?:-- (?:MySQL|MariaDB|PostgreSQL|phpMyAdmin)|\s*(?:CREATE TABLE|INSERT INTO|DROP TABLE)\b)/im.exec(r.text)?.[0].trim(),
  "Database dump", "critical", 9.1, "Body contains SQL dump statements",
);
const privateKey = rule(
  (r) => PEM_KEY.test(r.text) && "PEM private key block (contents redacted)",
  "Private key", "critical", 9.1, "Body contains a complete PEM private key",
);
const phpinfo = rule(
  (r) => /PHP Version/i.test(r.text) && /Configuration File|phpinfo\(\)/i.test(r.text) && `PHP Version ${/PHP Version\s*(?:<\/?[^>]+>)*\s*([\d.]+)/i.exec(r.text)?.[1] ?? "disclosed"}`,
  "phpinfo() output", "medium", 5.3, "Body is rendered phpinfo() output",
);
const openapi = rule(
  (r) => {
    const j = jsonBody(r.text);
    return j && (typeof j.openapi === "string" || typeof j.swagger === "string") && `OpenAPI/Swagger ${j.openapi ?? j.swagger}`;
  },
  "API documentation", "info", 0, "Body is a valid OpenAPI/Swagger document",
);

/** Raw files: an HTML answer can never be the real thing. */
const RAW_RULES: Record<string, (r: ProbeResponse) => PathMatch | null> = {
  "/.env": (r) => envMatch(r.text),
  "/.git/HEAD": rule((r) => /^(?:ref: refs\/\S+|[0-9a-f]{40})\s*$/.exec(r.text)?.[0].trim(), "Git repository", "high", 7.5, "Body is a valid Git HEAD reference"),
  "/.git/config": rule((r) => /^\s*\[core\]/m.test(r.text) && /repositoryformatversion/i.test(r.text) && "[core] repositoryformatversion present", "Git repository", "high", 7.5, "Body is a valid Git config"),
  "/.svn/entries": rule((r) => /^\d{1,2}\r?\n(?:\s*$|[\s\S]*\ndir\r?\n)/.test(r.text) && `SVN entries format ${r.text.slice(0, 2).trim()}`, "SVN repository", "high", 7.5, "Body is a valid SVN entries file"),
  "/.hg/requires": rule((r) => /^(?:revlogv1|store|fncache|dotencode)\s*$/m.test(r.text) && r.text.trim().split(/\s+/).slice(0, 4).join(", "), "Mercurial repository", "high", 7.5, "Body lists Mercurial repository requirements"),
  "/.DS_Store": rule((r) => r.text.slice(0, 16).includes("Bud1") && "Bud1 magic bytes", "DS_Store", "low", 3.1, "Body starts with the .DS_Store magic bytes"),
  "/.aws/credentials": rule((r) => /^\s*\[[\w -]+\]/m.test(r.text) && /aws_access_key_id\s*=/i.test(r.text) && "aws_access_key_id=<redacted>", "AWS credentials", "critical", 9.8, "Body is an AWS credentials profile"),
  "/backup.zip": zipMatch,
  "/backup.sql": sqlDump,
  "/db.sql": sqlDump,
  "/dump.sql": sqlDump,
  "/id_rsa": privateKey,
  "/private.key": privateKey,
  "/config.php": rule((r) => /^\s*<\?php/.test(r.text) && "Unrendered <?php source returned", "PHP source code", "high", 7.5, "Body is raw PHP source"),
  "/config.json": rule((r) => { const k = secretKeysIn(jsonBody(r.text)); return k.length > 0 && `Keys: ${k.slice(0, 5).join(", ")} (values redacted)`; }, "Configuration file", "medium", 5.3, "Body is JSON containing credential-like keys"),
  "/configuration.yml": rule((r) => { const k = [...r.text.matchAll(/^\s*([\w-]+):\s*\S+/gm)].map((m) => m[1]).filter((n) => SECRET_NAME.test(n)); return k.length > 0 && `Keys: ${k.slice(0, 5).join(", ")} (values redacted)`; }, "Configuration file", "medium", 5.3, "Body is YAML containing credential-like keys"),
  "/.htaccess": rule((r) => /^\s*(?:RewriteEngine|RewriteRule|AuthType|Require|Options|<IfModule)\b.*$/m.exec(r.text)?.[0].trim().slice(0, 80), ".htaccess file", "low", 3.1, "Body contains Apache directives"),
  "/swagger.json": openapi,
  "/api-docs": openapi,
  "/actuator": rule((r) => { const l = jsonBody(r.text)?._links; return !!l && typeof l === "object" && `Endpoints: ${Object.keys(l).slice(0, 8).join(", ")}`; }, "Spring Boot Actuator", "medium", 5.3, "Body is an Actuator _links index"),
  "/actuator/health": rule((r) => { const s = jsonBody(r.text)?.status; return typeof s === "string" && /^(UP|DOWN|OUT_OF_SERVICE|UNKNOWN)$/.test(s) && `status: ${s}`; }, "Actuator health endpoint", "info", 0, "Body is an Actuator health document"),
};

/** Pages that legitimately render as HTML. */
const HTML_RULES: Record<string, (r: ProbeResponse) => PathMatch | null> = {
  "/phpinfo.php": phpinfo,
  "/info.php": phpinfo,
  "/test.php": phpinfo,
  "/server-status": rule((r) => /Apache Server Status for [^<]*/i.exec(r.text)?.[0], "Apache server-status", "medium", 5.3, "Body is the mod_status page"),
  "/server-info": rule((r) => /Apache Server Information/i.exec(r.text)?.[0], "Apache server-info", "medium", 5.3, "Body is the mod_info page"),
  "/console": rule((r) => /H2 Console|Werkzeug[^<]{0,40}|Interactive Console/i.exec(r.text)?.[0], "Developer console", "high", 8.1, "Body is a known developer console"),
  "/jenkins": rule((r) => r.headers["x-jenkins"] && `X-Jenkins: ${r.headers["x-jenkins"]}`, "Jenkins", "low", 3.1, "X-Jenkins response header is present"),
};

/** Does this response prove that the sensitive resource is really exposed? */
export function matchSensitivePath(path: string, r: ProbeResponse): PathMatch | null {
  if (r.status !== 200) return null;
  if (RAW_RULES[path]) return looksLikeHtml(r) ? null : RAW_RULES[path](r);
  return HTML_RULES[path]?.(r) ?? null;
}

const PANEL_PATHS = new Set(["/admin", "/administrator", "/wp-admin", "/wp-login.php", "/login"]);

/** An admin/login page that is really there (a password form is present). */
export function isLoginPanel(path: string, r: ProbeResponse): boolean {
  return r.status === 200 && PANEL_PATHS.has(path) && /<input[^>]+type=["']?password/i.test(r.text);
}

// ---------------------------------------------------------------------------
// Secrets in client-side JavaScript
// ---------------------------------------------------------------------------
export interface JsSecret {
  name: string;
  severity: Severity;
  cvss: number;
  confidence: Confidence;
  redacted: string;
  note: string;
}

const isPlaceholder = (s: string) => /EXAMPLE|x{6,}|0{8,}|your[_-]/i.test(s) || new Set(s).size < 10;

export function findJsSecrets(text: string): JsSecret[] {
  const out: JsSecret[] = [];
  const add = (re: RegExp, s: Omit<JsSecret, "redacted">) => {
    const m = re.exec(text);
    if (m && !isPlaceholder(m[0])) out.push({ ...s, redacted: `${m[0].slice(0, 8)}… (${m[0].length} chars, redacted)` });
  };
  add(/\bAKIA[0-9A-Z]{16}\b/, { name: "AWS Access Key ID", severity: "high", cvss: 7.5, confidence: "firm", note: "The key ID format matched. Whether the key is still active was not tested." });
  add(/\bxox[abprs]-\d{8,}-[0-9A-Za-z-]{20,}/, { name: "Slack Token", severity: "high", cvss: 7.5, confidence: "firm", note: "The token format matched. Whether it is still active was not tested." });
  add(/\bgh[pousr]_[0-9A-Za-z]{36}\b/, { name: "GitHub Token", severity: "high", cvss: 7.5, confidence: "firm", note: "The token format matched. Whether it is still active was not tested." });
  // Google browser keys (Maps, Firebase) are meant to be public.
  add(/\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/, { name: "Google API Key", severity: "info", cvss: 0, confidence: "tentative", note: "Google browser keys are public by design. Only a problem if the key has no referrer/API restrictions." });
  if (PEM_KEY.test(text))
    out.push({ name: "Private Key", severity: "critical", cvss: 9.1, confidence: "firm", redacted: "PEM private key block (contents redacted)", note: "A complete key body is present, not only the PEM header string used by crypto libraries." });
  return out;
}

export function isSourceMap(text: string): boolean {
  return /^\s*(?:\)\]\}'?\s*)?\{/.test(text) && /"version"\s*:\s*3\b/.test(text) && /"(?:mappings|sources)"\s*:/.test(text);
}

// ---------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------
export interface CipherIssue {
  severity: Severity;
  reason: string;
}

/** Classify a negotiated cipher (OpenSSL or IANA name). null = nothing wrong. */
export function classifyCipher(name: string, tlsVersion: string, bits = 0): CipherIssue | null {
  const n = name.toUpperCase().replace(/_/g, "-");
  if (!n || tlsVersion === "TLSv1.3") return null;
  if (/(^|-)(NULL|EXP|EXPORT|RC4|RC2|DES|3DES|MD5|ADH|AECDH|ANON)(-|$)/.test(n))
    return { severity: "medium", reason: `Broken cipher negotiated: ${name}` };
  if (bits > 0 && bits < 128) return { severity: "medium", reason: `Small key length (${bits} bits)` };
  const aead = /GCM|CCM|POLY1305/.test(n);
  const forwardSecret = /ECDHE|DHE|EDH/.test(n);
  if (aead && forwardSecret) return null;
  const why = [!forwardSecret && "no forward secrecy", !aead && "CBC mode instead of AEAD"].filter(Boolean).join(", ");
  return { severity: "low", reason: `Legacy cipher negotiated: ${name} (${why})` };
}

export type CertExpiry = "expired" | "urgent" | "soon" | "ok";

/**
 * Lifetime-aware expiry. ACME certificates routinely sit below 30 days before
 * auto-renewal, so a fixed 30-day threshold flags healthy sites.
 */
export function certExpiryStatus(validFrom: string, validTo: string, now = Date.now()): CertExpiry {
  const end = Date.parse(validTo);
  if (Number.isNaN(end)) return "ok";
  if (end < now) return "expired";
  const day = 86400000;
  const start = Date.parse(validFrom);
  const lifetime = Number.isNaN(start) ? 365 : (end - start) / day;
  const left = (end - now) / day;
  if (left < Math.min(7, lifetime * 0.08)) return "urgent";
  return left < Math.min(30, lifetime * 0.2) ? "soon" : "ok";
}

// ---------------------------------------------------------------------------
// DNS mail policy
// ---------------------------------------------------------------------------
export function parseSpf(txt: string[]): { record: string; passAll: boolean } | null {
  const record = txt.find((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  return record ? { record, passAll: /\s\+?all(\s|$)/i.test(record) } : null;
}

export function parseDmarc(txt: string[]): { record: string; policy: string; subdomainPolicy: string } | null {
  const record = txt.find((t) => /^v=DMARC1\s*(;|$)/i.test(t.trim()));
  if (!record) return null;
  const tags = new Map(record.split(";").map((p) => p.split("=").map((s) => s.trim().toLowerCase())).filter((p) => p.length === 2) as [string, string][]);
  const policy = tags.get("p") ?? "none";
  return { record, policy, subdomainPolicy: tags.get("sp") ?? policy };
}

/** a.b.example.com → [a.b.example.com, b.example.com, example.com] */
export function domainAncestry(domain: string): string[] {
  const labels = domain.split(".");
  return labels.slice(0, Math.max(1, labels.length - 1)).map((_, i) => labels.slice(i).join("."));
}

// ---------------------------------------------------------------------------
// AXFR response parsing
// ---------------------------------------------------------------------------
function readName(b: Buffer, start: number): { name: string; next: number } {
  const labels: string[] = [];
  let pos = start;
  let next = -1;
  for (let hops = 0; hops < 64; hops++) {
    const len = b.readUInt8(pos);
    if ((len & 0xc0) === 0xc0) {
      if (next < 0) next = pos + 2;
      pos = b.readUInt16BE(pos) & 0x3fff;
    } else if (len === 0) {
      return { name: labels.join("."), next: next < 0 ? pos + 1 : next };
    } else {
      labels.push(b.toString("latin1", pos + 1, pos + 1 + len));
      pos += len + 1;
    }
  }
  throw new Error("DNS name too long");
}

/**
 * Parse DNS-over-TCP bytes. A real transfer starts with the zone's SOA and then
 * carries other records; a lone SOA or an ordinary answer is not a transfer.
 */
export function parseAxfr(stream: Buffer, txId: number): { transferred: boolean; refused: boolean; count: number; names: string[] } {
  const res = { transferred: false, refused: false, count: 0, names: [] as string[] };
  let startsWithSoa = false;
  try {
    for (let off = 0; off + 2 <= stream.length; ) {
      const len = stream.readUInt16BE(off);
      if (off + 2 + len > stream.length) break;
      const m = stream.subarray(off + 2, off + 2 + len);
      off += 2 + len;
      if (m.readUInt16BE(0) !== txId || !(m[2] & 0x80) || (m[3] & 0x0f) !== 0) return { ...res, refused: true };
      let pos = 12;
      for (let q = m.readUInt16BE(4); q > 0; q--) pos = readName(m, pos).next + 4;
      for (let a = m.readUInt16BE(6); a > 0; a--) {
        const { name, next } = readName(m, pos);
        const type = m.readUInt16BE(next);
        pos = next + 10 + m.readUInt16BE(next + 8);
        if (res.count++ === 0) startsWithSoa = type === 6;
        else if (type !== 6 && startsWithSoa) {
          res.transferred = true;
          if (!res.names.includes(name)) res.names.push(name);
        }
      }
      if (!res.count) return { ...res, refused: true };
    }
  } catch {
    /* truncated or malformed — keep what was proven so far */
  }
  return res;
}

// ---------------------------------------------------------------------------
// Service identification — what the peer said, not which port it sits on.
// ---------------------------------------------------------------------------
export interface ServiceId {
  service?: string;
  product?: string;
  version?: string;
  /** Protocol handshake recognised. */
  verified: boolean;
  /** true = data/commands were served without credentials. */
  unauthenticated?: boolean;
  authRequired?: boolean;
  proof?: string;
}

const PRODUCT_BANNERS: { re: RegExp; product: string }[] = [
  { re: /SSH-[\d.]+-OpenSSH_(\d[\w.]*)/, product: "OpenSSH" },
  { re: /Apache\/([\d.]+)/, product: "Apache" },
  { re: /nginx\/([\d.]+)/, product: "nginx" },
  { re: /Microsoft-IIS\/([\d.]+)/, product: "IIS" },
  { re: /vsFTPd ([\d.]+)/i, product: "vsftpd" },
  { re: /ProFTPD (\d[\w.]*)/, product: "ProFTPD" },
  { re: /ESMTP Exim ([\d.]+)/, product: "Exim" },
  { re: /ESMTP Postfix/, product: "Postfix" },
];

/** `raw` must be decoded as latin1 so binary handshakes survive. */
export function identifyService(port: number, raw: string): ServiceId {
  if (!raw) return { verified: false };
  const id: ServiceId = { verified: false };
  const is = (service: string, proof: string, extra: Partial<ServiceId> = {}) =>
    Object.assign(id, { service, proof, verified: true }, extra);

  const http = /^HTTP\/\d(?:\.\d)? (\d{3})/.exec(raw);
  if (http) {
    const denied = http[1] === "401" || http[1] === "403";
    is("http", `HTTP status ${http[1]}`);
    if (/You Know, for Search/.test(raw)) is("elasticsearch", "Cluster info returned without credentials", { unauthenticated: true });
    else if (/"ApiVersion"\s*:/.test(raw)) is("docker", "Docker Engine /version returned without credentials", { unauthenticated: true });
    else if ((port === 9200 || port === 2375) && denied) is(port === 9200 ? "elasticsearch" : "docker", `HTTP ${http[1]} — credentials required`, { authRequired: true });
  } else if (/^SSH-\d/.test(raw)) is("ssh", "SSH identification string");
  else if (/^\+PONG/.test(raw)) is("redis", "PING answered with +PONG without credentials", { unauthenticated: true });
  else if (/^-(?:NOAUTH|DENIED)/.test(raw)) is("redis", "PING rejected: authentication or protected mode is on", { authRequired: true });
  else if (/^VERSION [\d.]+/.test(raw)) is("memcached", "version command answered without credentials", { unauthenticated: true });
  else if (/^RFB \d{3}\.\d{3}/.test(raw)) is("vnc", "RFB protocol greeting");
  else if (/^@RSYNCD:/.test(raw)) is("rsync", "rsync daemon greeting");
  else if (port === 5432 && /^[SN]$/.test(raw)) is("postgresql", `SSLRequest answered with "${raw}"`);
  else if (port === 3389 && /^\x03\x00[\s\S]{3}\xd0/.test(raw)) is("rdp", "X.224 connection confirm");
  else if (/^[\s\S]{3}\x00\x0a[\d.]+[^\0]*\0/.test(raw)) {
    const v = /^[\s\S]{4}\x0a([^\0]+)/.exec(raw)?.[1] ?? "";
    is("mysql", `Protocol 10 greeting, version ${v}`, { product: /mariadb/i.test(v) ? "MariaDB" : "MySQL", version: /^[\d.]+/.exec(v)?.[0] });
  } else if (/^[\s\S]{4}\xff[\s\S]{2}.*(?:not allowed to connect|is blocked)/.test(raw)) is("mysql", "Server rejects this host", { authRequired: true });
  else if (/maxWireVersion|ismaster/.test(raw)) is("mongodb", "hello command answered");
  else if (port === 23 && raw.startsWith("\xff")) is("telnet", "Telnet option negotiation");
  else if (/^220[ -]/.test(raw)) is(/smtp|mail/i.test(raw) || [25, 26, 465, 587].includes(port) ? "smtp" : "ftp", "220 greeting");
  else if (/^\+OK/.test(raw)) is("pop3", "+OK greeting");
  else if (/^\* (?:OK|PREAUTH)/.test(raw)) is("imap", "IMAP greeting");

  for (const { re, product } of PRODUCT_BANNERS) {
    const m = re.exec(raw);
    if (m) {
      id.product = product;
      id.version = m[1];
      break;
    }
  }
  return id;
}

/** Vendor packages backport fixes without changing the upstream version. */
export function isDistroPackage(banner: string): boolean {
  return /ubuntu|debian|\+deb\d|raspbian|\.el\d|centos|red ?hat|fedora|suse|amazon|freebsd/i.test(banner);
}

// ---------------------------------------------------------------------------
// WAF / CDN
// ---------------------------------------------------------------------------
interface EdgeSig {
  name: string;
  vendor: string;
  headers?: [string, RegExp?][];
  cookies?: RegExp;
  server?: RegExp;
}
// Only vendor-specific markers. Generic proxy headers (Via, X-Served-By,
// "varnish") and load-balancer cookies (AWSELB) do not identify a WAF.
const EDGE_SIGS: EdgeSig[] = [
  { name: "Cloudflare", vendor: "Cloudflare", headers: [["cf-ray"]], cookies: /^(__cf_bm|cf_clearance)$/i, server: /^cloudflare/i },
  { name: "Vercel Edge", vendor: "Vercel", headers: [["x-vercel-id"]], server: /^vercel/i },
  { name: "Netlify Edge", vendor: "Netlify", headers: [["x-nf-request-id"]], server: /^netlify/i },
  { name: "AWS WAF", vendor: "Amazon", headers: [["x-amzn-waf-action"]], cookies: /^aws-waf-token$/i },
  { name: "Amazon CloudFront", vendor: "Amazon", headers: [["x-amz-cf-id"]], server: /^cloudfront/i },
  { name: "Akamai", vendor: "Akamai", headers: [["x-akamai-transformed"], ["akamai-grn"]], server: /^akamaighost/i },
  { name: "Sucuri", vendor: "Sucuri", headers: [["x-sucuri-id"]], cookies: /^sucuri_/i, server: /^sucuri/i },
  { name: "Imperva Incapsula", vendor: "Imperva", headers: [["x-iinfo"]], cookies: /^(incap_ses|visid_incap)/i },
  { name: "F5 BIG-IP", vendor: "F5", cookies: /^BIGipServer/i, server: /^big-?ip/i },
  { name: "Azure Front Door", vendor: "Microsoft", headers: [["x-azure-ref"]] },
  { name: "Fastly", vendor: "Fastly", headers: [["x-fastly-request-id"], ["x-served-by", /^cache-[a-z]+/i]] },
  { name: "Citrix Netscaler", vendor: "Citrix", headers: [["via", /^NS-CACHE/i]], cookies: /^(ns_af|citrix_ns_id|NSC_)/i },
  { name: "Wordfence", vendor: "Defiant", cookies: /^wfvt_/i },
];

export function detectEdge(headers: Record<string, string>, cookieNames: string[]): WafResult {
  let best: { sig: EdgeSig; evidence: string[] } | null = null;
  for (const sig of EDGE_SIGS) {
    const evidence: string[] = [];
    for (const [h, re] of sig.headers ?? [])
      if (headers[h] && (!re || re.test(headers[h]))) evidence.push(`${h}: ${headers[h].slice(0, 40)}`);
    for (const c of cookieNames) if (sig.cookies?.test(c)) evidence.push(`cookie: ${c}`);
    if (headers.server && sig.server?.test(headers.server)) evidence.push(`server: ${headers.server.slice(0, 40)}`);
    if (evidence.length > (best?.evidence.length ?? 0)) best = { sig, evidence };
  }
  if (!best) return { detected: false, confidence: 0, evidence: [] };
  return {
    detected: true,
    name: best.sig.name,
    vendor: best.sig.vendor,
    confidence: best.evidence.length > 1 ? 0.95 : 0.8,
    evidence: best.evidence.slice(0, 6),
  };
}

// ---------------------------------------------------------------------------
// Technology fingerprints — markup and headers, never prose in the page.
// ---------------------------------------------------------------------------
interface TechSig {
  name: string;
  header?: [string, RegExp];
  asset?: RegExp; // matched against src/href URLs only
  markup?: RegExp; // matched against raw HTML
  cookie?: RegExp;
  generator?: RegExp;
}
const TECH_SIGS: TechSig[] = [
  { name: "Next.js", header: ["x-powered-by", /next\.js/i], asset: /\/_next\//, markup: /id="__NEXT_DATA__"/ },
  { name: "Nuxt", asset: /\/_nuxt\//, markup: /window\.__NUXT__|id="__nuxt"/ },
  { name: "React", asset: /(?:^|\/)react(?:-dom)?(?:[@.-][\w.]+)*\.js|\/react(?:-dom)?@\d/i, markup: /data-reactroot|data-reactid/ },
  { name: "Vue.js", asset: /(?:^|\/)vue(?:[@.-][\w.]+)*\.js|\/vue@\d/i, markup: /\sdata-v-[0-9a-f]{8}/ },
  { name: "Angular", markup: /\sng-version="/ },
  { name: "jQuery", asset: /(?:^|\/)jquery(?:[.-][\w.]+)*\.js/i },
  { name: "Nginx", header: ["server", /^nginx/i] },
  { name: "Apache HTTP Server", header: ["server", /^apache(?:\/|\s|$)/i] },
  { name: "Microsoft IIS", header: ["server", /microsoft-iis/i] },
  { name: "Cloudflare", header: ["cf-ray", /./] },
  { name: "Vercel", header: ["x-vercel-id", /./] },
  { name: "Akamai", header: ["server", /akamai/i] },
  { name: "Amazon CloudFront", header: ["x-amz-cf-id", /./] },
  { name: "Fastly", header: ["x-served-by", /^cache-[a-z]+/i] },
  { name: "WordPress", asset: /\/wp-(?:content|includes)\//, cookie: /^wordpress_|^wp-settings/, generator: /^wordpress/i, header: ["link", /\/wp-json\//] },
  { name: "Drupal", header: ["x-generator", /drupal/i], asset: /\/sites\/(?:all|default)\/(?:files|themes|modules)\//, markup: /data-drupal-/, generator: /^drupal/i },
  { name: "Joomla", asset: /\/(?:media\/system\/js|components\/com_)/, generator: /^joomla/i },
  { name: "Shopify", header: ["x-shopid", /./], asset: /cdn\.shopify\.com/ },
  { name: "Ghost", header: ["x-ghost-cache-status", /./], generator: /^ghost/i },
  { name: "Express", header: ["x-powered-by", /^express/i] },
  { name: "PHP", header: ["x-powered-by", /^php/i], cookie: /^PHPSESSID$/ },
  { name: "ASP.NET", header: ["x-powered-by", /asp\.net/i], cookie: /^ASP\.NET_SessionId$/i },
  { name: "Django", markup: /name=["']csrfmiddlewaretoken["']/ },
  { name: "Ruby on Rails", header: ["x-powered-by", /phusion passenger|rails/i], markup: /<meta name="csrf-param" content="authenticity_token"/ },
  { name: "Laravel", cookie: /^laravel_session$/ },
  { name: "Google Analytics", asset: /google-analytics\.com|googletagmanager\.com/ },
  { name: "OpenResty", header: ["server", /^openresty/i] },
  { name: "Caddy", header: ["server", /^caddy/i] },
  { name: "LiteSpeed", header: ["server", /^litespeed/i] },
];

export function metaGenerator(body: string): string | undefined {
  const tag = /<meta\b[^>]*\bname=["']generator["'][^>]*>/i.exec(body)?.[0];
  return tag && /\bcontent=["']([^"']+)["']/i.exec(tag)?.[1];
}

/** Returns technology name → the exact marker that proved it. */
export function detectTechnologies(
  headers: Record<string, string>,
  body: string,
  cookieNames: string[],
): Record<string, string> {
  const assets = [...body.matchAll(/<(?:script|link|img)\b[^>]*?\b(?:src|href)=["']([^"']+)["']/gi)].map((m) => m[1]);
  const generator = metaGenerator(body);
  const found: Record<string, string> = {};
  for (const s of TECH_SIGS) {
    const hv = s.header && headers[s.header[0]];
    const asset = s.asset && assets.find((a) => s.asset!.test(a));
    const cookie = s.cookie && cookieNames.find((c) => s.cookie!.test(c));
    const markup = s.markup?.exec(body)?.[0].trim();
    if (hv && s.header![1].test(hv)) found[s.name] = `${s.header![0]}: ${hv.slice(0, 60)}`;
    else if (generator && s.generator?.test(generator)) found[s.name] = `generator: ${generator.slice(0, 60)}`;
    else if (asset) found[s.name] = `asset: ${asset.slice(0, 80)}`;
    else if (cookie) found[s.name] = `cookie: ${cookie}`;
    else if (markup) found[s.name] = `markup: ${markup.slice(0, 60)}`;
  }
  return found;
}

// ---------------------------------------------------------------------------
// HTTP hygiene
// ---------------------------------------------------------------------------
export function parseCookies(setCookie: string[]): CookieInfo[] {
  return setCookie.filter(Boolean).map((c) => {
    const [main, ...rest] = c.split(";");
    const attrs = new Map(rest.map((a) => {
      const [k, ...v] = a.split("=");
      return [k.trim().toLowerCase(), v.join("=").trim().toLowerCase()] as const;
    }));
    const sameSite = attrs.get("samesite") ?? "";
    return {
      name: main.split("=")[0]?.trim() || "cookie",
      httpOnly: attrs.has("httponly"),
      secure: attrs.has("secure"),
      sameSite: /^(strict|lax|none)$/.test(sameSite) ? sameSite : "unset",
      domain: attrs.get("domain") || undefined,
    };
  });
}

/** Cookies whose theft matters. CSRF cookies must be readable by scripts. */
export function isSessionCookie(name: string): boolean {
  return /sess|(^|[._-])sid$|auth|jwt|token|remember/i.test(name) && !/csrf|xsrf/i.test(name);
}

export function cookieIssues(cookies: CookieInfo[], https: boolean): { name: string; missing: string[] }[] {
  return cookies
    .filter((c) => isSessionCookie(c.name))
    .map((c) => ({ name: c.name, missing: [https && !c.secure && "Secure", !c.httpOnly && "HttpOnly"].filter((x): x is string => !!x) }))
    .filter((c) => c.missing.length);
}

/** Script-execution weaknesses only; style-src 'unsafe-inline' is not XSS. */
export function cspWeaknesses(csp: string): string[] {
  const dirs = new Map(csp.split(";").map((d) => {
    const [name, ...v] = d.trim().split(/\s+/);
    return [name.toLowerCase(), v.map((s) => s.toLowerCase())] as const;
  }));
  const name = dirs.has("script-src") ? "script-src" : "default-src";
  const src = dirs.get(name);
  if (!src) return ["no script-src or default-src directive"];
  const out: string[] = [];
  // Browsers ignore 'unsafe-inline' and hosts when a nonce/hash is present.
  const strict = src.some((s) => /^'(nonce-|sha(256|384|512)-)/.test(s));
  if (src.includes("'unsafe-inline'") && !strict) out.push(`${name} 'unsafe-inline'`);
  if (src.includes("'unsafe-eval'")) out.push(`${name} 'unsafe-eval'`);
  if (src.includes("*") && !strict) out.push(`${name} *`);
  return out;
}

/** Exact default pages, so a shop called "Parisiis" is not flagged. */
export function isDefaultPage(title: string): boolean {
  return /^(?:apache2 (?:ubuntu|debian) default page.*|welcome to nginx!?|iis windows(?: server)?|iis\d*|test page for .*|it works!?|default web site page)$/i.test(title.trim());
}

/** Quote for a POSIX shell so reproduce commands are safe to paste. */
export function shellQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}
