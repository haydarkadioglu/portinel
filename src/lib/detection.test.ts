import assert from "node:assert/strict";
import { test } from "node:test";
import { findVulnerabilities } from "./cve-db";
import {
  bodySimilarity, certExpiryStatus, classifyCipher, cookieIssues, cspWeaknesses, detectEdge, detectTechnologies,
  findJsSecrets, identifyService, isDefaultPage, isDistroPackage, isGenericResponse, isSourceMap, matchSensitivePath,
  parseAxfr, parseCookies, parseDmarc, parseSpf, shellQuote, type ProbeResponse,
} from "./detection";

const res = (text: string, contentType = "text/plain", status = 200, finalUrl = "https://t.example/x"): ProbeResponse => ({ status, text, contentType, finalUrl, headers: {} });

test("sensitive paths need a content signature", () => {
  const spa = res('<!doctype html><meta content="a=b"><p>directions ref: [core]</p>', "text/html");
  for (const p of ["/.env", "/.git/HEAD", "/.git/config", "/.svn/entries", "/.aws/credentials", "/backup.sql", "/id_rsa", "/phpinfo.php", "/config.json"])
    assert.equal(matchSensitivePath(p, spa), null, p);
  assert.equal(matchSensitivePath("/.env", res("a = b is an equation\nand this is prose\nmore prose")), null);
  assert.equal(matchSensitivePath("/config.json", res('{"apiUrl":"/v1"}', "application/json")), null);
});

test("real leaks are still found, with secrets redacted", () => {
  const env = matchSensitivePath("/.env", res("# prod\nAPP_ENV=prod\nDB_PASSWORD=hunter2secret\n"));
  assert.equal(env?.severity, "critical");
  assert.doesNotMatch(JSON.stringify(env), /hunter2/);
  assert.equal(matchSensitivePath("/.env", res("NODE_ENV=production\n"))?.severity, "medium");
  assert.ok(matchSensitivePath("/.git/HEAD", res("ref: refs/heads/main\n")));
  assert.ok(matchSensitivePath("/.git/config", res("[core]\n\trepositoryformatversion = 0\n")));
  assert.ok(matchSensitivePath("/.svn/entries", res("12\n")));
  assert.ok(matchSensitivePath("/dump.sql", res("-- MySQL dump 10.13\nCREATE TABLE `u` (id int);")));
  const entry = "PK\u0003\u0004\x14\0\0\0\b\0" + "\0".repeat(16) + "\x06\0\0\0db.sql";
  const end = "PK\u0005\u0006" + "\0".repeat(6) + "\x01\0" + "\0".repeat(10);
  assert.match(matchSensitivePath("/backup.zip", res(`${entry}data${end}`, "application/zip"))!.evidence, /db\.sql, 1 file/);
  // Magic bytes followed by plain text are not an archive.
  const fake = matchSensitivePath("/backup.zip", res("PK\u0003\u0004 (fake backup file) nothing to see here, just text", "application/zip"))!;
  assert.deepEqual([fake.severity, fake.confidence], ["low", "tentative"]);
  assert.doesNotMatch(fake.evidence, /nothing to see/);
  assert.ok(matchSensitivePath("/phpinfo.php", res("<title>phpinfo()</title><h1>PHP Version 8.1.2</h1>", "text/html")));
});

test("soft 404, redirects and blanket 403 are generic", () => {
  const page = "<html><body>Welcome to our shop where everything is lovely</body></html>";
  const u = "https://t.example/admin";
  assert.ok(isGenericResponse(res(page, "text/html", 200, u), u, [res(page, "text/html")]));
  assert.ok(isGenericResponse(res("login", "text/html", 200, "https://t.example/login"), u, []));
  assert.ok(isGenericResponse(res("no /admin", "text/html", 403, u), u, [res("blocked", "text/html", 403)]));
  assert.ok(!isGenericResponse(res("Admin sign in form", "text/html", 200, `${u}/`), u, [res("Not found", "text/html", 404)]));
  assert.ok(bodySimilarity("page nonce a8f3b2c9d1e4f5a6", "page nonce b7c1d9e8f2a3b4c5") === 1);
});

test("modern ciphers are not weak", () => {
  for (const c of ["ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-CHACHA20-POLY1305", "DHE-RSA-AES256-GCM-SHA384"])
    assert.equal(classifyCipher(c, "TLSv1.2", 128), null, c);
  assert.equal(classifyCipher("TLS_AES_128_CCM_SHA256", "TLSv1.3"), null);
  assert.equal(classifyCipher("DES-CBC3-SHA", "TLSv1.2")?.severity, "medium");
  assert.equal(classifyCipher("RC4-SHA", "TLSv1")?.severity, "medium");
  assert.equal(classifyCipher("ECDHE-RSA-AES128-SHA", "TLSv1.2")?.severity, "low");
  assert.equal(classifyCipher("AES256-GCM-SHA384", "TLSv1.2")?.severity, "low");
});

test("certificate expiry follows the certificate lifetime", () => {
  const now = Date.parse("2026-06-01");
  const d = (n: number) => new Date(now + n * 86400000).toUTCString();
  assert.equal(certExpiryStatus(d(-65), d(25), now), "ok"); // 90-day ACME, about to renew
  assert.equal(certExpiryStatus(d(-3), d(3), now), "ok"); // 6-day certificate
  assert.equal(certExpiryStatus(d(-80), d(10), now), "soon");
  assert.equal(certExpiryStatus(d(-88), d(2), now), "urgent");
  assert.equal(certExpiryStatus(d(-370), d(-5), now), "expired");
});

test("mail policy parsing", () => {
  assert.deepEqual([parseDmarc(["v=DMARC1; p=reject; sp=none"])?.policy, parseDmarc(["v=DMARC1; p=reject; sp=none"])?.subdomainPolicy], ["reject", "none"]);
  assert.equal(parseDmarc(["v=DMARC1; p=none"])?.policy, "none");
  assert.equal(parseDmarc(["google-site-verification=x"]), null);
  assert.equal(parseSpf(["v=spf1 include:x.example ~all"])?.passAll, false);
  assert.equal(parseSpf(["v=spf1 +all"])?.passAll, true);
  assert.equal(parseSpf(["v=spf1 all"])?.passAll, true);
});

test("AXFR needs SOA plus further records", () => {
  const name = (n: string) => Buffer.concat([...n.split(".").map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])), Buffer.from([0])]);
  const rr = (n: string, type: number) => Buffer.concat([name(n), Buffer.from([0, type, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4])]);
  const msg = (rcode: number, rrs: Buffer[], id = 7) => {
    const h = Buffer.alloc(12);
    h.writeUInt16BE(id, 0); h[2] = 0x84; h[3] = rcode; h.writeUInt16BE(rrs.length, 6);
    const m = Buffer.concat([h, ...rrs]);
    const l = Buffer.alloc(2); l.writeUInt16BE(m.length);
    return Buffer.concat([l, m]);
  };
  const soa = rr("z.example", 6);
  const good = parseAxfr(Buffer.concat([msg(0, [soa]), msg(0, [rr("db.z.example", 1), soa])]), 7);
  assert.deepEqual([good.transferred, good.names], [true, ["db.z.example"]]);
  assert.equal(parseAxfr(msg(0, [soa]), 7).transferred, false);
  assert.equal(parseAxfr(msg(0, [rr("a.example", 1), rr("a.example", 1)]), 7).transferred, false);
  assert.equal(parseAxfr(msg(5, []), 7).refused, true);
  assert.equal(parseAxfr(msg(0, [soa, rr("db.z.example", 1)], 9), 7).transferred, false);
});

test("services are identified by protocol, not port", () => {
  assert.equal(identifyService(6379, "").verified, false);
  assert.equal(identifyService(6379, "HTTP/1.1 400 Bad Request\r\n\r\n").service, "http");
  assert.equal(identifyService(6379, "+PONG\r\n").unauthenticated, true);
  assert.equal(identifyService(6379, "-NOAUTH Authentication required.\r\n").authRequired, true);
  assert.equal(identifyService(9200, 'HTTP/1.0 200 OK\r\n\r\n{"tagline":"You Know, for Search"}').unauthenticated, true);
  assert.equal(identifyService(5432, "N").service, "postgresql");
  const my = identifyService(3306, "J\0\0\0\x0a8.0.33\0abc");
  assert.deepEqual([my.service, my.product, my.version], ["mysql", "MySQL", "8.0.33"]);
  const ssh = identifyService(22, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n");
  assert.deepEqual([ssh.product, ssh.version], ["OpenSSH", "8.9p1"]);
});

test("CVE ranges follow the official records", () => {
  const has = (p: string, v: string, c: string) => findVulnerabilities(p, v).some((x) => x.cve === c);
  assert.ok(has("OpenSSH", "8.5p1", "CVE-2024-6387") && has("OpenSSH", "9.7p1", "CVE-2024-6387"));
  assert.ok(!has("OpenSSH", "9.8p1", "CVE-2024-6387") && !has("OpenSSH", "8.4p1", "CVE-2024-6387"));
  assert.ok(has("vsftpd", "2.3.4", "CVE-2011-2523") && !has("vsftpd", "2.0.8", "CVE-2011-2523") && !has("vsftpd", "3.0.3", "CVE-2011-2523"));
  assert.ok(has("Apache", "2.4.49", "CVE-2021-41773") && !has("Apache", "2.4.41", "CVE-2021-41773"));
  assert.ok(has("ProFTPD", "1.3.3b", "CVE-2010-4221") && !has("ProFTPD", "1.3.3c", "CVE-2010-4221") && !has("ProFTPD", "1.3.5", "CVE-2010-4221"));
  assert.deepEqual(findVulnerabilities("nginx", undefined), []);
  assert.ok(isDistroPackage("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10") && !isDistroPackage("SSH-2.0-OpenSSH_8.9p1"));
});

test("WAF needs vendor markers", () => {
  assert.equal(detectEdge({ via: "1.1 varnish", "x-served-by": "web-01", server: "nginx" }, ["AWSELB"]).detected, false);
  assert.equal(detectEdge({ "cf-ray": "abc" }, []).name, "Cloudflare");
  assert.equal(detectEdge({ "x-amz-cf-id": "abc" }, []).name, "Amazon CloudFront");
});

test("technology names in prose are ignored", () => {
  assert.deepEqual(detectTechnologies({}, "<p>We react to rails, ghost, angular, drupal, joomla, shopify and jquery news</p>", []), {});
  const t = detectTechnologies({ server: "nginx/1.25" }, '<script src="/_next/static/a.js"></script><script src="/js/jquery-3.7.1.min.js"></script><link href="/wp-content/a.css">', []);
  assert.deepEqual(Object.keys(t).sort(), ["Next.js", "Nginx", "WordPress", "jQuery"]);
});

test("JavaScript secrets", () => {
  assert.deepEqual(findJsSecrets('if(s.startsWith("-----BEGIN PRIVATE KEY-----"))parse()'), []);
  assert.deepEqual(findJsSecrets('"AKIAIOSFODNN7EXAMPLE"'), []);
  assert.equal(findJsSecrets('"AIzaSyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvW"')[0].severity, "info");
  assert.equal(findJsSecrets('"AKIAQ3EGRT7KPLMN2VWX"')[0].severity, "high");
  assert.ok(isSourceMap('{"version":3,"sources":["a.ts"],"mappings":"AAAA"}') && !isSourceMap("{}"));
});

test("cookies, CSP, titles and quoting", () => {
  const names = (c: string[]) => cookieIssues(parseCookies(c), true).map((x) => x.name);
  assert.deepEqual(names(["theme=dark", "csrftoken=x; Secure", "_ga=1"]), []);
  assert.deepEqual(names(["PHPSESSID=1; domain=secure.example"]), ["PHPSESSID"]);
  assert.deepEqual(names(["session=1; Secure; HttpOnly"]), []);
  assert.deepEqual(cspWeaknesses("script-src 'self'; style-src 'unsafe-inline'"), []);
  assert.deepEqual(cspWeaknesses("script-src 'nonce-a' 'unsafe-inline'"), []);
  assert.equal(cspWeaknesses("default-src * 'unsafe-inline'").length, 2);
  assert.ok(isDefaultPage("Welcome to nginx!") && !isDefaultPage("Parisiis Travel") && !isDefaultPage("Our test page builder"));
  assert.equal(shellQuote("a'b"), "'a'\\''b'");
});
