import { collectDnsSnapshot, type DnsSnapshot } from "./doh";
import { isPrivateOrReservedIp, matchTakeoverProvider } from "./domain";

export type CheckStatus = "good" | "warn" | "risk";

export interface CheckItem {
  id: "https" | "takeover" | "email" | "headers" | "dns";
  title: string;
  status: CheckStatus;
  summary: string;
  details: string[];
}

export interface HttpProbeResult {
  httpsOk: boolean;
  httpsStatus: number | null;
  httpRedirectsToHttps: boolean;
  httpStatus: number | null;
  headers: Record<string, string>;
  bodySnippet: string;
  error: string | null;
}

export interface DomainReport {
  domain: string;
  checkedAt: string;
  durationMs: number;
  goodCount: number;
  totalChecks: number;
  overallStatus: CheckStatus;
  overallSummary: string;
  checks: CheckItem[];
  dns: DnsSnapshot;
  http: {
    httpsStatus: number | null;
    httpStatus: number | null;
    httpRedirectsToHttps: boolean;
    headers: Record<string, string>;
  };
}

const INSPECTED_HEADERS = [
  "strict-transport-security",
  "content-security-policy",
  "x-content-type-options",
  "x-frame-options",
  "referrer-policy",
  "permissions-policy",
  "server",
] as const;

async function readBoundedSnippet(res: Response, maxBytes = 4096): Promise<string> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const take = value.subarray(0, maxBytes - total);
      chunks.push(take);
      total += take.length;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.length;
  }
  return new TextDecoder().decode(combined).toLowerCase();
}

async function probeHttp(
  domain: string,
  needsBodyPeek: boolean,
  fetchFn: typeof fetch = fetch,
): Promise<HttpProbeResult> {
  const headers: Record<string, string> = {};
  let httpsOk = false;
  let httpsStatus: number | null = null;
  let bodySnippet = "";
  let error: string | null = null;

  try {
    const res = await fetchFn(`https://${domain}/`, {
      method: needsBodyPeek ? "GET" : "HEAD",
      redirect: "manual",
      headers: { "User-Agent": "NetCheck/1.0 (+https://net.tegarwk.dev)" },
      signal: AbortSignal.timeout(4500),
    });
    httpsStatus = res.status;
    httpsOk = res.status >= 200 && res.status < 500;
    for (const key of INSPECTED_HEADERS) {
      const val = res.headers.get(key);
      if (val) headers[key] = val;
    }
    if (needsBodyPeek) {
      bodySnippet = await readBoundedSnippet(res, 4096);
    } else if (res.body) {
      await res.body.cancel().catch(() => {});
    }
  } catch (err) {
    error = err instanceof Error ? err.message : "Could not connect over HTTPS";
  }

  let httpStatus: number | null = null;
  let httpRedirectsToHttps = false;
  try {
    const httpRes = await fetchFn(`http://${domain}/`, {
      method: "HEAD",
      redirect: "manual",
      headers: { "User-Agent": "NetCheck/1.0 (+https://net.tegarwk.dev)" },
      signal: AbortSignal.timeout(3500),
    });
    httpStatus = httpRes.status;
    const loc = httpRes.headers.get("location") ?? "";
    if (httpRes.status >= 300 && httpRes.status < 400 && loc.toLowerCase().startsWith("https://")) {
      httpRedirectsToHttps = true;
    }
    if (httpRes.body) await httpRes.body.cancel().catch(() => {});
  } catch {
    // Port 80 closed or unreachable is not a redirect failure if HTTPS works
  }

  return {
    httpsOk,
    httpsStatus,
    httpRedirectsToHttps,
    httpStatus,
    headers,
    bodySnippet,
    error,
  };
}

export function evaluateChecks(
  domain: string,
  dns: DnsSnapshot,
  http: HttpProbeResult,
  hasWebRecord: boolean,
): CheckItem[] {
  const checks: CheckItem[] = [];

  // 1. HTTPS & Redirects
  const hasHsts = Boolean(http.headers["strict-transport-security"]);
  if (!hasWebRecord) {
    checks.push({
      id: "https",
      title: "HTTPS & Encryption",
      status: "warn",
      summary: "This domain has no web address (A, AAAA, or CNAME) pointing to a server.",
      details: ["Nothing is hosted here right now, so HTTPS could not be tested."],
    });
  } else if (!http.httpsOk) {
    checks.push({
      id: "https",
      title: "HTTPS & Encryption",
      status: "risk",
      summary: "Could not reach a working HTTPS website on this domain.",
      details: [http.error ?? "HTTPS connection timed out or returned a server error."],
    });
  } else if (http.httpRedirectsToHttps && hasHsts) {
    checks.push({
      id: "https",
      title: "HTTPS & Encryption",
      status: "good",
      summary:
        "Traffic is encrypted, HTTP redirects to HTTPS, and HSTS keeps browsers locked to HTTPS.",
      details: [
        `HTTPS responded with HTTP ${http.httpsStatus}.`,
        `HTTP redirected cleanly (HTTP ${http.httpStatus}) to HTTPS.`,
        `HSTS header: ${http.headers["strict-transport-security"]}`,
      ],
    });
  } else if (http.httpRedirectsToHttps || hasHsts) {
    checks.push({
      id: "https",
      title: "HTTPS & Encryption",
      status: "good",
      summary: http.httpRedirectsToHttps
        ? "HTTPS works and plain HTTP automatically redirects to HTTPS."
        : "HTTPS works and HSTS tells browsers to stay on HTTPS.",
      details: [
        `HTTPS responded with HTTP ${http.httpsStatus}.`,
        hasHsts
          ? "HSTS is enabled."
          : "Tip: turning on HSTS stops downgrade attacks on repeat visits.",
      ],
    });
  } else {
    checks.push({
      id: "https",
      title: "HTTPS & Encryption",
      status: "warn",
      summary: "HTTPS works, but plain HTTP does not redirect to HTTPS and HSTS is off.",
      details: [
        `HTTPS responded with HTTP ${http.httpsStatus}.`,
        http.httpStatus
          ? `Plain HTTP returned ${http.httpStatus} without redirecting to HTTPS.`
          : "Plain HTTP did not redirect to HTTPS.",
      ],
    });
  }

  // 2. Subdomain Takeover / Hijack Check
  const firstCname = dns.cname[0];
  const matchedProvider = firstCname ? matchTakeoverProvider(firstCname) : null;
  const bodyHit = matchedProvider
    ? matchedProvider.bodyHints.find((hint) => http.bodySnippet.includes(hint))
    : undefined;

  if (firstCname && dns.cnameTargetStatus === 3) {
    checks.push({
      id: "takeover",
      title: "Hijack & Takeover Risk",
      status: "risk",
      summary: `Dangling CNAME detected: ${domain} points to ${firstCname}, which no longer exists.`,
      details: [
        "Anyone who registers that abandoned target could serve their own pages on your domain.",
        `Fix: delete the stale CNAME record pointing to ${firstCname}.`,
      ],
    });
  } else if (matchedProvider && bodyHit) {
    checks.push({
      id: "takeover",
      title: "Hijack & Takeover Risk",
      status: "risk",
      summary: `Likely subdomain takeover risk: points to unclaimed ${matchedProvider.provider} (${firstCname}).`,
      details: [
        `Matched unclaimed service response ("${bodyHit}").`,
        "Fix: remove the DNS CNAME record or reclaim the app on that provider.",
      ],
    });
  } else if (matchedProvider && !http.httpsOk) {
    checks.push({
      id: "takeover",
      title: "Hijack & Takeover Risk",
      status: "warn",
      summary: `Points to ${matchedProvider.provider} (${firstCname}), which did not respond cleanly.`,
      details: [
        "Double-check that you still own the project on that host. If not, delete the CNAME.",
      ],
    });
  } else if (http.bodySnippet.includes("hao123")) {
    checks.push({
      id: "takeover",
      title: "Hijack & Takeover Risk",
      status: "risk",
      summary: "Suspicious ad-hijack script signature detected on the live HTTP response.",
      details: [
        "This often happens when an old DNS A record still points to a deallocated cloud server IP.",
      ],
    });
  } else {
    checks.push({
      id: "takeover",
      title: "Hijack & Takeover Risk",
      status: "good",
      summary: "No dangling CNAME pointers or unclaimed cloud services detected.",
      details: firstCname
        ? [`CNAME target ${firstCname} resolves normally.`]
        : ["No CNAME records pointing to external cloud hosts."],
    });
  }

  // 3. Email Spoofing Protection (SPF & DMARC)
  const spfRecord = dns.txt.find((t) => t.toLowerCase().startsWith("v=spf1"));
  const dmarcRecord = dns.dmarcTxt.find((t) => t.toLowerCase().startsWith("v=dmarc1"));
  const dmarcPolicyMatch = dmarcRecord?.match(/\bp=(none|quarantine|reject)\b/i);
  const dmarcPolicy = dmarcPolicyMatch?.[1]?.toLowerCase() ?? null;

  if (spfRecord && (dmarcPolicy === "reject" || dmarcPolicy === "quarantine")) {
    checks.push({
      id: "email",
      title: "Email Spoofing Protection",
      status: "good",
      summary: `Protected — SPF and DMARC (p=${dmarcPolicy}) tell mail providers to block fake emails from @${domain}.`,
      details: [`SPF: ${spfRecord}`, `DMARC: ${dmarcRecord}`],
    });
  } else if (spfRecord || dmarcRecord) {
    checks.push({
      id: "email",
      title: "Email Spoofing Protection",
      status: "warn",
      summary:
        dmarcPolicy === "none"
          ? "DMARC is set to monitor-only (p=none), so spoofed emails are not blocked yet."
          : "Partial setup — either SPF or DMARC is missing.",
      details: [
        spfRecord ? `SPF: ${spfRecord}` : "Missing SPF record (TXT v=spf1 ...).",
        dmarcRecord ? `DMARC: ${dmarcRecord}` : `Missing DMARC record on _dmarc.${domain}.`,
      ],
    });
  } else {
    const isSubdomain = domain.split(".").length > 2 && dns.mx.length === 0;
    checks.push({
      id: "email",
      title: "Email Spoofing Protection",
      status: isSubdomain ? "good" : "warn",
      summary: isSubdomain
        ? "Subdomain does not receive mail; email protection is typically handled on the root domain."
        : "No SPF or DMARC records found — scammers could more easily spoof emails from this domain.",
      details: isSubdomain
        ? ["No MX records found on this subdomain."]
        : [
            'Tip: if this domain does not send email, add TXT "v=spf1 -all" and DMARC "v=DMARC1; p=reject;".',
          ],
    });
  }

  // 4. Browser Safety Headers
  const hasNosniff =
    http.headers["x-content-type-options"]?.toLowerCase().includes("nosniff") ?? false;
  const hasCsp = Boolean(http.headers["content-security-policy"]);
  const hasFrameGuard =
    Boolean(http.headers["x-frame-options"]) ||
    (http.headers["content-security-policy"]?.toLowerCase().includes("frame-ancestors") ?? false);
  const hasReferrer = Boolean(http.headers["referrer-policy"]);

  const headerChecks = [
    { ok: hasNosniff, label: "X-Content-Type-Options (prevents MIME sniffing)" },
    { ok: hasFrameGuard, label: "Clickjacking protection (X-Frame-Options or frame-ancestors)" },
    { ok: hasReferrer, label: "Referrer-Policy (controls link tracking leaks)" },
    { ok: hasCsp, label: "Content-Security-Policy (restricts injected scripts)" },
  ];
  const presentCount = headerChecks.filter((h) => h.ok).length;

  if (!http.httpsOk) {
    checks.push({
      id: "headers",
      title: "Browser Safety Headers",
      status: "warn",
      summary: "Skipped — HTTPS response was not reachable to inspect headers.",
      details: [],
    });
  } else if (presentCount >= 3) {
    checks.push({
      id: "headers",
      title: "Browser Safety Headers",
      status: "good",
      summary: `${presentCount} of 4 core browser safety headers are active.`,
      details: headerChecks.map((h) => `${h.ok ? "Set" : "Missing"}: ${h.label}`),
    });
  } else if (presentCount >= 1) {
    checks.push({
      id: "headers",
      title: "Browser Safety Headers",
      status: "warn",
      summary: `Only ${presentCount} of 4 browser safety headers are set.`,
      details: headerChecks.map((h) => `${h.ok ? "Set" : "Missing"}: ${h.label}`),
    });
  } else {
    checks.push({
      id: "headers",
      title: "Browser Safety Headers",
      status: "warn",
      summary: "None of the 4 standard browser safety headers were found on the homepage.",
      details: headerChecks.map((h) => `Missing: ${h.label}`),
    });
  }

  // 5. DNS & Tampering Protection (DNSSEC)
  const recordCounts = [
    dns.a.length ? `${dns.a.length} A` : null,
    dns.aaaa.length ? `${dns.aaaa.length} AAAA` : null,
    dns.cname.length ? `${dns.cname.length} CNAME` : null,
    dns.ns.length ? `${dns.ns.length} NS` : null,
    dns.mx.length ? `${dns.mx.length} MX` : null,
    dns.txt.length ? `${dns.txt.length} TXT` : null,
  ].filter(Boolean);

  if (dns.status === 3 && recordCounts.length === 0) {
    checks.push({
      id: "dns",
      title: "DNS & Tampering Protection",
      status: "warn",
      summary: "Domain does not currently resolve in public DNS (NXDOMAIN).",
      details: ["Check the spelling, or confirm DNS records have been added."],
    });
  } else if (dns.dnssecValidated) {
    checks.push({
      id: "dns",
      title: "DNS & Tampering Protection",
      status: "good",
      summary: "DNSSEC is active — DNS lookups are cryptographically signed against tampering.",
      details: [
        recordCounts.length > 0 ? `Records found: ${recordCounts.join(", ")}.` : "DNS resolved.",
        dns.caa.length > 0
          ? `CAA restricts SSL issuers (${dns.caa.length} rule${dns.caa.length > 1 ? "s" : ""}).`
          : "No CAA record (optional — restricts which certificate authorities can issue SSL).",
      ],
    });
  } else {
    checks.push({
      id: "dns",
      title: "DNS & Tampering Protection",
      status: "warn",
      summary: "DNS resolves cleanly, but DNSSEC signing is not enabled.",
      details: [
        recordCounts.length > 0 ? `Records found: ${recordCounts.join(", ")}.` : "DNS resolved.",
        "Tip: enabling DNSSEC at your DNS provider + registrar prevents silent DNS spoofing.",
      ],
    });
  }

  return checks;
}

export async function inspectDomain(
  domain: string,
  fetchFn: typeof fetch = fetch,
): Promise<DomainReport> {
  const startedAt = Date.now();
  const dns = await collectDnsSnapshot(domain, fetchFn);

  const allIps = [...dns.a, ...dns.aaaa];
  const hasPrivateIp = allIps.some((ip) => isPrivateOrReservedIp(ip));
  const hasWebRecord = allIps.length > 0 || dns.cname.length > 0;

  let http: HttpProbeResult;
  if (!hasWebRecord) {
    http = {
      httpsOk: false,
      httpsStatus: null,
      httpRedirectsToHttps: false,
      httpStatus: null,
      headers: {},
      bodySnippet: "",
      error: "No web DNS record found",
    };
  } else if (hasPrivateIp) {
    http = {
      httpsOk: false,
      httpsStatus: null,
      httpRedirectsToHttps: false,
      httpStatus: null,
      headers: {},
      bodySnippet: "",
      error: "Blocked: domain resolves to a private or reserved IP range",
    };
  } else {
    const needsBodyPeek = Boolean(dns.cname[0] && matchTakeoverProvider(dns.cname[0]));
    http = await probeHttp(domain, needsBodyPeek, fetchFn);
  }

  const checks = evaluateChecks(domain, dns, http, hasWebRecord);
  const goodCount = checks.filter((c) => c.status === "good").length;
  const riskCount = checks.filter((c) => c.status === "risk").length;

  const overallStatus: CheckStatus =
    riskCount > 0 ? "risk" : goodCount === checks.length ? "good" : "warn";

  const overallSummary =
    riskCount > 0
      ? `${riskCount} important issue${riskCount > 1 ? "s" : ""} found — review the red item${riskCount > 1 ? "s" : ""} below.`
      : goodCount === checks.length
        ? "All 5 checks look solid."
        : `${goodCount} of ${checks.length} checks look good; a few things could be tightened.`;

  return {
    domain,
    checkedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    goodCount,
    totalChecks: checks.length,
    overallStatus,
    overallSummary,
    checks,
    dns,
    http: {
      httpsStatus: http.httpsStatus,
      httpStatus: http.httpStatus,
      httpRedirectsToHttps: http.httpRedirectsToHttps,
      headers: http.headers,
    },
  };
}
