import { describe, expect, it } from "vitest";
import { type AppEnv, createApp } from "../src/app";
import { evaluateChecks, type HttpProbeResult } from "../src/lib/checker";
import type { DnsSnapshot } from "../src/lib/doh";
import { isPrivateOrReservedIp, matchTakeoverProvider, normalizeDomain } from "../src/lib/domain";

function makeEnv(allowed = true): AppEnv {
  return {
    PUBLIC_HOST: "net.tegarwk.dev",
    CHECK_LIMITER: {
      limit: async () => ({ success: allowed }),
    },
  } as unknown as AppEnv;
}

describe("domain validation and SSRF protection", () => {
  it("normalizes full URLs and strips trailing dots/paths", () => {
    expect(normalizeDomain("https://TEGARWK.DEV/projects?a=1")).toEqual({
      ok: true,
      domain: "tegarwk.dev",
    });
    expect(normalizeDomain("sub.example.com.")).toEqual({
      ok: true,
      domain: "sub.example.com",
    });
  });

  it("rejects raw IPs, localhost, and private TLDs", () => {
    expect(normalizeDomain("127.0.0.1").ok).toBe(false);
    expect(normalizeDomain("localhost").ok).toBe(false);
    expect(normalizeDomain("router.local").ok).toBe(false);
    expect(normalizeDomain("metadata.internal").ok).toBe(false);
    expect(normalizeDomain("[::1]").ok).toBe(false);
  });

  it("detects private, loopback, link-local, and CGNAT IPs", () => {
    expect(isPrivateOrReservedIp("127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("10.0.0.4")).toBe(true);
    expect(isPrivateOrReservedIp("169.254.169.254")).toBe(true);
    expect(isPrivateOrReservedIp("172.16.5.1")).toBe(true);
    expect(isPrivateOrReservedIp("192.168.1.1")).toBe(true);
    expect(isPrivateOrReservedIp("100.64.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("::1")).toBe(true);
    expect(isPrivateOrReservedIp("fe80::1")).toBe(true);
    expect(isPrivateOrReservedIp("1.1.1.1")).toBe(false);
    expect(isPrivateOrReservedIp("2606:4700:4700::1111")).toBe(false);
  });

  it("matches known cloud subdomain takeover providers", () => {
    expect(matchTakeoverProvider("old-site.github.io")?.provider).toBe("GitHub Pages");
    expect(matchTakeoverProvider("app.azurewebsites.net")?.provider).toBe("Azure");
    expect(matchTakeoverProvider("example.com")).toBeNull();
  });
});

describe("plain-English security checks", () => {
  it("scores a hardened domain 5 of 5 good", () => {
    const dns: DnsSnapshot = {
      status: 0,
      dnssecValidated: true,
      a: ["104.21.1.1"],
      aaaa: ["2606:4700::1"],
      cname: [],
      mx: [],
      ns: ["ns1.cloudflare.com", "ns2.cloudflare.com"],
      txt: ["v=spf1 -all"],
      caa: ['0 issue "letsencrypt.org"'],
      dmarcTxt: ["v=DMARC1; p=reject;"],
      cnameTargetStatus: null,
    };
    const http: HttpProbeResult = {
      httpsOk: true,
      httpsStatus: 200,
      httpRedirectsToHttps: true,
      httpStatus: 301,
      headers: {
        "strict-transport-security": "max-age=31536000",
        "content-security-policy": "default-src 'none'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
      },
      bodySnippet: "",
      error: null,
    };

    const checks = evaluateChecks("tegarwk.dev", dns, http, true);
    expect(checks).toHaveLength(5);
    expect(checks.every((c) => c.status === "good")).toBe(true);
  });

  it("flags a dangling GitHub Pages CNAME as a risk", () => {
    const dns: DnsSnapshot = {
      status: 0,
      dnssecValidated: false,
      a: [],
      aaaa: [],
      cname: ["abandoned-app.github.io"],
      mx: [],
      ns: [],
      txt: [],
      caa: [],
      dmarcTxt: [],
      cnameTargetStatus: 0,
    };
    const http: HttpProbeResult = {
      httpsOk: true,
      httpsStatus: 404,
      httpRedirectsToHttps: false,
      httpStatus: null,
      headers: {},
      bodySnippet: "404 there isn't a github pages site here",
      error: null,
    };

    const checks = evaluateChecks("old.example.com", dns, http, true);
    const takeover = checks.find((c) => c.id === "takeover");
    expect(takeover?.status).toBe("risk");
    expect(takeover?.summary).toContain("GitHub Pages");
  });
});

describe("Hono Worker routes", () => {
  const mockFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
      const u = new URL(url);
      const type = u.searchParams.get("type");
      if (type === "A") {
        return Response.json({
          Status: 0,
          AD: true,
          Answer: [{ name: "tegarwk.dev.", type: 1, TTL: 300, data: "104.21.1.1" }],
        });
      }
      if (type === "TXT" && u.searchParams.get("name")?.startsWith("_dmarc.")) {
        return Response.json({
          Status: 0,
          AD: true,
          Answer: [
            { name: "_dmarc.tegarwk.dev.", type: 16, TTL: 300, data: '"v=DMARC1; p=reject;"' },
          ],
        });
      }
      if (type === "TXT") {
        return Response.json({
          Status: 0,
          AD: true,
          Answer: [{ name: "tegarwk.dev.", type: 16, TTL: 300, data: '"v=spf1 -all"' }],
        });
      }
      return Response.json({ Status: 0, AD: true, Answer: [] });
    }
    if (url.startsWith("http://")) {
      return new Response(null, { status: 301, headers: { Location: "https://tegarwk.dev/" } });
    }
    return new Response(null, {
      status: 200,
      headers: {
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "content-security-policy": "default-src 'none'",
      },
    });
  };

  const app = createApp(mockFetch);

  it("renders zero-JS SSR homepage with strict CSP", async () => {
    const res = await app.request("/", {}, makeEnv());
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
    const html = await res.text();
    expect(html).not.toContain("<script");
    expect(html).toContain("Check if a domain is configured safely.");
  });

  it("returns structured JSON report on /api/check and enforces rate limiting", async () => {
    const ok = await app.request("/api/check?domain=tegarwk.dev", {}, makeEnv(true));
    expect(ok.status).toBe(200);
    const report = (await ok.json()) as { domain: string; goodCount: number; totalChecks: number };
    expect(report.domain).toBe("tegarwk.dev");
    expect(report.goodCount).toBe(5);
    expect(report.totalChecks).toBe(5);

    const bad = await app.request("/api/check?domain=127.0.0.1", {}, makeEnv(true));
    expect(bad.status).toBe(400);

    const limited = await app.request("/api/check?domain=tegarwk.dev", {}, makeEnv(false));
    expect(limited.status).toBe(429);
  });
});
