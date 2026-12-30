const BLOCKED_TLDS = new Set([
  "localhost",
  "local",
  "internal",
  "lan",
  "home",
  "corp",
  "intranet",
  "arpa",
  "invalid",
  "test",
]);

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export interface TakeoverSignature {
  provider: string;
  suffixes: readonly string[];
  bodyHints: readonly string[];
}

export const TAKEOVER_PROVIDERS: readonly TakeoverSignature[] = [
  {
    provider: "GitHub Pages",
    suffixes: [".github.io"],
    bodyHints: ["there isn't a github pages site here"],
  },
  {
    provider: "Heroku",
    suffixes: [".herokuapp.com", ".herokudns.com"],
    bodyHints: ["no such app", "herokucdn.com/error-pages/no-such-app"],
  },
  {
    provider: "AWS S3",
    suffixes: [".s3.amazonaws.com", ".s3-website"],
    bodyHints: ["nosuchbucket", "the specified bucket does not exist"],
  },
  {
    provider: "Azure",
    suffixes: [".azurewebsites.net", ".cloudapp.net", ".azureedge.net", ".blob.core.windows.net"],
    bodyHints: ["404 web site not found", "the resource you are looking for has been removed"],
  },
  {
    provider: "Netlify",
    suffixes: [".netlify.app", ".netlify.com"],
    bodyHints: ["not found - request id"],
  },
  {
    provider: "Vercel",
    suffixes: [".vercel.app", ".now.sh"],
    bodyHints: ["the deployment could not be found on vercel"],
  },
  {
    provider: "Shopify",
    suffixes: [".myshopify.com"],
    bodyHints: ["sorry, this shop is currently unavailable"],
  },
  {
    provider: "Fastly",
    suffixes: [".fastly.net"],
    bodyHints: ["fastly error: unknown domain"],
  },
  {
    provider: "Fly.io",
    suffixes: [".fly.dev"],
    bodyHints: ["404 not found"],
  },
];

export type DomainValidationResult = { ok: true; domain: string } | { ok: false; error: string };

/**
 * Normalizes user input (accepts bare domains or full URLs like https://tegarwk.dev/path)
 * and enforces strict public hostname rules to prevent SSRF.
 */
export function normalizeDomain(raw: string): DomainValidationResult {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return { ok: false, error: "Enter a domain name like tegarwk.dev." };

  let host = trimmed;
  if (host.includes("://")) {
    try {
      host = new URL(host).hostname.toLowerCase();
    } catch {
      return { ok: false, error: "Could not parse that URL. Enter a domain like tegarwk.dev." };
    }
  } else {
    // Strip path, query, fragment, or port if pasted without scheme
    host = host.split(/[/?#]/)[0] ?? "";
    host = host.replace(/:\d+$/, "");
  }

  host = host.replace(/\.+$/, "");

  if (!host || host.length > 253) {
    return { ok: false, error: "Domain name must be between 1 and 253 characters." };
  }

  if (IPV4_RE.test(host) || host.includes(":")) {
    return { ok: false, error: "Enter a domain name, not a raw IP address." };
  }

  const labels = host.split(".");
  if (labels.length < 2) {
    return { ok: false, error: "Enter a full domain name with a TLD (for example, tegarwk.dev)." };
  }

  const tld = labels[labels.length - 1] ?? "";
  if (BLOCKED_TLDS.has(tld) || /^\d+$/.test(tld)) {
    return { ok: false, error: "Private, local, or reserved domains cannot be checked." };
  }

  for (const label of labels) {
    if (!LABEL_RE.test(label)) {
      return { ok: false, error: "Domain contains invalid characters." };
    }
  }

  return { ok: true, domain: host };
}

/**
 * Checks whether an IPv4 or IPv6 address belongs to private, loopback, link-local,
 * carrier-grade NAT, or reserved ranges that a public Worker must never probe.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase();
  const ipv4 = clean.match(IPV4_RE);
  if (ipv4) {
    const a = Number(ipv4[1]);
    const b = Number(ipv4[2]);
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a === 127) return true; // Loopback
    if (a === 169 && b === 254) return true; // Link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmark
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }

  // IPv6 private/reserved checks
  if (clean === "::" || clean === "::1") return true;
  if (clean.startsWith("fc") || clean.startsWith("fd")) return true; // ULA fc00::/7
  if (
    clean.startsWith("fe8") ||
    clean.startsWith("fe9") ||
    clean.startsWith("fea") ||
    clean.startsWith("feb")
  ) {
    return true; // Link-local fe80::/10
  }
  if (clean.startsWith("100::")) return true; // Discard prefix
  if (clean.startsWith("::ffff:")) {
    return isPrivateOrReservedIp(clean.slice("::ffff:".length));
  }
  return false;
}

export function matchTakeoverProvider(cnameTarget: string): TakeoverSignature | null {
  const clean = cnameTarget.trim().toLowerCase().replace(/\.+$/, "");
  for (const sig of TAKEOVER_PROVIDERS) {
    if (sig.suffixes.some((suffix) => clean.endsWith(suffix))) {
      return sig;
    }
  }
  return null;
}
