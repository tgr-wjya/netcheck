import { z } from "zod";

export type DnsRecordType = "A" | "AAAA" | "CNAME" | "MX" | "NS" | "TXT" | "CAA";

export interface DnsAnswer {
  name: string;
  type: number;
  ttl: number;
  data: string;
}

export interface DohQueryResult {
  status: number; // 0 = NOERROR, 2 = SERVFAIL, 3 = NXDOMAIN
  ad: boolean; // Authenticated Data (DNSSEC validated)
  answers: DnsAnswer[];
}

const dohSchema = z.object({
  Status: z.number(),
  AD: z.boolean().optional().default(false),
  Answer: z
    .array(
      z.object({
        name: z.string(),
        type: z.number(),
        TTL: z.number(),
        data: z.string(),
      }),
    )
    .optional()
    .default([]),
});

const TYPE_NUMBERS: Record<DnsRecordType, number> = {
  A: 1,
  NS: 2,
  CNAME: 5,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  CAA: 257,
};

export async function queryDoh(
  name: string,
  type: DnsRecordType,
  fetchFn: typeof fetch = fetch,
): Promise<DohQueryResult> {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}&do=true`;
  const res = await fetchFn(url, {
    headers: {
      Accept: "application/dns-json",
      "User-Agent": "NetCheck/1.0 (+https://net.tegarwk.dev)",
    },
    signal: AbortSignal.timeout(4500),
  });

  if (!res.ok) {
    throw new Error(`DNS query failed (HTTP ${res.status})`);
  }

  const parsed = dohSchema.safeParse(await res.json());
  if (!parsed.success) {
    return { status: 2, ad: false, answers: [] };
  }

  const expectedType = TYPE_NUMBERS[type];
  return {
    status: parsed.data.Status,
    ad: parsed.data.AD,
    answers: parsed.data.Answer.filter((a) => a.type === expectedType).map((a) => ({
      name: a.name.replace(/\.$/, ""),
      type: a.type,
      ttl: a.TTL,
      data: type === "TXT" ? a.data.replace(/^"|"$/g, "").replace(/"\s+"/g, "") : a.data,
    })),
  };
}

export interface DnsSnapshot {
  status: number;
  dnssecValidated: boolean;
  a: string[];
  aaaa: string[];
  cname: string[];
  mx: string[];
  ns: string[];
  txt: string[];
  caa: string[];
  dmarcTxt: string[];
  cnameTargetStatus: number | null;
}

export async function collectDnsSnapshot(
  domain: string,
  fetchFn: typeof fetch = fetch,
): Promise<DnsSnapshot> {
  const [aRes, aaaaRes, cnameRes, mxRes, nsRes, txtRes, caaRes, dmarcRes] = await Promise.all([
    queryDoh(domain, "A", fetchFn),
    queryDoh(domain, "AAAA", fetchFn),
    queryDoh(domain, "CNAME", fetchFn),
    queryDoh(domain, "MX", fetchFn),
    queryDoh(domain, "NS", fetchFn),
    queryDoh(domain, "TXT", fetchFn),
    queryDoh(domain, "CAA", fetchFn),
    queryDoh(`_dmarc.${domain}`, "TXT", fetchFn),
  ]);

  const cnameTargets = cnameRes.answers.map((r) => r.data.replace(/\.$/, ""));
  let cnameTargetStatus: number | null = null;
  if (cnameTargets[0]) {
    try {
      const targetCheck = await queryDoh(cnameTargets[0], "A", fetchFn);
      cnameTargetStatus = targetCheck.status;
    } catch {
      cnameTargetStatus = null;
    }
  }

  return {
    status: aRes.status,
    dnssecValidated: aRes.ad || aaaaRes.ad || nsRes.ad,
    a: aRes.answers.map((r) => r.data),
    aaaa: aaaaRes.answers.map((r) => r.data),
    cname: cnameTargets,
    mx: mxRes.answers.map((r) => r.data),
    ns: nsRes.answers.map((r) => r.data.replace(/\.$/, "")),
    txt: txtRes.answers.map((r) => r.data),
    caa: caaRes.answers.map((r) => r.data),
    dmarcTxt: dmarcRes.answers.map((r) => r.data),
    cnameTargetStatus,
  };
}
