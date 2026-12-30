# netcheck

simple domain safety & connection inspector running on cloudflare workers with zero client-side javascript.

live at [https://net.tegarwk.dev/](https://net.tegarwk.dev/)

## what it checks

enter any domain (or hit `/api/check?domain=...`) to get 5 plain-english checks:

- **https & encryption**: live https probe, plain-http redirect check, and `Strict-Transport-Security` (hsts)
- **hijack & takeover risk**: detects dangling `CNAME` targets (`NXDOMAIN`) and unclaimed cloud host fingerprints (github pages, heroku, s3, azure, netlify, vercel, shopify, fastly, fly.io)
- **email spoofing protection**: inspects `SPF` (`v=spf1`) and `_dmarc` (`p=reject` / `quarantine` / `none`)
- **browser safety headers**: checks `X-Content-Type-Options`, clickjacking protection, `Referrer-Policy`, and `Content-Security-Policy`
- **dns & tampering protection**: queries cloudflare dns-over-https (`do=true`) for `DNSSEC` validation (`AD` flag), `CAA`, and raw records
- **your connection**: shows your ip, location, asn, edge pop, http protocol, and tls version from cloudflare's edge

## security design

- strict hostname validation rejecting raw ips, `localhost`, and private/reserved tlds
- resolves dns before probing http and blocks private, loopback, link-local (`169.254.0.0/16`), and cgnat (`100.64.0.0/10`) ips against ssrf
- bounded `4 KB` body peek only when a `CNAME` matches a takeover provider; `redirect: "manual"` with strict timeouts
- cloudflare native rate limiting (`20 checks / 60s` per `CF-Connecting-IP`)
- zero client-side javascript (`Content-Security-Policy: default-src 'none'`)

## local setup & checks

```bash
bun install
bun run cf:types
bun run typecheck
bun run lint
bun run test
bun run deploy:dry
```

run locally:

```bash
bun run dev
```

## api

- `GET /api/check?domain=tegarwk.dev` — structured json report
- `GET /api/me` — your current connection metadata from cloudflare edge
- `GET /api/health` — worker health status

---

made with ◉‿◉
