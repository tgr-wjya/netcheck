import type { CheckItem, CheckStatus, DomainReport } from "./lib/checker";

export interface VisitorConnection {
  ip: string;
  city: string | null;
  country: string | null;
  asn: number | null;
  asOrganization: string | null;
  colo: string | null;
  tlsVersion: string | null;
  httpProtocol: string | null;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function statusBadge(status: CheckStatus): { label: string; symbol: string; cls: string } {
  if (status === "good") return { label: "Good", symbol: "✓", cls: "badge-good" };
  if (status === "risk") return { label: "Risk", symbol: "!", cls: "badge-risk" };
  return { label: "Watch out", symbol: "△", cls: "badge-warn" };
}

function renderCheck(item: CheckItem): string {
  const badge = statusBadge(item.status);
  const detailsHtml =
    item.details.length > 0
      ? `<ul class="check-details">${item.details.map((d) => `<li>${escapeHtml(d)}</li>`).join("")}</ul>`
      : "";

  return `
    <article class="check-row">
      <div class="check-head">
        <h3 class="check-title">${escapeHtml(item.title)}</h3>
        <span class="badge ${badge.cls}">
          <span aria-hidden="true">${badge.symbol}</span> ${badge.label}
        </span>
      </div>
      <p class="check-summary">${escapeHtml(item.summary)}</p>
      ${detailsHtml}
    </article>`;
}

function renderDnsRows(report: DomainReport): string {
  const rows: Array<[string, string]> = [];
  for (const ip of report.dns.a) rows.push(["A", ip]);
  for (const ip of report.dns.aaaa) rows.push(["AAAA", ip]);
  for (const c of report.dns.cname) rows.push(["CNAME", c]);
  for (const m of report.dns.mx) rows.push(["MX", m]);
  for (const n of report.dns.ns) rows.push(["NS", n]);
  for (const t of report.dns.txt) rows.push(["TXT", t]);
  for (const d of report.dns.dmarcTxt) rows.push(["TXT (_dmarc)", d]);
  for (const c of report.dns.caa) rows.push(["CAA", c]);

  if (rows.length === 0) {
    return `<p class="muted">No public DNS records returned.</p>`;
  }

  return `
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th scope="col">Type</th><th scope="col">Value</th></tr>
        </thead>
        <tbody>
          ${rows
            .map(
              ([type, val]) =>
                `<tr><td class="mono type-col">${escapeHtml(type)}</td><td class="mono">${escapeHtml(val)}</td></tr>`,
            )
            .join("")}
        </tbody>
      </table>
    </div>`;
}

function renderHeaderRows(report: DomainReport): string {
  const entries = Object.entries(report.http.headers);
  if (entries.length === 0) {
    return `<p class="muted">No HTTP security headers returned.</p>`;
  }

  return `
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th scope="col">Header</th><th scope="col">Value</th></tr>
        </thead>
        <tbody>
          ${entries
            .map(
              ([k, v]) =>
                `<tr><td class="mono type-col">${escapeHtml(k)}</td><td class="mono">${escapeHtml(v)}</td></tr>`,
            )
            .join("")}
        </tbody>
      </table>
    </div>`;
}

function renderReport(report: DomainReport): string {
  const badge = statusBadge(report.overallStatus);
  const apiUrl = `/api/check?domain=${encodeURIComponent(report.domain)}`;

  return `
    <section aria-labelledby="report-heading" class="report-block">
      <div class="verdict-banner verdict-${report.overallStatus}">
        <div>
          <h2 id="report-heading" class="verdict-domain mono">${escapeHtml(report.domain)}</h2>
          <p class="verdict-text">${escapeHtml(report.overallSummary)}</p>
        </div>
        <div class="verdict-meta">
          <span class="badge ${badge.cls}">
            <span aria-hidden="true">${badge.symbol}</span> ${report.goodCount} / ${report.totalChecks} good
          </span>
          <span class="mono muted small">${report.durationMs} ms</span>
        </div>
      </div>

      <div class="checks-list">
        ${report.checks.map(renderCheck).join("")}
      </div>

      <details class="raw-details">
        <summary>View raw DNS records &amp; HTTP headers</summary>
        <div class="raw-body">
          <h4>DNS records</h4>
          ${renderDnsRows(report)}
          <h4>HTTPS response headers ${report.http.httpsStatus ? `(HTTP ${report.http.httpsStatus})` : ""}</h4>
          ${renderHeaderRows(report)}
          <p class="raw-footer">
            <a href="${apiUrl}">Open JSON report</a>
            <span aria-hidden="true"> · </span>
            <span class="mono">curl "https://net.tegarwk.dev${apiUrl}"</span>
          </p>
        </div>
      </details>
    </section>`;
}

export function renderPage(opts: {
  inputDomain: string;
  report: DomainReport | null;
  error: string | null;
  visitor: VisitorConnection;
}): string {
  const title = opts.report
    ? `${opts.report.domain} — net.tegarwk.dev`
    : "net.tegarwk.dev — Simple domain safety check";

  const location =
    [opts.visitor.city, opts.visitor.country].filter(Boolean).join(", ") || "Unknown";
  const network = opts.visitor.asOrganization
    ? `${opts.visitor.asOrganization}${opts.visitor.asn ? ` (AS${opts.visitor.asn})` : ""}`
    : opts.visitor.asn
      ? `AS${opts.visitor.asn}`
      : "Unknown";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="dark" />
  <meta name="description" content="Check if a domain is configured safely: HTTPS, subdomain takeover risks, email spoofing protection, browser headers, and DNSSEC." />
  <title>${escapeHtml(title)}</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0e1116;
      --panel: #161b22;
      --panel-alt: #12171e;
      --border: #262e38;
      --border-strong: #374250;
      --ink: #e6edf3;
      --muted: #8b949e;
      --good: #3fb950;
      --good-bg: rgba(63, 185, 80, 0.12);
      --warn: #d29922;
      --warn-bg: rgba(210, 153, 34, 0.14);
      --risk: #f85149;
      --risk-bg: rgba(248, 81, 73, 0.14);
      --accent: #58a6ff;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      font-size: 15px;
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }

    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-variant-numeric: tabular-nums;
    }

    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    :where(a, button, input, summary):focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }

    .wrap {
      max-width: 760px;
      margin: 0 auto;
      padding: 28px 20px 56px;
    }

    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding-bottom: 18px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 28px;
    }

    .brand {
      font-weight: 600;
      font-size: 15px;
      color: var(--ink);
    }

    nav {
      display: flex;
      gap: 16px;
      font-size: 13px;
    }

    nav a { color: var(--muted); }
    nav a:hover { color: var(--ink); }

    h1 {
      margin: 0 0 8px;
      font-size: 26px;
      line-height: 1.25;
      letter-spacing: -0.02em;
    }

    .lead {
      margin: 0 0 20px;
      color: var(--muted);
      max-width: 60ch;
    }

    .search-form {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }

    .search-input {
      flex: 1 1 260px;
      min-height: 44px;
      padding: 10px 14px;
      border-radius: 6px;
      border: 1px solid var(--border-strong);
      background: var(--panel);
      color: var(--ink);
      font-size: 15px;
    }

    .search-btn {
      min-height: 44px;
      padding: 10px 18px;
      border-radius: 6px;
      border: 1px solid #388bfd;
      background: #1f6feb;
      color: #ffffff;
      font-weight: 500;
      font-size: 14px;
      cursor: pointer;
    }
    .search-btn:hover { background: #2c7bf0; }

    .examples {
      margin-top: 10px;
      font-size: 13px;
      color: var(--muted);
      display: flex;
      flex-wrap: wrap;
      gap: 6px 12px;
      align-items: center;
    }

    .alert-error {
      margin-top: 20px;
      padding: 12px 14px;
      border-radius: 6px;
      border: 1px solid rgba(248, 81, 73, 0.5);
      background: var(--risk-bg);
      color: #ffdcd7;
      font-size: 14px;
    }

    .report-block { margin-top: 28px; }

    .verdict-banner {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 12px;
      padding: 16px 18px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--panel);
    }

    .verdict-good { border-color: rgba(63, 185, 80, 0.45); }
    .verdict-warn { border-color: rgba(210, 153, 34, 0.45); }
    .verdict-risk { border-color: rgba(248, 81, 73, 0.55); }

    .verdict-domain {
      margin: 0;
      font-size: 18px;
      word-break: break-all;
    }

    .verdict-text {
      margin: 4px 0 0;
      color: var(--muted);
      font-size: 14px;
    }

    .verdict-meta {
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      gap: 4px;
    }

    .checks-list {
      margin-top: 14px;
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
      background: var(--panel);
    }

    .check-row {
      padding: 16px 18px;
      border-bottom: 1px solid var(--border);
    }
    .check-row:last-child { border-bottom: 0; }

    .check-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
    }

    .check-title {
      margin: 0;
      font-size: 15px;
      font-weight: 600;
    }

    .check-summary {
      margin: 6px 0 0;
      color: var(--ink);
      font-size: 14px;
    }

    .check-details {
      margin: 8px 0 0;
      padding-left: 18px;
      color: var(--muted);
      font-size: 13px;
    }

    .check-details li { margin-top: 3px; word-break: break-word; }

    .badge {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 9px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      white-space: nowrap;
    }
    .badge-good { color: #7ee787; background: var(--good-bg); border: 1px solid rgba(63, 185, 80, 0.35); }
    .badge-warn { color: #f2cc60; background: var(--warn-bg); border: 1px solid rgba(210, 153, 34, 0.4); }
    .badge-risk { color: #ffa198; background: var(--risk-bg); border: 1px solid rgba(248, 81, 73, 0.45); }

    .raw-details {
      margin-top: 14px;
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--panel-alt);
    }

    .raw-details summary {
      padding: 12px 16px;
      cursor: pointer;
      font-size: 14px;
      font-weight: 500;
      color: var(--ink);
    }

    .raw-body {
      padding: 0 16px 16px;
      border-top: 1px solid var(--border);
    }

    .raw-body h4 {
      margin: 14px 0 8px;
      font-size: 13px;
      color: var(--muted);
      font-weight: 600;
    }

    .table-wrap { overflow-x: auto; }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12.5px;
    }
    th, td {
      text-align: left;
      padding: 7px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
      word-break: break-word;
    }
    th { color: var(--muted); font-weight: 500; }
    .type-col { width: 150px; color: var(--muted); white-space: nowrap; }

    .raw-footer {
      margin: 14px 0 0;
      font-size: 12.5px;
      color: var(--muted);
      word-break: break-all;
    }

    .conn-box {
      margin-top: 32px;
      padding: 16px 18px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--panel-alt);
    }

    .conn-title {
      margin: 0 0 10px;
      font-size: 14px;
      font-weight: 600;
    }

    .conn-grid {
      margin: 0;
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 10px 16px;
    }

    .conn-grid dt { font-size: 12px; color: var(--muted); }
    .conn-grid dd { margin: 2px 0 0; font-size: 13px; color: var(--ink); word-break: break-word; }

    .muted { color: var(--muted); }
    .small { font-size: 12px; }

    footer {
      margin-top: 36px;
      padding-top: 16px;
      border-top: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
      font-size: 13px;
      color: var(--muted);
    }

    .sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      white-space: nowrap;
      border: 0;
    }

    @media (forced-colors: active) {
      .badge, .checks-list, .verdict-banner, .conn-box { border: 1px solid CanvasText; }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <a href="/" class="brand mono">net.tegarwk.dev</a>
      <nav aria-label="Primary">
        <a href="/api/me">Your IP JSON</a>
        <a href="https://github.com/tgr-wjya/netcheck">GitHub</a>
        <a href="https://tegarwk.dev/">tegarwk.dev</a>
      </nav>
    </header>

    <main>
      <h1>Check if a domain is configured safely.</h1>
      <p class="lead">
        Enter any website domain to check HTTPS, dangling subdomain hijacking risks, email spoofing protection, browser safety headers, and DNSSEC — explained in plain English.
      </p>

      <form method="get" action="/" class="search-form">
        <label for="domain-input" class="sr-only">Domain name</label>
        <input
          id="domain-input"
          name="domain"
          type="text"
          value="${escapeHtml(opts.inputDomain)}"
          placeholder="tegarwk.dev"
          autocomplete="off"
          autocapitalize="none"
          spellcheck="false"
          required
          class="search-input mono"
        />
        <button type="submit" class="search-btn">Check domain</button>
      </form>

      <div class="examples">
        <span>Try:</span>
        <a class="mono" href="/?domain=tegarwk.dev">tegarwk.dev</a>
        <a class="mono" href="/?domain=net.tegarwk.dev">net.tegarwk.dev</a>
        <a class="mono" href="/?domain=github.com">github.com</a>
        <a class="mono" href="/?domain=cloudflare.com">cloudflare.com</a>
      </div>

      ${opts.error ? `<div role="alert" class="alert-error">${escapeHtml(opts.error)}</div>` : ""}
      ${opts.report ? renderReport(opts.report) : ""}

      <section aria-labelledby="conn-heading" class="conn-box">
        <h2 id="conn-heading" class="conn-title">Your connection right now</h2>
        <dl class="conn-grid">
          <div>
            <dt>IP address</dt>
            <dd class="mono">${escapeHtml(opts.visitor.ip)}</dd>
          </div>
          <div>
            <dt>Location</dt>
            <dd>${escapeHtml(location)}</dd>
          </div>
          <div>
            <dt>Network</dt>
            <dd>${escapeHtml(network)}</dd>
          </div>
          <div>
            <dt>Edge &amp; protocol</dt>
            <dd class="mono">${escapeHtml(
              [opts.visitor.colo, opts.visitor.httpProtocol, opts.visitor.tlsVersion]
                .filter(Boolean)
                .join(" · ") || "Cloudflare Edge",
            )}</dd>
          </div>
        </dl>
      </section>
    </main>

    <footer>
      <span>Zero JavaScript · Cloudflare Workers + DNS-over-HTTPS</span>
      <span>made with ◉‿◉</span>
    </footer>
  </div>
</body>
</html>`;
}
