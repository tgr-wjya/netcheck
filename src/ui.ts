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

const FAVICON_DATA_URI =
  "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%230b5d69'/%3E%3Ccircle cx='16' cy='16' r='8.5' fill='none' stroke='%23e8f6f8' stroke-width='2'/%3E%3Cpath d='M16 4.5v5M16 22.5v5M4.5 16h5M22.5 16h5' stroke='%23e8f6f8' stroke-width='2' stroke-linecap='round'/%3E%3Ccircle cx='16' cy='16' r='2.5' fill='%233ad293'/%3E%3C/svg%3E";

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function statusMeta(status: CheckStatus): { label: string; cls: string; icon: string } {
  if (status === "good") {
    return {
      label: "Pass",
      cls: "state-good",
      icon: `<svg class="state-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true"><circle cx="8" cy="8" r="6.5" stroke="currentColor" stroke-width="1.5"/><path d="M5.2 8.2l1.9 1.9 3.7-4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
    };
  }
  if (status === "risk") {
    return {
      label: "Risk",
      cls: "state-risk",
      icon: `<svg class="state-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M5.4 2h5.2L14 5.4v5.2L10.6 14H5.4L2 10.6V5.4L5.4 2z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M8 5v3.6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/><circle cx="8" cy="11.2" r="0.9" fill="currentColor"/></svg>`,
    };
  }
  return {
    label: "Caution",
    cls: "state-warn",
    icon: `<svg class="state-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M8 2.2L14.2 13H1.8L8 2.2z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M8 6.2v3.1" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><circle cx="8" cy="11.2" r="0.85" fill="currentColor"/></svg>`,
  };
}

function renderDetailLine(detail: string): string {
  const prefixes: Array<{ prefix: string; tag: string; cls: string; monoValue?: boolean }> = [
    { prefix: "Set: ", tag: "Set", cls: "tag-good" },
    { prefix: "Missing: ", tag: "Missing", cls: "tag-warn" },
    { prefix: "Fix: ", tag: "Fix", cls: "tag-risk" },
    { prefix: "Tip: ", tag: "Tip", cls: "tag-info" },
    { prefix: "SPF: ", tag: "SPF", cls: "tag-mono", monoValue: true },
    { prefix: "DMARC: ", tag: "DMARC", cls: "tag-mono", monoValue: true },
    { prefix: "HSTS header: ", tag: "HSTS", cls: "tag-mono", monoValue: true },
  ];

  for (const rule of prefixes) {
    if (detail.startsWith(rule.prefix)) {
      const rest = detail.slice(rule.prefix.length);
      const valCls = rule.monoValue ? "detail-val mono" : "detail-val";
      return `<li class="detail-item"><span class="detail-tag ${rule.cls}">${rule.tag}</span><span class="${valCls}">${escapeHtml(rest)}</span></li>`;
    }
  }

  return `<li class="detail-item detail-plain">${escapeHtml(detail)}</li>`;
}

function renderCheck(item: CheckItem): string {
  const meta = statusMeta(item.status);
  const detailsHtml =
    item.details.length > 0
      ? `<ul class="check-details">${item.details.map(renderDetailLine).join("")}</ul>`
      : "";

  return `
    <article class="check-row ${meta.cls}">
      <div class="check-rail" aria-hidden="true"></div>
      <div class="check-body">
        <div class="check-head">
          <div class="check-title-group">
            ${meta.icon}
            <h3 class="check-title">${escapeHtml(item.title)}</h3>
          </div>
          <span class="status-pill ${meta.cls}">${meta.label}</span>
        </div>
        <p class="check-summary">${escapeHtml(item.summary)}</p>
        ${detailsHtml}
      </div>
    </article>`;
}

function collectDnsRows(report: DomainReport): Array<[string, string]> {
  const rows: Array<[string, string]> = [];
  for (const ip of report.dns.a) rows.push(["A", ip]);
  for (const ip of report.dns.aaaa) rows.push(["AAAA", ip]);
  for (const c of report.dns.cname) rows.push(["CNAME", c]);
  for (const m of report.dns.mx) rows.push(["MX", m]);
  for (const n of report.dns.ns) rows.push(["NS", n]);
  for (const t of report.dns.txt) rows.push(["TXT", t]);
  for (const d of report.dns.dmarcTxt) rows.push(["TXT (_dmarc)", d]);
  for (const c of report.dns.caa) rows.push(["CAA", c]);
  return rows;
}

function renderDnsTable(rows: Array<[string, string]>): string {
  if (rows.length === 0) {
    return `<p class="empty-note">No public DNS records returned.</p>`;
  }

  return `
    <div tabindex="0" role="region" aria-labelledby="dns-table-heading" class="table-wrap">
      <table class="data-table data-table-dns">
        <thead>
          <tr><th scope="col">Record</th><th scope="col">Value</th></tr>
        </thead>
        <tbody>
          ${rows
            .map(
              ([type, val]) =>
                `<tr><th scope="row" class="mono type-col">${escapeHtml(type)}</th><td class="mono val-col">${escapeHtml(val)}</td></tr>`,
            )
            .join("")}
        </tbody>
      </table>
    </div>`;
}

function renderHeaderTable(entries: Array<[string, string]>): string {
  if (entries.length === 0) {
    return `<p class="empty-note">No inspected HTTP security headers returned.</p>`;
  }

  return `
    <div tabindex="0" role="region" aria-labelledby="http-table-heading" class="table-wrap">
      <table class="data-table data-table-http">
        <thead>
          <tr><th scope="col">Header</th><th scope="col">Value</th></tr>
        </thead>
        <tbody>
          ${entries
            .map(
              ([k, v]) =>
                `<tr><th scope="row" class="mono type-col">${escapeHtml(k)}</th><td class="mono val-col">${escapeHtml(v)}</td></tr>`,
            )
            .join("")}
        </tbody>
      </table>
    </div>`;
}

function renderReport(report: DomainReport): string {
  const overall = statusMeta(report.overallStatus);
  const apiUrl = `/api/check?domain=${encodeURIComponent(report.domain)}`;
  const dnsRows = collectDnsRows(report);
  const headerEntries = Object.entries(report.http.headers);

  const segmentsHtml = report.checks
    .map((check) => {
      const m = statusMeta(check.status);
      return `<span class="meter-seg ${m.cls}" title="${escapeHtml(`${check.title}: ${m.label}`)}" aria-hidden="true"></span>`;
    })
    .join("");

  return `
    <section aria-labelledby="report-heading" class="report-block">
      <div class="verdict-card ${overall.cls}">
        <div class="verdict-main">
          <div class="verdict-title-row">
            ${overall.icon}
            <h2 id="report-heading" class="verdict-domain mono">${escapeHtml(report.domain)}</h2>
          </div>
          <p class="verdict-text">${escapeHtml(report.overallSummary)}</p>
        </div>

        <div class="verdict-meter">
          <div class="meter-bar" role="img" aria-label="${report.goodCount} of ${report.totalChecks} checks passed">
            ${segmentsHtml}
          </div>
          <div class="meter-stats">
            <span class="meter-score mono">${report.goodCount}/${report.totalChecks} passed</span>
            <span class="meter-time mono">${report.durationMs} ms</span>
          </div>
        </div>
      </div>

      <div class="checks-ledger">
        ${report.checks.map(renderCheck).join("")}
      </div>

      <details class="raw-details">
        <summary class="raw-summary">
          <span>Raw DNS records (${dnsRows.length}) and HTTPS headers (${headerEntries.length})</span>
        </summary>
        <div class="raw-body">
          <div class="raw-section">
            <h4 id="dns-table-heading" class="raw-heading">DNS records</h4>
            ${renderDnsTable(dnsRows)}
          </div>
          <div class="raw-section">
            <h4 id="http-table-heading" class="raw-heading">
              HTTPS response headers${report.http.httpsStatus ? ` <span class="mono status-chip">HTTP ${report.http.httpsStatus}</span>` : ""}
            </h4>
            ${renderHeaderTable(headerEntries)}
          </div>
          <div class="api-bar">
            <a href="${apiUrl}" class="api-link">Open JSON report</a>
            <code class="curl-chip mono">curl "https://net.tegarwk.dev${apiUrl}"</code>
          </div>
        </div>
      </details>
    </section>`;
}

function renderScopeMatrix(): string {
  const items = [
    {
      name: "HTTPS & Encryption",
      desc: "Verifies live TLS reachability, plain-HTTP upgrades, and HSTS preload policies.",
    },
    {
      name: "Hijack & Takeover Risk",
      desc: "Detects dangling CNAME targets and unclaimed cloud host responses.",
    },
    {
      name: "Email Spoofing Protection",
      desc: "Inspects SPF sender rules and _dmarc enforcement policies against impersonation.",
    },
    {
      name: "Browser Safety Headers",
      desc: "Checks Content-Security-Policy, clickjacking guards, MIME sniffing, and referrer rules.",
    },
    {
      name: "DNS & Tampering Protection",
      desc: "Queries DNS-over-HTTPS for DNSSEC cryptographic validation and CAA issuer locks.",
    },
    {
      name: "Edge Connection Readout",
      desc: "Displays your public IP, ASN network, Cloudflare PoP, HTTP protocol, and TLS version.",
    },
  ];

  return `
    <section aria-labelledby="scope-heading" class="scope-block">
      <div class="section-head">
        <h2 id="scope-heading" class="section-title">What gets inspected</h2>
        <span class="section-note">5 domain probes plus edge telemetry</span>
      </div>
      <dl class="scope-grid">
        ${items
          .map(
            (item) => `
          <div class="scope-item">
            <dt>${escapeHtml(item.name)}</dt>
            <dd>${escapeHtml(item.desc)}</dd>
          </div>`,
          )
          .join("")}
      </dl>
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
    : "net.tegarwk.dev — Domain safety & connection inspector";

  const location =
    [opts.visitor.city, opts.visitor.country].filter(Boolean).join(", ") || "Unknown";
  const network = opts.visitor.asOrganization
    ? `${opts.visitor.asOrganization}${opts.visitor.asn ? ` (AS${opts.visitor.asn})` : ""}`
    : opts.visitor.asn
      ? `AS${opts.visitor.asn}`
      : "Unknown";
  const edgeMeta =
    [opts.visitor.colo, opts.visitor.httpProtocol, opts.visitor.tlsVersion]
      .filter(Boolean)
      .join(" / ") || "Cloudflare Edge";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <meta name="description" content="Check if a domain is configured safely: HTTPS, subdomain takeover risks, email spoofing protection, browser headers, and DNSSEC." />
  <link rel="icon" type="image/svg+xml" href="${FAVICON_DATA_URI}" />
  <title>${escapeHtml(title)}</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: light-dark(#f3f6f5, #0c1216);
      --surface: light-dark(#ffffff, #121a20);
      --surface-subtle: light-dark(#f8faf9, #162027);
      --recess: light-dark(#e9f0ee, #090e12);
      --border: light-dark(#d1dedb, #23313a);
      --border-strong: light-dark(#9fb5b0, #364b58);

      --ink: light-dark(#101c1f, #e8f0f2);
      --ink-secondary: light-dark(#3b4f54, #b0c2c8);
      --ink-muted: light-dark(#52666b, #859ba3);

      --signal: light-dark(#0b5d69, #3bc2d4);
      --signal-ink: light-dark(#ffffff, #081518);
      --signal-hover: light-dark(#084a54, #55d1e1);
      --signal-soft: light-dark(#e3f2f4, rgba(59, 194, 212, 0.14));

      --good: light-dark(#0e7a4b, #3ad293);
      --good-bg: light-dark(#e8f6ef, rgba(58, 210, 147, 0.13));
      --good-border: light-dark(#9fd6bc, rgba(58, 210, 147, 0.36));

      --warn: light-dark(#985804, #f2b349);
      --warn-bg: light-dark(#fcf3e3, rgba(242, 179, 73, 0.14));
      --warn-border: light-dark(#e5c488, rgba(242, 179, 73, 0.38));

      --risk: light-dark(#b42329, #ff6b6e);
      --risk-bg: light-dark(#fdecec, rgba(255, 107, 110, 0.14));
      --risk-border: light-dark(#ebadaf, rgba(255, 107, 110, 0.42));

      --font-sans: "Inter", "SF Pro Text", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --font-mono: "IBM Plex Mono", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }

    *, *::before, *::after { box-sizing: border-box; }

    html {
      background-color: var(--bg);
      color: var(--ink);
      font-family: var(--font-sans);
      font-size: 16px;
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
      accent-color: var(--signal);
    }

    body {
      margin: 0;
      min-block-size: 100svh;
      background-color: var(--bg);
      background-image: radial-gradient(
        circle at 50% -120px,
        light-dark(rgba(11, 93, 105, 0.06), rgba(59, 194, 212, 0.09)),
        transparent 62%
      );
      color: var(--ink);
    }

    ::selection {
      background: var(--signal);
      color: var(--signal-ink);
    }

    .mono {
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
    }

    a {
      color: var(--signal);
      text-decoration: none;
    }
    a:hover { text-decoration: underline; text-underline-offset: 0.2em; }

    :where(a, button, input, summary, [tabindex]):focus-visible {
      outline: 2px solid var(--signal);
      outline-offset: 2px;
      border-radius: 3px;
    }

    .skip-link {
      position: absolute;
      inset-inline-start: -9999px;
      top: 12px;
      z-index: 100;
      padding: 10px 16px;
      border-radius: 6px;
      background: var(--signal);
      color: var(--signal-ink);
      font-weight: 600;
      font-size: 0.875rem;
    }
    .skip-link:focus-visible {
      inset-inline-start: 12px;
      text-decoration: none;
    }

    .sr-only {
      position: absolute;
      clip-path: inset(50%);
      overflow: hidden;
      width: 1px;
      height: 1px;
      margin: -1px;
      padding: 0;
      border: 0;
      white-space: nowrap;
    }

    .wrap {
      max-inline-size: 840px;
      margin-inline: auto;
      padding: 24px 20px 56px;
      min-block-size: 100svh;
      display: flex;
      flex-direction: column;
    }

    /* Top bar */
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 12px;
      padding-block-end: 18px;
      border-block-end: 1px solid var(--border);
    }

    .brand {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      color: var(--ink);
      font-weight: 600;
      font-size: 0.9375rem;
      letter-spacing: -0.01em;
    }
    .brand:hover { text-decoration: none; color: var(--signal); }

    .brand-mark {
      inline-size: 24px;
      block-size: 24px;
      flex-shrink: 0;
    }

    .top-nav {
      display: flex;
      align-items: center;
      gap: 18px;
      font-size: 0.875rem;
    }
    .top-nav a { color: var(--ink-muted); }
    .top-nav a:hover { color: var(--ink); text-decoration: none; }

    main {
      flex: 1;
      padding-block: 36px 28px;
    }

    /* Hero & Command Probe */
    .hero {
      margin-block-end: 24px;
    }

    h1 {
      margin: 0 0 10px;
      font-size: clamp(1.75rem, 4vw, 2.35rem);
      line-height: 1.16;
      letter-spacing: -0.03em;
      font-weight: 700;
      text-wrap: balance;
      color: var(--ink);
    }

    .lead {
      margin: 0;
      color: var(--ink-secondary);
      font-size: 1rem;
      max-inline-size: 62ch;
      text-wrap: pretty;
    }

    .probe-shell {
      margin-block-start: 22px;
      padding: 6px;
      border-radius: 12px;
      background: var(--recess);
      border: 1px solid var(--border);
    }

    .search-form {
      display: flex;
      gap: 6px;
      align-items: stretch;
    }

    .input-frame {
      flex: 1 1 auto;
      display: flex;
      align-items: center;
      background: var(--surface);
      border: 1px solid var(--border-strong);
      border-radius: 8px;
      padding-inline-start: 14px;
      transition: border-color 140ms ease, box-shadow 140ms ease;
    }
    .input-frame:focus-within {
      border-color: var(--signal);
      box-shadow: 0 0 0 3px var(--signal-soft);
    }

    .scheme-prefix {
      color: var(--ink-muted);
      font-size: 0.9375rem;
      user-select: none;
      padding-inline-end: 2px;
      flex-shrink: 0;
    }

    .search-input {
      flex: 1 1 auto;
      inline-size: 100%;
      min-inline-size: 0;
      min-block-size: 48px;
      padding: 10px 12px 10px 2px;
      border: 0;
      background: transparent;
      color: var(--ink);
      font: inherit;
      font-family: var(--font-mono);
      font-size: max(1rem, 1em);
    }
    .search-input:focus { outline: none; }
    .search-input::placeholder { color: var(--ink-muted); opacity: 0.72; }

    .search-btn {
      min-block-size: 48px;
      padding: 0 22px;
      border-radius: 8px;
      border: 1px solid transparent;
      background: var(--signal);
      color: var(--signal-ink);
      font: inherit;
      font-weight: 600;
      font-size: 0.9375rem;
      cursor: pointer;
      white-space: nowrap;
      transition: background-color 140ms ease;
    }
    .search-btn:hover { background: var(--signal-hover); }

    .examples {
      margin-block-start: 12px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      font-size: 0.8125rem;
      color: var(--ink-muted);
    }

    .example-chip {
      display: inline-flex;
      align-items: center;
      padding: 4px 10px;
      border-radius: 6px;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--ink-secondary);
      font-size: 0.8125rem;
      transition: border-color 120ms ease, color 120ms ease;
    }
    .example-chip:hover {
      border-color: var(--signal);
      color: var(--signal);
      text-decoration: none;
    }

    .alert-error {
      margin-block-start: 20px;
      padding: 14px 16px;
      border-radius: 10px;
      border: 1px solid var(--risk-border);
      border-inline-start: 4px solid var(--risk);
      background: var(--risk-bg);
      color: var(--ink);
      font-size: 0.9375rem;
      display: flex;
      align-items: flex-start;
      gap: 10px;
    }
    .alert-error .state-icon {
      color: var(--risk);
      margin-block-start: 2px;
    }

    /* Report verdict */
    .report-block {
      margin-block-start: 28px;
    }

    .verdict-card {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 18px;
      padding: 20px 22px;
      border-radius: 12px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-block-start-width: 3px;
    }
    .verdict-card.state-good { border-block-start-color: var(--good); }
    .verdict-card.state-warn { border-block-start-color: var(--warn); }
    .verdict-card.state-risk { border-block-start-color: var(--risk); }

    .verdict-main {
      flex: 1 1 320px;
      min-inline-size: 0;
    }

    .verdict-title-row {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .verdict-domain {
      margin: 0;
      font-size: 1.25rem;
      font-weight: 600;
      line-height: 1.3;
      word-break: break-all;
      color: var(--ink);
    }

    .verdict-text {
      margin: 6px 0 0;
      color: var(--ink-secondary);
      font-size: 0.9375rem;
    }

    .verdict-meter {
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      gap: 8px;
      flex-shrink: 0;
    }

    .meter-bar {
      display: grid;
      grid-template-columns: repeat(5, 22px);
      gap: 4px;
    }

    .meter-seg {
      block-size: 10px;
      border-radius: 3px;
      border: 1px solid transparent;
    }
    .meter-seg.state-good { background: var(--good); }
    .meter-seg.state-warn { background: var(--warn); }
    .meter-seg.state-risk { background: var(--risk); }

    .meter-stats {
      display: flex;
      align-items: baseline;
      gap: 12px;
      font-size: 0.8125rem;
    }
    .meter-score { font-weight: 600; color: var(--ink); }
    .meter-time { color: var(--ink-muted); }

    /* Diagnostic check ledger */
    .checks-ledger {
      margin-block-start: 14px;
      border-radius: 12px;
      border: 1px solid var(--border);
      background: var(--surface);
      overflow: hidden;
    }

    .check-row {
      display: grid;
      grid-template-columns: 4px 1fr;
      border-block-end: 1px solid var(--border);
    }
    .check-row:last-child { border-block-end: 0; }

    .check-rail { background: var(--border); }
    .check-row.state-good .check-rail { background: var(--good); }
    .check-row.state-warn .check-rail { background: var(--warn); }
    .check-row.state-risk .check-rail { background: var(--risk); }

    .check-body {
      padding: 18px 20px;
    }

    .check-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
    }

    .check-title-group {
      display: flex;
      align-items: center;
      gap: 9px;
    }

    .state-icon {
      inline-size: 17px;
      block-size: 17px;
      flex-shrink: 0;
    }
    .state-good .state-icon { color: var(--good); }
    .state-warn .state-icon { color: var(--warn); }
    .state-risk .state-icon { color: var(--risk); }

    .check-title {
      margin: 0;
      font-size: 1rem;
      font-weight: 600;
      letter-spacing: -0.01em;
      color: var(--ink);
    }

    .status-pill {
      display: inline-flex;
      align-items: center;
      padding: 2px 10px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 600;
      border: 1px solid transparent;
    }
    .status-pill.state-good {
      color: var(--good);
      background: var(--good-bg);
      border-color: var(--good-border);
    }
    .status-pill.state-warn {
      color: var(--warn);
      background: var(--warn-bg);
      border-color: var(--warn-border);
    }
    .status-pill.state-risk {
      color: var(--risk);
      background: var(--risk-bg);
      border-color: var(--risk-border);
    }

    .check-summary {
      margin: 8px 0 0;
      color: var(--ink);
      font-size: 0.9375rem;
    }

    .check-details {
      margin: 12px 0 0;
      padding: 10px 12px;
      list-style: none;
      border-radius: 8px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      gap: 7px;
      font-size: 0.84375rem;
      color: var(--ink-secondary);
    }

    .detail-item {
      display: flex;
      align-items: baseline;
      gap: 8px;
      word-break: break-word;
    }

    .detail-plain::before {
      content: "";
      inline-size: 5px;
      block-size: 5px;
      border-radius: 50%;
      background: var(--border-strong);
      flex-shrink: 0;
      transform: translateY(-2px);
    }

    .detail-tag {
      display: inline-block;
      padding: 1px 7px;
      border-radius: 4px;
      font-size: 0.75rem;
      font-weight: 600;
      flex-shrink: 0;
    }
    .tag-good { color: var(--good); background: var(--good-bg); }
    .tag-warn { color: var(--warn); background: var(--warn-bg); }
    .tag-risk { color: var(--risk); background: var(--risk-bg); }
    .tag-info { color: var(--signal); background: var(--signal-soft); }
    .tag-mono {
      font-family: var(--font-mono);
      color: var(--ink);
      background: var(--recess);
      border: 1px solid var(--border);
    }
    .detail-val { min-inline-size: 0; }

    /* Raw DNS & HTTP Accordion */
    .raw-details {
      margin-block-start: 14px;
      border-radius: 12px;
      border: 1px solid var(--border);
      background: var(--surface);
      overflow: hidden;
    }

    .raw-summary {
      list-style: none;
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 14px 18px;
      cursor: pointer;
      font-weight: 600;
      font-size: 0.9rem;
      color: var(--ink);
      user-select: none;
    }
    .raw-summary::-webkit-details-marker { display: none; }
    .raw-summary::before {
      content: "";
      inline-size: 10px;
      block-size: 10px;
      flex-shrink: 0;
      border-inline-end: 2px solid var(--ink-muted);
      border-block-end: 2px solid var(--ink-muted);
      transform: rotate(-45deg);
      margin-inline-end: 2px;
    }
    .raw-details[open] > .raw-summary::before {
      transform: rotate(45deg) translateY(-2px);
      border-color: var(--signal);
    }
    .raw-summary:hover { background: var(--surface-subtle); }

    .raw-details::details-content {
      interpolate-size: allow-keywords;
      overflow: clip;
      contain: layout;
    }
    .raw-details:not([open])::details-content { block-size: 0; }

    @media (prefers-reduced-motion: no-preference) {
      .raw-summary::before { transition: transform 180ms ease, border-color 180ms ease; }
      .raw-details::details-content {
        transition: block-size 240ms ease, content-visibility 240ms ease;
        transition-behavior: allow-discrete;
      }
    }

    .raw-body {
      padding: 4px 18px 18px;
      border-block-start: 1px solid var(--border);
    }

    .raw-section { margin-block-start: 16px; }
    .raw-heading {
      margin: 0 0 8px;
      font-size: 0.84375rem;
      font-weight: 600;
      color: var(--ink-secondary);
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .status-chip {
      padding: 1px 7px;
      border-radius: 4px;
      background: var(--recess);
      border: 1px solid var(--border);
      font-size: 0.75rem;
      color: var(--ink);
    }

    .table-wrap {
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: 360px;
      border: 1px solid var(--border);
      border-radius: 8px;
      container-type: inline-size;
    }

    .data-table {
      inline-size: 100%;
      border-collapse: separate;
      border-spacing: 0;
      font-size: 0.8125rem;
    }
    .data-table thead th {
      position: sticky;
      inset-block-start: 0;
      z-index: 1;
      background: var(--recess);
      color: var(--ink-muted);
      font-weight: 600;
      text-align: start;
      padding: 8px 12px;
      border-block-end: 1px solid var(--border);
    }
    .data-table tbody th,
    .data-table tbody td {
      text-align: start;
      padding: 8px 12px;
      border-block-end: 1px solid var(--border);
      vertical-align: top;
      word-break: break-word;
      font-weight: 400;
    }
    .data-table tbody tr:last-child th,
    .data-table tbody tr:last-child td { border-block-end: 0; }
    .data-table .type-col {
      inline-size: 170px;
      color: var(--ink);
      font-weight: 500;
      white-space: nowrap;
      background: var(--surface-subtle);
    }
    .data-table .val-col { color: var(--ink-secondary); }

    @container (width < 500px) {
      .data-table,
      .data-table tbody,
      .data-table tr,
      .data-table th,
      .data-table td {
        display: block;
      }
      .data-table thead { display: none; }
      .data-table tbody tr { border-block-end: 1px solid var(--border); }
      .data-table tbody tr:last-child { border-block-end: 0; }
      .data-table .type-col {
        inline-size: auto;
        border-block-end: 0;
        padding-block-end: 2px;
        font-size: 0.75rem;
        color: var(--signal);
      }
      .data-table .val-col {
        padding-block-start: 2px;
        border-block-end: 0;
      }
    }

    .empty-note {
      margin: 0;
      color: var(--ink-muted);
      font-size: 0.875rem;
    }

    .api-bar {
      margin-block-start: 16px;
      padding-block-start: 14px;
      border-block-start: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      font-size: 0.8125rem;
    }
    .api-link { font-weight: 600; }
    .curl-chip {
      padding: 4px 10px;
      border-radius: 6px;
      background: var(--recess);
      border: 1px solid var(--border);
      color: var(--ink-secondary);
      font-size: 0.78125rem;
      overflow-x: auto;
      max-inline-size: 100%;
    }

    /* Empty-state scope matrix */
    .scope-block {
      margin-block-start: 34px;
    }

    .section-head {
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
      margin-block-end: 12px;
    }

    .section-title {
      margin: 0;
      font-size: 0.9375rem;
      font-weight: 600;
      color: var(--ink);
    }

    .section-note {
      font-size: 0.8125rem;
      color: var(--ink-muted);
    }

    .scope-grid {
      margin: 0;
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
      gap: 1px;
      background: var(--border);
      border: 1px solid var(--border);
      border-radius: 12px;
      overflow: hidden;
    }

    .scope-item {
      background: var(--surface);
      padding: 15px 17px;
    }
    .scope-item dt {
      font-size: 0.875rem;
      font-weight: 600;
      color: var(--ink);
    }
    .scope-item dd {
      margin: 4px 0 0;
      font-size: 0.8125rem;
      line-height: 1.5;
      color: var(--ink-muted);
    }

    /* Visitor Edge Telemetry Strip */
    .telemetry-block {
      margin-block-start: 34px;
    }

    .telemetry-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
      margin-block-end: 10px;
    }

    .telemetry-title {
      margin: 0;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 0.9375rem;
      font-weight: 600;
      color: var(--ink);
    }

    .edge-dot {
      inline-size: 8px;
      block-size: 8px;
      border-radius: 50%;
      background: var(--good);
      box-shadow: 0 0 0 3px var(--good-bg);
    }

    .telemetry-link {
      font-size: 0.8125rem;
      color: var(--ink-muted);
    }
    .telemetry-link:hover { color: var(--signal); }

    .telemetry-grid {
      margin: 0;
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 1px;
      background: var(--border);
      border: 1px solid var(--border);
      border-radius: 12px;
      overflow: hidden;
    }

    .telemetry-cell {
      background: var(--surface);
      padding: 13px 14px;
    }
    .telemetry-cell dt {
      font-size: 0.75rem;
      color: var(--ink-muted);
      margin-block-end: 4px;
    }
    .telemetry-cell dd {
      margin: 0;
      font-size: 0.8125rem;
      font-weight: 500;
      color: var(--ink);
      word-break: break-word;
    }

    footer {
      margin-block-start: auto;
      padding-block-start: 20px;
      border-block-start: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px 16px;
      font-size: 0.8125rem;
      color: var(--ink-muted);
    }

    @media (max-width: 720px) {
      .telemetry-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
      .verdict-meter {
        align-items: flex-start;
      }
    }

    @media (max-width: 520px) {
      .wrap { padding: 18px 16px 40px; }
      main { padding-block: 26px 24px; }
      .search-form { flex-direction: column; }
      .search-btn { inline-size: 100%; }
      .telemetry-grid { grid-template-columns: 1fr; }
    }

    @media (forced-colors: active) {
      .probe-shell,
      .input-frame,
      .verdict-card,
      .checks-ledger,
      .raw-details,
      .telemetry-grid,
      .scope-grid,
      .status-pill,
      .meter-seg {
        border: 1px solid CanvasText;
      }
      .edge-dot {
        background: CanvasText;
        box-shadow: none;
      }
    }
  </style>
</head>
<body>
  <a href="#main-content" class="skip-link">Skip to content</a>

  <div class="wrap">
    <header class="topbar">
      <a href="/" class="brand mono">
        <svg class="brand-mark" viewBox="0 0 28 28" fill="none" aria-hidden="true">
          <rect x="1" y="1" width="26" height="26" rx="6" fill="var(--signal-soft)" stroke="var(--signal)" stroke-width="1.5"/>
          <circle cx="14" cy="14" r="6.5" stroke="var(--signal)" stroke-width="1.6"/>
          <path d="M14 4.5v3.2M14 20.3v3.2M4.5 14h3.2M20.3 14h3.2" stroke="var(--signal)" stroke-width="1.6" stroke-linecap="round"/>
          <circle cx="14" cy="14" r="2.2" fill="var(--good)"/>
        </svg>
        <span>net.tegarwk.dev</span>
      </a>
      <nav aria-label="Primary" class="top-nav">
        <a href="/api/me">Your IP JSON</a>
        <a href="https://github.com/tgr-wjya/netcheck">GitHub</a>
        <a href="https://tegarwk.dev/">tegarwk.dev</a>
      </nav>
    </header>

    <main id="main-content">
      <section class="hero" aria-labelledby="hero-heading">
        <h1 id="hero-heading">Check if a domain is configured safely.</h1>
        <p class="lead">
          Inspect HTTPS redirects, subdomain takeover risks, email spoofing rules, browser safety headers, and DNSSEC in one pass.
        </p>

        <search class="probe-shell">
          <form method="get" action="/" class="search-form">
            <label for="domain-input" class="sr-only">Domain name to inspect</label>
            <div class="input-frame">
              <span class="scheme-prefix mono" aria-hidden="true">https://</span>
              <input
                id="domain-input"
                name="domain"
                type="text"
                inputmode="url"
                enterkeyhint="go"
                value="${escapeHtml(opts.inputDomain)}"
                placeholder="tegarwk.dev"
                autocomplete="off"
                autocorrect="off"
                autocapitalize="none"
                spellcheck="false"
                required
                class="search-input"
              />
            </div>
            <button type="submit" class="search-btn">Run check</button>
          </form>
        </search>

        <div class="examples" aria-label="Example domains">
          <span>Try a domain:</span>
          <a class="example-chip mono" href="/?domain=tegarwk.dev">tegarwk.dev</a>
          <a class="example-chip mono" href="/?domain=net.tegarwk.dev">net.tegarwk.dev</a>
          <a class="example-chip mono" href="/?domain=github.com">github.com</a>
          <a class="example-chip mono" href="/?domain=cloudflare.com">cloudflare.com</a>
        </div>
      </section>

      ${
        opts.error
          ? `<div role="alert" class="alert-error">${statusMeta("risk").icon}<span>${escapeHtml(opts.error)}</span></div>`
          : ""
      }
      ${opts.report ? renderReport(opts.report) : renderScopeMatrix()}

      <section aria-labelledby="conn-heading" class="telemetry-block">
        <div class="telemetry-head">
          <h2 id="conn-heading" class="telemetry-title">
            <span class="edge-dot" aria-hidden="true"></span>
            <span>Your connection</span>
          </h2>
          <a href="/api/me" class="telemetry-link mono">/api/me</a>
        </div>
        <dl class="telemetry-grid">
          <div class="telemetry-cell">
            <dt>IP address</dt>
            <dd class="mono">${escapeHtml(opts.visitor.ip)}</dd>
          </div>
          <div class="telemetry-cell">
            <dt>Location</dt>
            <dd>${escapeHtml(location)}</dd>
          </div>
          <div class="telemetry-cell">
            <dt>Network</dt>
            <dd>${escapeHtml(network)}</dd>
          </div>
          <div class="telemetry-cell">
            <dt>Edge &amp; protocol</dt>
            <dd class="mono">${escapeHtml(edgeMeta)}</dd>
          </div>
        </dl>
      </section>
    </main>

    <footer>
      <span>Zero JavaScript, Cloudflare Workers and DNS-over-HTTPS</span>
      <span>made with ◉‿◉</span>
    </footer>
  </div>
</body>
</html>`;
}
