import { captureException } from "@sentry/cloudflare";
import { Hono } from "hono";
import { inspectDomain } from "./lib/checker";
import { normalizeDomain } from "./lib/domain";
import { renderPage, type VisitorConnection } from "./ui";

export type AppEnv = Env & {
  SENTRY_DSN?: string;
  SENTRY_ENVIRONMENT?: string;
};

function readVisitorConnection(req: Request): VisitorConnection {
  const cf = (req as Request & { cf?: Record<string, unknown> }).cf;
  return {
    ip: req.headers.get("CF-Connecting-IP") ?? "127.0.0.1",
    city: typeof cf?.city === "string" ? cf.city : null,
    country: typeof cf?.country === "string" ? cf.country : null,
    asn: typeof cf?.asn === "number" ? cf.asn : null,
    asOrganization: typeof cf?.asOrganization === "string" ? cf.asOrganization : null,
    colo: typeof cf?.colo === "string" ? cf.colo : null,
    tlsVersion: typeof cf?.tlsVersion === "string" ? cf.tlsVersion : null,
    httpProtocol: typeof cf?.httpProtocol === "string" ? cf.httpProtocol : null,
  };
}

export function createApp(fetchFn: typeof fetch = fetch) {
  const app = new Hono<{ Bindings: AppEnv }>();

  app.use("*", async (c, next) => {
    await next();
    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-Frame-Options", "DENY");
    c.header("Referrer-Policy", "strict-origin-when-cross-origin");
    c.header("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    c.header("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  });

  app.get("/api/health", (c) => {
    return c.json(
      {
        status: "ok",
        service: "netcheck",
        host: c.env.PUBLIC_HOST,
      },
      200,
      { "Cache-Control": "no-store" },
    );
  });

  app.get("/api/me", (c) => {
    return c.json(readVisitorConnection(c.req.raw), 200, {
      "Cache-Control": "no-store",
    });
  });

  app.get("/api/check", async (c) => {
    const rawDomain = c.req.query("domain") ?? "";
    const validated = normalizeDomain(rawDomain);
    if (!validated.ok) {
      return c.json({ error: validated.error }, 400);
    }

    const clientIp = c.req.header("CF-Connecting-IP") ?? "unknown";
    if (c.env.CHECK_LIMITER) {
      const { success } = await c.env.CHECK_LIMITER.limit({ key: `check:${clientIp}` });
      if (!success) {
        return c.json(
          { error: "Rate limit reached (20 checks per minute). Wait a moment and retry." },
          429,
        );
      }
    }

    const report = await inspectDomain(validated.domain, fetchFn);
    return c.json(report, 200, {
      "Cache-Control": "public, max-age=30, stale-while-revalidate=60",
    });
  });

  app.get("/", async (c) => {
    const rawDomain = c.req.query("domain") ?? "";
    const visitor = readVisitorConnection(c.req.raw);

    let report = null;
    let error: string | null = null;
    let displayDomain = rawDomain;

    if (rawDomain.trim()) {
      const validated = normalizeDomain(rawDomain);
      if (!validated.ok) {
        error = validated.error;
      } else {
        displayDomain = validated.domain;
        const clientIp = c.req.header("CF-Connecting-IP") ?? "unknown";
        let allowed = true;
        if (c.env.CHECK_LIMITER) {
          const res = await c.env.CHECK_LIMITER.limit({ key: `check:${clientIp}` });
          allowed = res.success;
        }
        if (!allowed) {
          error = "Rate limit reached (20 checks per minute). Wait a moment and try again.";
        } else {
          try {
            report = await inspectDomain(validated.domain, fetchFn);
          } catch (err) {
            error = err instanceof Error ? err.message : "Could not complete domain check.";
          }
        }
      }
    }

    const html = renderPage({
      inputDomain: displayDomain,
      report,
      error,
      visitor,
    });

    return c.html(html, 200, {
      "Content-Security-Policy":
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
      "Cache-Control": "no-store",
    });
  });

  app.all("/api/*", (c) => c.json({ error: "API route not found" }, 404));
  app.all("*", (c) => c.text("Not found", 404));

  app.onError((err, c) => {
    captureException(err);
    console.error(
      JSON.stringify({
        message: "unhandled netcheck error",
        path: new URL(c.req.url).pathname,
        error: err instanceof Error ? err.message : String(err),
      }),
    );
    return c.json({ error: "Internal server error" }, 500);
  });

  return app;
}
