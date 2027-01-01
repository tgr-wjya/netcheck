import * as Sentry from "@sentry/cloudflare";
import { type AppEnv, createApp } from "./app";

const app = createApp();

export default Sentry.withSentry(
  (env: AppEnv) => ({
    dsn: env.SENTRY_DSN,
    enabled: Boolean(env.SENTRY_DSN),
    environment: env.SENTRY_ENVIRONMENT ?? "production",
    tracesSampleRate: 1.0,
    integrations: [Sentry.consoleLoggingIntegration({ levels: ["warn", "error"] })],
    dataCollection: {
      userInfo: false,
      cookies: false,
      httpBodies: [],
      httpHeaders: {
        request: { deny: ["authorization", "cookie", "cf-connecting-ip"] },
        response: { deny: ["set-cookie"] },
      },
      databaseQueryData: false,
    },
  }),
  {
    fetch(request: Request, env: AppEnv, ctx: ExecutionContext): Promise<Response> | Response {
      return app.fetch(request, env, ctx);
    },
  } satisfies ExportedHandler<AppEnv>,
);
