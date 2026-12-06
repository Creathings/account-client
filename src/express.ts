import type { SsoClient } from "./client";
import { hasAnyRole, type RoleSpec } from "./claims";
import type { ResourceServer, UmaAuthorization, Need } from "./resource-server";
import { createAuth, type AuthOptions, type Session } from "./web";

/** Adds `req.sso` and `req.uma` to Express's `Request` type. */
declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request { sso?: Session | null; uma?: UmaAuthorization }
  }
}

/* Minimal structural types, so this file needs no runtime dependency on Express. */
interface Req { method: string; originalUrl?: string; url: string; headers: Record<string, string | string[] | undefined>; sso?: Session | null; uma?: UmaAuthorization; xhr?: boolean }
/** What `umaProtect` hands to your `need` callback: the request, including route params and query. */
export interface ExpressReq extends Req { params: Record<string, string>; query: Record<string, unknown> }
interface Res { statusCode: number; setHeader(name: string, value: string | string[]): unknown; status(code: number): Res; redirect(url: string): void; json(body: unknown): void; end(body?: string): void }
type Next = (err?: unknown) => void;
type Handler = (req: Req, res: Res, next: Next) => void | Promise<void>;

/**
 * Express (4 or 5) integration.
 *
 * ```ts
 * const sso = createExpressAuth(client, { secret, basePath: "/auth" });
 * app.use(sso.routes);   // /auth/login, /auth/callback, /auth/logout, /auth/session
 * app.use(sso.session);  // req.sso = the signed-in session or null
 * app.get("/admin", sso.requireRole("admin"), handler);
 * app.get("/api/invoices/:id", sso.umaProtect(rs, (req) => ({ resource: req.params.id, scope: "view" })), handler);
 * ```
 */
export function createExpressAuth(client: SsoClient, options: AuthOptions) {
  const core = createAuth(client, options);
  const origin = new URL(client.options.redirectUri).origin;

  const toRequest = (req: Req) => {
    const h = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (v !== undefined) h.set(k, Array.isArray(v) ? v.join(", ") : v);
    return new Request(new URL(req.originalUrl ?? req.url, origin), { method: req.method, headers: h });
  };
  const send = async (res: Res, r: Response) => {
    res.statusCode = r.status;
    r.headers.forEach((v, k) => { if (k !== "set-cookie") res.setHeader(k, v); });
    const cookies = r.headers.getSetCookie();
    if (cookies.length) res.setHeader("set-cookie", cookies);
    res.end(await r.text());
  };
  const cookieOf = (req: Req) => { const c = req.headers.cookie; return Array.isArray(c) ? c.join("; ") : c; };
  const wantsJson = (req: Req) => req.xhr || String(req.headers.accept ?? "").includes("application/json") || String(req.headers["content-type"] ?? "").includes("json");

  const routes: Handler = async (req, res, next) => {
    try {
      const r = await core.handler(toRequest(req));
      if (r) await send(res, r); else next();
    } catch (e) { next(e); }
  };
  const session: Handler = async (req, _res, next) => {
    try { req.sso = await core.getSession(cookieOf(req)); next(); } catch (e) { next(e); }
  };

  /** Requires a signed-in user: browsers are redirected to login, API clients get 401. Also loads `req.sso`. */
  const requireLogin = (): Handler => async (req, res, next) => {
    try {
      req.sso ??= await core.getSession(cookieOf(req));
      if (req.sso) return next();
      if (wantsJson(req)) return void res.status(401).json({ error: "unauthenticated" });
      res.redirect(`${core.loginPath}?returnTo=${encodeURIComponent(req.originalUrl ?? req.url)}`);
    } catch (e) { next(e); }
  };

  /** Requires one of the roles (a string = realm role, `{client, role}` = client role). Responds 403 otherwise. */
  const requireRole = (...roles: RoleSpec[]): Handler => async (req, res, next) => {
    const login = requireLogin();
    await login(req, res, (err) => {
      if (err) return next(err);
      if (req.sso && hasAnyRole(req.sso.claims, ...roles)) return next();
      res.status(403).json({ error: "forbidden" });
    });
  };

  /** UMA enforcement for an Express route. `need` can be computed from the request. Sets `req.uma`. */
  const umaProtect = (rs: ResourceServer, need: Need | ((req: ExpressReq) => Need | Promise<Need>)): Handler => async (req, res, next) => {
    try {
      const r = await rs.authorize(String(req.headers.authorization ?? ""), typeof need === "function" ? await need(req as ExpressReq) : need);
      if (r.ok) { req.uma = { permissions: r.permissions, claims: r.claims }; return next(); }
      if (r.challenge) res.setHeader("www-authenticate", r.challenge);
      res.status(r.status).json({ error: r.error });
    } catch (e) { next(e); }
  };

  return { core, routes, session, requireLogin, requireRole, umaProtect };
}

export type { Session } from "./web";
