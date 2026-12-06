import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { SsoClient } from "./client";
import { SsoError, StateMismatchError } from "./errors";
import { allClientRoles, groups, realmRoles } from "./claims";
import type { AuthTransaction, SsoClaims, TokenSet } from "./types";

export interface Session {
  id: string;
  /** Verified ID token claims. */
  claims: SsoClaims;
  /** UserInfo merged under the ID token claims: use this for `name`, `email`, roles and groups. */
  profile: SsoClaims;
  tokens: TokenSet;
  userinfo?: Record<string, unknown>;
  createdAt: number;
}

export interface SessionStore {
  get(id: string): Session | undefined | Promise<Session | undefined>;
  set(id: string, session: Session, ttlSec: number): void | Promise<void>;
  delete(id: string): void | Promise<void>;
}

/**
 * In-process store for development and single-instance apps. It is shared across module copies in the same process
 * (Next.js bundles route handlers and pages separately). Use Redis or a database when you run several instances.
 */
export class MemorySessionStore implements SessionStore {
  #map: Map<string, { session: Session; expires: number }>;
  constructor(name = "default") {
    const key = Symbol.for(`sso-client:sessions:${name}`);
    const g = globalThis as unknown as Record<symbol, Map<string, { session: Session; expires: number }>>;
    this.#map = g[key] ??= new Map();
  }
  get(id: string) {
    const e = this.#map.get(id);
    if (!e) return undefined;
    if (e.expires < Date.now()) { this.#map.delete(id); return undefined; }
    return e.session;
  }
  set(id: string, session: Session, ttlSec: number) { this.#map.set(id, { session, expires: Date.now() + ttlSec * 1000 }); }
  delete(id: string) { this.#map.delete(id); }
}

export interface AuthOptions {
  /** At least 32 characters. Signs the short-lived login-transaction cookie. */
  secret: string;
  store?: SessionStore;
  /** URL prefix the handlers answer under. Default `/auth` → `/auth/login`, `/auth/callback`, `/auth/logout`, `/auth/session`. */
  basePath?: string;
  cookieName?: string;
  txCookieName?: string;
  /** Default: true when the redirect URI is https. */
  secureCookies?: boolean;
  sessionMaxAgeSec?: number;
  /** Where to go after login when no `returnTo` was given. Default `/`. */
  defaultReturnTo?: string;
  /** Failed logins redirect here with `?error=…`. Default `/`. */
  errorRedirect?: string;
  /** Refresh the access token this many seconds before it expires (needs a refresh token). Default 30. */
  refreshLeewaySec?: number;
  scopes?: string[];
  fetchUserInfo?: boolean;
  /** Revoke the refresh token at the provider on logout. Default true. */
  revokeOnLogout?: boolean;
  onLogin?: (session: Session) => void | Promise<void>;
}

const nowSec = () => Math.floor(Date.now() / 1000);
const b64 = (s: string) => Buffer.from(s).toString("base64url");

export function parseCookies(header: string | null | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (header ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
const cookie = (name: string, value: string, o: { maxAge: number; secure: boolean }) =>
  `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${o.maxAge}${o.secure ? "; Secure" : ""}`;

/** Only same-site relative paths are allowed as `returnTo`, which prevents open redirects. */
export const safeReturnTo = (v: unknown): string | undefined =>
  typeof v === "string" && v.startsWith("/") && !v.startsWith("//") && !v.startsWith("/\\") && !/[\r\n]/.test(v) ? v : undefined;

export type Auth = ReturnType<typeof createAuth>;

/**
 * Login, callback, logout and sessions for any runtime that speaks the Fetch API (`Request`/`Response`).
 * The Next.js and Express adapters are thin wrappers around this.
 */
export function createAuth(client: SsoClient, o: AuthOptions) {
  if (!o.secret || o.secret.length < 32) throw new SsoError("`secret` must be at least 32 characters (try: openssl rand -base64 32)", "invalid_config");
  const basePath = (o.basePath ?? "/auth").replace(/\/$/, "");
  const store = o.store ?? new MemorySessionStore();
  const sidName = o.cookieName ?? "sid";
  const txName = o.txCookieName ?? "sso_tx";
  const secure = o.secureCookies ?? client.options.redirectUri.startsWith("https:");
  const maxAge = o.sessionMaxAgeSec ?? 8 * 3600;
  const leeway = o.refreshLeewaySec ?? 30;
  const origin = new URL(client.options.redirectUri).origin;
  const inflight = new Map<string, Promise<Session | null>>();

  const sign = (v: string) => createHmac("sha256", o.secret).update(v).digest("base64url");
  const encodeTx = (tx: AuthTransaction) => { const body = b64(JSON.stringify(tx)); return `${body}.${sign(body)}`; };
  function decodeTx(v: string | undefined): AuthTransaction | null {
    const [body, sig] = (v ?? "").split(".");
    if (!body || !sig) return null;
    const want = Buffer.from(sign(body)), got = Buffer.from(sig);
    if (want.length !== got.length || !timingSafeEqual(want, got)) return null;
    try { return JSON.parse(Buffer.from(body, "base64url").toString()) as AuthTransaction; } catch { return null; }
  }

  const redirect = (to: string, cookies: string[] = []) => {
    const h = new Headers({ location: to });
    cookies.forEach((c) => h.append("set-cookie", c));
    return new Response(null, { status: 307, headers: h });
  };
  const clear = (name: string) => cookie(name, "", { maxAge: 0, secure });
  const toApp = (path: string) => new URL(path, origin).toString();

  async function getSession(source: Request | string | null | undefined): Promise<Session | null> {
    const header = typeof source === "string" || source == null ? source : source.headers.get("cookie");
    const id = parseCookies(header)[sidName];
    if (!id) return null;
    const s = await store.get(id);
    if (!s) return null;
    const t = s.tokens;
    if (t.refreshToken && t.expiresAt && t.expiresAt - leeway <= nowSec()) {
      let p = inflight.get(id);
      if (!p) {
        p = client.refresh(t.refreshToken)
          .then(async (tokens) => { const next = { ...s, tokens: { ...tokens, idToken: tokens.idToken ?? t.idToken } }; await store.set(id, next, maxAge); return next; })
          .catch(async () => { await store.delete(id); return null; })
          .finally(() => inflight.delete(id));
        inflight.set(id, p);
      }
      return p;
    }
    return s;
  }

  /** The user's access token, or an error if it has expired and can't be refreshed. */
  function accessToken(s: Session): string {
    if (s.tokens.expiresAt && s.tokens.expiresAt <= nowSec()) throw new SsoError("The access token expired. Sign in again.", "token_expired");
    return s.tokens.accessToken;
  }

  async function login(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const prompt = url.searchParams.get("prompt");
    const { url: authUrl, transaction } = await client.createAuthorizationRequest({
      returnTo: safeReturnTo(url.searchParams.get("returnTo")), scopes: o.scopes,
      prompt: prompt && ["login", "consent", "none", "create"].includes(prompt) ? prompt : undefined,
    });
    return redirect(authUrl, [cookie(txName, encodeTx(transaction), { maxAge: 600, secure })]);
  }

  async function callback(req: Request): Promise<Response> {
    try {
      const tx = decodeTx(parseCookies(req.headers.get("cookie"))[txName]);
      if (!tx) throw new StateMismatchError("Login expired. Please try again.", "state_mismatch");
      const result = await client.handleCallback(new URL(req.url), tx, { fetchUserInfo: o.fetchUserInfo });
      const session: Session = { id: randomBytes(32).toString("base64url"), claims: result.claims, profile: result.profile, tokens: result.tokens, userinfo: result.userinfo, createdAt: nowSec() };
      await store.set(session.id, session, maxAge);
      await o.onLogin?.(session);
      return redirect(toApp(safeReturnTo(result.returnTo) ?? o.defaultReturnTo ?? "/"), [cookie(sidName, session.id, { maxAge, secure }), clear(txName)]);
    } catch (e) {
      const msg = e instanceof SsoError ? e.message : "Sign-in failed. Please try again.";
      if (!(e instanceof SsoError)) console.error("[sso-client] callback failed:", e);
      return redirect(toApp(`${o.errorRedirect ?? "/"}?error=${encodeURIComponent(msg)}`), [clear(txName)]);
    }
  }

  async function logout(req: Request): Promise<Response> {
    const id = parseCookies(req.headers.get("cookie"))[sidName];
    const s = id ? await store.get(id) : undefined;
    if (id) await store.delete(id);
    if (s?.tokens.refreshToken && o.revokeOnLogout !== false) await client.revoke(s.tokens.refreshToken, "refresh_token").catch(() => {});
    const end = s ? await client.logoutUrl({ idTokenHint: s.tokens.idToken }).catch(() => null) : null;
    return redirect(end ?? toApp(client.options.postLogoutRedirectUri ?? "/"), [clear(sidName)]);
  }

  async function sessionJson(req: Request): Promise<Response> {
    const s = await getSession(req);
    const body = s ? {
      authenticated: true,
      user: { sub: s.profile.sub, name: s.profile.name, email: s.profile.email },
      roles: { realm: realmRoles(s.profile), clients: allClientRoles(s.profile) }, groups: groups(s.profile), expiresAt: s.tokens.expiresAt,
    } : { authenticated: false };
    return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json", "cache-control": "no-store" } });
  }

  /** Route a request under `basePath`. Returns `null` when it isn't one of ours. */
  async function handler(req: Request): Promise<Response | null> {
    const path = new URL(req.url).pathname;
    if (!path.startsWith(basePath + "/")) return null;
    switch (path.slice(basePath.length)) {
      case "/login": return login(req);
      case "/callback": return callback(req);
      case "/logout": return logout(req);
      case "/session": return sessionJson(req);
      default: return null;
    }
  }

  return { client, store, basePath, login, callback, logout, handler, getSession, accessToken, loginPath: `${basePath}/login`, logoutPath: `${basePath}/logout` };
}
