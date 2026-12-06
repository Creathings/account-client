// A small in-process OpenID Connect + UMA 2.0 provider for tests. It is deliberately strict about PKCE, client
// authentication and single-use codes, so the library is tested against a provider that checks its work.
import { createHash, randomBytes } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { exportJWK, generateKeyPair, SignJWT, type CryptoKey, type JWK } from "jose";

export interface FakeUser { sub: string; name: string; email: string; realmRoles?: string[]; clientRoles?: string[]; groups?: string[] }
export const CLIENT_ID = "test-app", CLIENT_SECRET = "s3cret/with:odd chars";
const rand = (n = 24) => randomBytes(n).toString("base64url");
const now = () => Math.floor(Date.now() / 1000);

export async function startFake(opts: { publicClient?: boolean; accessTokenTtl?: number; minimalIdToken?: boolean } = {}) {
  const good = await generateKeyPair("ES256"), evil = await generateKeyPair("ES256");
  const kid = "key-1";
  const jwk: JWK = { ...(await exportJWK(good.publicKey)), kid, alg: "ES256", use: "sig" };

  const codes = new Map<string, { user: FakeUser; nonce: string; challenge: string; redirectUri: string; scope: string }>();
  const accessTokens = new Map<string, { user?: FakeUser; clientId: string }>();
  const refreshTokens = new Map<string, FakeUser>();
  const resources = new Map<string, { _id: string; name: string; type?: string; resource_scopes: string[]; owner?: { id: string }; ownerManagedAccess?: boolean; uris?: string[] }>();
  const tickets = new Map<string, { resourceId: string; scopes: string[] }[]>();
  const grants = new Map<string, Map<string, string[]>>(); // sub -> resource name -> scopes
  const calls: { method: string; path: string; headers: http.IncomingHttpHeaders; body: Record<string, string> | unknown }[] = [];
  const state = { umaDenial: "not_authorized" as "not_authorized" | "request_submitted", rotateRefresh: true, jwksRequests: 0, ttl: opts.accessTokenTtl ?? 900 };

  let issuer = "";
  const sign = (claims: Record<string, unknown>, o: { key?: "good" | "evil"; aud?: string; iss?: string; exp?: number; iat?: number } = {}) =>
    new SignJWT(claims).setProtectedHeader({ alg: "ES256", kid }).setIssuer(o.iss ?? issuer).setAudience(o.aud ?? CLIENT_ID)
      .setIssuedAt(o.iat ?? now()).setExpirationTime(o.exp ?? now() + 300).sign((o.key === "evil" ? evil.privateKey : good.privateKey) as CryptoKey);

  const idClaims = (u: FakeUser, nonce?: string) => ({
    sub: u.sub, ...(!opts.minimalIdToken && { name: u.name, email: u.email, email_verified: true }), ...(nonce && { nonce }),
    realm_access: { roles: u.realmRoles ?? ["user"] },
    ...(u.clientRoles && { resource_access: { [CLIENT_ID]: { roles: u.clientRoles } } }),
    ...(u.groups && { groups: u.groups }),
  });

  function clientAuthOk(req: http.IncomingMessage, body: Record<string, string>): string | null {
    const h = req.headers.authorization;
    if (h?.startsWith("Basic ")) {
      const [id, secret] = Buffer.from(h.slice(6), "base64").toString().split(":").map((s) => decodeURIComponent(s.replace(/\+/g, " ")));
      return id === CLIENT_ID && secret === CLIENT_SECRET ? id : null;
    }
    if (body.client_id === CLIENT_ID && body.client_secret === CLIENT_SECRET) return CLIENT_ID;
    if (opts.publicClient && body.client_id === CLIENT_ID && !body.client_secret) return CLIENT_ID;
    return null;
  }

  function permsFor(user: FakeUser, req: { resource?: string; scopes?: string[] }[]) {
    const mine = grants.get(user.sub) ?? new Map<string, string[]>();
    const out: { rsid: string; rsname: string; scopes: string[] }[] = [];
    const targets = req.length ? req : [...resources.values()].map((r) => ({ resource: r.name, scopes: undefined as string[] | undefined }));
    for (const t of targets) {
      const r = [...resources.values()].find((x) => x._id === t.resource || x.name === t.resource);
      if (!r) continue;
      const allowed = mine.get(r.name) ?? [];
      const want = t.scopes?.length ? t.scopes : r.resource_scopes;
      const ok = want.filter((s) => allowed.includes(s) && r.resource_scopes.includes(s));
      if (ok.length) out.push({ rsid: r._id, rsname: r.name, scopes: ok });
    }
    return out;
  }

  async function handle(req: http.IncomingMessage, res: http.ServerResponse) {
    const url = new URL(req.url!, issuer || "http://x");
    const path = url.pathname.replace(/^\/api\/auth/, "");
    const raw = await new Promise<string>((r) => { let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => r(b)); });
    const ct = req.headers["content-type"] ?? "";
    const body: unknown = ct.includes("json") ? JSON.parse(raw || "null") : Object.fromEntries(new URLSearchParams(raw));
    calls.push({ method: req.method!, path, headers: req.headers, body });
    const send = (status: number, json?: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { "content-type": "application/json", ...headers });
      res.end(json === undefined ? undefined : JSON.stringify(json));
    };
    const b = body as Record<string, string>;
    const bearerUser = () => accessTokens.get(req.headers.authorization?.replace(/^Bearer /, "") ?? "");

    if (path === "/.well-known/openid-configuration") return send(200, {
      issuer, authorization_endpoint: `${issuer}/oauth2/authorize`, token_endpoint: `${issuer}/oauth2/token`, jwks_uri: `${issuer}/jwks`,
      userinfo_endpoint: `${issuer}/oauth2/userinfo`, end_session_endpoint: `${issuer}/oauth2/end-session`,
      revocation_endpoint: `${issuer}/oauth2/revoke`, introspection_endpoint: `${issuer}/oauth2/introspect`,
    });
    if (path === "/.well-known/uma2-configuration") return send(200, { issuer, resource_registration_endpoint: `${issuer}/uma/resource_set`, permission_endpoint: `${issuer}/uma/permission` });
    if (path === "/jwks") { state.jwksRequests++; return send(200, { keys: [jwk] }); }

    if (path === "/oauth2/token") {
      const cid = clientAuthOk(req, b);
      if (!cid) return send(401, { error: "invalid_client", error_description: "client authentication failed" });
      const issue = (user: FakeUser | undefined, scope: string, nonce?: string) => {
        const at = rand(); accessTokens.set(at, { user, clientId: cid });
        const out: Record<string, unknown> = { access_token: at, token_type: "Bearer", expires_in: state.ttl, scope };
        if (user && scope.includes("openid")) out.id_token = "__id__";
        if (user && scope.includes("offline_access")) { const rt = rand(); refreshTokens.set(rt, user); out.refresh_token = rt; }
        return { out, user, nonce };
      };
      if (b.grant_type === "authorization_code") {
        const c = codes.get(b.code!); codes.delete(b.code!);
        if (!c) return send(400, { error: "invalid_grant", error_description: "unknown or used code" });
        if (c.redirectUri !== b.redirect_uri) return send(400, { error: "invalid_grant", error_description: "redirect_uri mismatch" });
        if (createHash("sha256").update(b.code_verifier ?? "").digest("base64url") !== c.challenge) return send(400, { error: "invalid_grant", error_description: "PKCE verification failed" });
        const { out } = issue(c.user, c.scope);
        if (out.id_token) out.id_token = await sign(idClaims(c.user, c.nonce));
        return send(200, out);
      }
      if (b.grant_type === "refresh_token") {
        const u = refreshTokens.get(b.refresh_token!);
        if (!u) return send(400, { error: "invalid_grant", error_description: "bad refresh token" });
        const { out } = issue(u, "openid offline_access");
        if (state.rotateRefresh) refreshTokens.delete(b.refresh_token!); else out.refresh_token = b.refresh_token;
        if (!state.rotateRefresh) delete out.refresh_token;
        return send(200, { ...out, id_token: await sign(idClaims(u)) });
      }
      if (b.grant_type === "client_credentials") { if (!req.headers.authorization && !b.client_secret) return send(401, { error: "invalid_client" }); return send(200, issue(undefined, b.scope ?? "").out); }
      if (b.grant_type === "urn:ietf:params:oauth:grant-type:uma-ticket") {
        const subject = accessTokens.get(b.subject_token ?? "")?.user;
        if (!subject) return send(400, { error: "invalid_grant", error_description: "bad subject token" });
        let req2: { resource?: string; scopes?: string[] }[];
        if (b.ticket) { const t = tickets.get(b.ticket); if (!t) return send(400, { error: "invalid_grant", error_description: "bad ticket" }); req2 = t.map((x) => ({ resource: x.resourceId, scopes: x.scopes })); }
        else req2 = (b.permission ?? "").split(" ").filter(Boolean).map((p) => { const [resource, s] = p.split("#"); return { resource, scopes: s?.split(",") }; });
        const granted = permsFor(subject, req2);
        if (!granted.length) return send(403, { error: "access_denied", error_description: state.umaDenial });
        if (b.response_mode === "decision") return send(200, { result: true });
        if (b.response_mode === "permissions") return send(200, granted);
        return send(200, { access_token: await sign({ sub: subject.sub, authorization: { permissions: granted } }, { aud: b.audience ?? CLIENT_ID }), token_type: "Bearer", upgraded: false });
      }
      return send(400, { error: "unsupported_grant_type" });
    }
    if (path === "/oauth2/userinfo") { const u = bearerUser()?.user; return u ? send(200, { sub: u.sub, name: u.name, email: u.email }) : send(401, { error: "invalid_token" }); }
    if (path === "/oauth2/revoke") { if (!clientAuthOk(req, b)) return send(401, { error: "invalid_client" }); refreshTokens.delete(b.token!); accessTokens.delete(b.token!); return send(200, {}); }
    if (path === "/oauth2/introspect") {
      if (!clientAuthOk(req, b)) return send(401, { error: "invalid_client" });
      const t = accessTokens.get(b.token!); return send(200, t ? { active: true, client_id: t.clientId, sub: t.user?.sub } : { active: false });
    }

    // Protection API: authenticated with the client's own credentials
    if (path.startsWith("/uma/")) {
      if (!clientAuthOk(req, {})) return send(401, { error: "invalid_client" });
      if (path === "/uma/resource_set" && req.method === "POST") {
        if (!b.name) return send(400, { error: "invalid_request", error_description: "name required" });
        const id = rand(8); resources.set(id, { _id: id, name: b.name, type: b.type, uris: (b as never as { uris?: string[] }).uris, resource_scopes: (b as never as { resource_scopes?: string[] }).resource_scopes ?? [], ownerManagedAccess: !!(b as never as { ownerManagedAccess?: boolean }).ownerManagedAccess, owner: (b as never as { owner?: string }).owner ? { id: (b as never as { owner: string }).owner } : undefined });
        return send(201, { _id: id });
      }
      if (path === "/uma/resource_set" && req.method === "GET") {
        let list = [...resources.values()];
        const n = url.searchParams.get("name"); if (n) list = list.filter((r) => (url.searchParams.get("exactName") === "true" ? r.name === n : r.name.includes(n)));
        return send(200, url.searchParams.get("deep") === "true" ? list : list.map((r) => r._id));
      }
      const m = /^\/uma\/resource_set\/(.+)$/.exec(path);
      if (m) {
        const r = resources.get(decodeURIComponent(m[1]!));
        if (!r) return send(404, { error: "not_found" });
        if (req.method === "GET") return send(200, r);
        if (req.method === "PUT") { Object.assign(r, { name: b.name, type: b.type, resource_scopes: (b as never as { resource_scopes: string[] }).resource_scopes }); return send(200, { _id: r._id }); }
        if (req.method === "DELETE") { resources.delete(r._id); res.writeHead(204); return void res.end(); }
      }
      if (path === "/uma/permission" && req.method === "POST") {
        const list = (Array.isArray(body) ? body : [body]) as { resource_id: string; resource_scopes?: string[] }[];
        if (list.some((p) => !resources.has(p.resource_id))) return send(400, { error: "invalid_resource_id" });
        const t = rand(); tickets.set(t, list.map((p) => ({ resourceId: p.resource_id, scopes: p.resource_scopes ?? [] })));
        return send(201, { ticket: t });
      }
    }
    return send(404, { error: "not_found", path });
  }

  const server = http.createServer((req, res) => { handle(req, res).catch((e) => { res.writeHead(500); res.end(String(e)); }); });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/auth`;

  return {
    issuer, calls, state, sign, grants, resources, accessTokens, refreshTokens, codes,
    close: () => new Promise<void>((r) => { server.closeAllConnections?.(); server.close(() => r()); }),
    /** What the user's browser would carry back after a successful login. */
    issueCode(user: FakeUser, o: { nonce: string; challenge: string; redirectUri: string; scope?: string }) {
      const code = rand(); codes.set(code, { user, nonce: o.nonce, challenge: o.challenge, redirectUri: o.redirectUri, scope: o.scope ?? "openid profile email" }); return code;
    },
    /** Make a user able to act on a resource (the fake's stand-in for policies). */
    grant(sub: string, resource: string, scopes: string[]) { (grants.get(sub) ?? grants.set(sub, new Map()).get(sub)!).set(resource, scopes); },
    /** A valid access token for a user (as if they had logged in). */
    accessTokenFor(user: FakeUser) { const t = rand(); accessTokens.set(t, { user, clientId: CLIENT_ID }); return t; },
  };
}
export type Fake = Awaited<ReturnType<typeof startFake>>;

export const alice: FakeUser = { sub: "u-alice", name: "Alice", email: "alice@test.dev", realmRoles: ["user", "manager"], clientRoles: ["editor"], groups: ["/eng"] };
export const bob: FakeUser = { sub: "u-bob", name: "Bob", email: "bob@test.dev" };
