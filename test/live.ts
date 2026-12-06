/**
 * Live integration test: drives a REAL SSO server using only this library.
 *
 *   # in the SSO server project: seed the demo data and start the server (rate limiting off for the test)
 *   ADMIN_PASSWORD='…' npm run seed:demo        # prints OIDC_CLIENT_ID / OIDC_CLIENT_SECRET
 *   DISABLE_RATE_LIMIT=true npm start
 *   # here:
 *   OIDC_CLIENT_ID=… OIDC_CLIENT_SECRET=… npm run test:live
 *
 * It plays the browser by calling the SSO login API directly, because the library is server-side code.
 */
import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  ResourceServer, SsoClient, TokenError, TokenVerificationError, UmaClient, UmaDeniedError,
  clientRoles, hasClientRole, hasRealmRole, parseChallenge, type LoginResult,
} from "../src";

const ISSUER = process.env.OIDC_ISSUER ?? "http://localhost:3000/api/auth";
const CLIENT_ID = process.env.OIDC_CLIENT_ID!, CLIENT_SECRET = process.env.OIDC_CLIENT_SECRET!;
const REDIRECT = `${process.env.APP_URL ?? "http://127.0.0.1:4000"}/api/auth/callback`;
const PW = "Demo-Pass-123!";
if (!CLIENT_ID || !CLIENT_SECRET) { console.error("Set OIDC_CLIENT_ID and OIDC_CLIENT_SECRET (printed by `npm run seed:demo` in the SSO server)."); process.exit(2); }

let pass = 0, fail = 0;
const ok = (name: string, cond: unknown, detail = "") => { cond ? pass++ : fail++; console.log(`${cond ? "PASS" : "FAIL"}  ${name}${detail ? "  → " + detail.slice(0, 140) : ""}`); };
/** Flip a character in the middle of the signature (the last base64url char can carry padding bits and be a no-op). */
const tamper = (t: string) => { const [h, p, sig] = t.split("."); return `${h}.${p}.${sig!.slice(0, 20)}${sig![20] === "A" ? "B" : "A"}${sig!.slice(21)}`; };
const rejects = async (p: Promise<unknown>) => p.then(() => null, (e) => e);

const client = new SsoClient({ issuer: ISSUER, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, redirectUri: REDIRECT, postLogoutRedirectUri: REDIRECT.replace("/api/auth/callback", "/") });
const origin = new URL(ISSUER).origin;

/** What the SSO login + consent pages do, performed with plain HTTP calls. */
async function browserLogin(email: string, o: { scopes?: string[]; prompt?: string } = {}): Promise<LoginResult> {
  const jar: Record<string, string> = {};
  const call = async (url: string, init: RequestInit & { json?: unknown } = {}) => {
    const headers: Record<string, string> = { origin, ...(Object.keys(jar).length && { cookie: Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ") }) };
    if (init.json !== undefined) headers["content-type"] = "application/json";
    const r = await fetch(url.startsWith("http") ? url : origin + url, { method: init.json !== undefined ? "POST" : "GET", redirect: "manual", headers, body: init.json !== undefined ? JSON.stringify(init.json) : undefined });
    for (const c of r.headers.getSetCookie()) { const [kv] = c.split(";"); const [k, ...v] = kv!.split("="); jar[k!] = v.join("="); }
    const text = await r.text(); let json: { url?: string } | null = null; try { json = JSON.parse(text); } catch { /* html */ }
    return { status: r.status, json, location: r.headers.get("location") };
  };
  const { url, transaction } = await client.createAuthorizationRequest({ scopes: o.scopes, prompt: o.prompt });
  const a = await call(url);
  const loginPage = a.json?.url ?? a.location!;
  let next = (await call("/api/auth/sign-in/email", { json: { email, password: PW, oauth_query: loginPage.split("?")[1] } })).json?.url!;
  if (next.startsWith("/consent")) next = (await call("/api/auth/oauth2/consent", { json: { accept: true, oauth_query: next.split("?")[1] } })).json?.url!;
  return client.handleCallback(new URL(next), transaction);
}

async function main() {
  // ───────── login ─────────
  const bob = await browserLogin("bob@demo.test"), alice = await browserLogin("alice@demo.test");
  ok("login: handleCallback verifies the real ID token", !!bob.claims.sub && bob.claims.iss === ISSUER, Object.keys(bob.claims).join());
  ok("profile: name and email are there even though this server keeps them out of the ID token", bob.profile.email === "bob@demo.test" && bob.profile.name === "Bob Demo" && bob.claims.email === undefined, `claims.email=${bob.claims.email}`);
  ok("login: ID token is for this client and this issuer", bob.claims.aud === CLIENT_ID && bob.claims.iss === ISSUER);
  ok("claims: realm role from a group/role mapper", hasRealmRole(bob.claims, "manager") && !hasRealmRole(alice.claims, "manager"));
  ok("claims: this client's roles incl. composite (editor ⊃ viewer)", clientRoles(bob.claims, CLIENT_ID).sort().join() === "editor,viewer" && hasClientRole(bob.claims, CLIENT_ID, "editor") && !hasClientRole(alice.claims, CLIENT_ID, "editor"));
  ok("claims: per-client mapper (tenant) reaches the ID token and UserInfo", bob.claims.tenant === "acme" && bob.userinfo?.tenant === "acme", String(bob.claims.tenant));
  ok("UserInfo subject matches the ID token", bob.userinfo?.sub === bob.claims.sub);
  ok("tokens: expiry is populated", (bob.tokens.expiresAt ?? 0) > Date.now() / 1000);
  const again = await browserLogin("bob@demo.test");
  ok("a second login works (consent remembered)", again.claims.sub === bob.claims.sub);

  // ───────── verification ─────────
  ok("verifyJwt accepts the provider's own token", !!(await client.verifyJwt(bob.tokens.idToken!)).sub);
  const wrongAud = await rejects(client.verifyJwt(bob.tokens.idToken!, { audience: "someone-else" }));
  ok("verifyJwt rejects a token for another audience", wrongAud instanceof TokenVerificationError, wrongAud?.message);
  ok("verifyJwt rejects a tampered signature", (await rejects(client.verifyJwt(tamper(bob.tokens.idToken!)))) instanceof TokenVerificationError);

  // ───────── introspect / revoke / refresh ─────────
  const tmp = await browserLogin("alice@demo.test");
  ok("introspect: active access token", (await client.introspect(tmp.tokens.accessToken)).active === true);
  await client.revoke(tmp.tokens.accessToken, "access_token");
  ok("revoke: the token is no longer active", (await client.introspect(tmp.tokens.accessToken)).active === false);

  const withRefresh = await browserLogin("bob@demo.test", { scopes: ["openid", "profile", "email", "offline_access"], prompt: "consent" });
  ok("offline_access yields a refresh token", !!withRefresh.tokens.refreshToken, `refresh=${!!withRefresh.tokens.refreshToken}`);
  if (withRefresh.tokens.refreshToken) {
    const r = await client.refresh(withRefresh.tokens.refreshToken);
    ok("refresh: returns a new access token", !!r.accessToken && r.accessToken !== withRefresh.tokens.accessToken && !!r.refreshToken);
    ok("refresh: the new access token works at UserInfo", (await client.userInfo(r.accessToken)).sub === bob.claims.sub);
  }
  const cc = await rejects(client.clientCredentials());
  ok("client credentials fail cleanly when the client lacks that grant", cc instanceof TokenError, cc?.message);

  // ───────── logout URL ─────────
  const lo = new URL((await client.logoutUrl({ idTokenHint: bob.tokens.idToken }))!);
  ok("logoutUrl points at the provider with id_token_hint and client_id", lo.pathname.endsWith("/oauth2/end-session") && lo.searchParams.get("client_id") === CLIENT_ID && !!lo.searchParams.get("id_token_hint"));

  // ───────── UMA: resource server ─────────
  const rs = new ResourceServer(client, { realm: "live-test", resourceCacheTtlMs: 0 });
  const uma = new UmaClient(client);
  const all = await rs.listResources();
  ok("Protection API: lists the seeded resources", ["invoice-1001", "invoice-1002", "invoice-1003", "alice-notes"].every((n) => all.some((r) => r.name === n)), all.map((r) => r.name).join());
  const inv = (await rs.findByName("invoice-1001"))!, notes = (await rs.findByName("alice-notes"))!;
  ok("Protection API: descriptors carry scopes and ownership", inv.resource_scopes.sort().join() === "approve,edit,view" && notes.ownerManagedAccess === true && !!notes.owner?.id);

  const { id: tmpId } = await rs.registerResource({ name: "live-temp", type: "temp", scopes: ["a", "b"] });
  ok("Protection API: register + read", (await rs.getResource(tmpId)).resource_scopes.sort().join() === "a,b");
  await rs.updateResource(tmpId, { name: "live-temp", type: "temp", scopes: ["a", "b", "c"] });
  ok("Protection API: update", (await rs.getResource(tmpId)).resource_scopes.length === 3);
  await rs.deleteResource(tmpId);
  ok("Protection API: delete", (await rejects(rs.getResource(tmpId))) !== null);

  // ───────── UMA: requesting party ─────────
  const bobRpt = await uma.requestPermissions({ subjectToken: bob.tokens.accessToken, audience: CLIENT_ID, permissions: ["invoice-1001#view,edit,approve"] });
  ok("UMA: Bob (editor + manager) gets view, edit and approve", bobRpt.permissions[0]?.scopes?.sort().join() === "approve,edit,view", JSON.stringify(bobRpt.permissions));
  const aliceRpt = await uma.requestPermissions({ subjectToken: alice.tokens.accessToken, audience: CLIENT_ID, permissions: ["invoice-1001#view,edit,approve"] });
  ok("UMA: Alice gets only what policy allows (view)", aliceRpt.permissions[0]?.scopes?.join() === "view", JSON.stringify(aliceRpt.permissions));
  const denied = await rejects(uma.requestPermissions({ subjectToken: alice.tokens.accessToken, audience: CLIENT_ID, permissions: ["invoice-1001#approve"] }));
  ok("UMA: a fully denied request throws UmaDeniedError(not_authorized)", denied instanceof UmaDeniedError && denied.reason === "not_authorized", denied?.message);
  ok("UMA: decide()", (await uma.decide({ subjectToken: bob.tokens.accessToken, audience: CLIENT_ID, permissions: ["invoice-1002#approve"] })) === true && (await uma.decide({ subjectToken: alice.tokens.accessToken, audience: CLIENT_ID, permissions: ["invoice-1002#edit"] })) === false);
  ok("UMA: list() returns the permitted scopes", (await uma.list({ subjectToken: alice.tokens.accessToken, audience: CLIENT_ID, permissions: ["alice-notes"] }))[0]?.scopes?.sort().join() === "read,write");
  ok("UMA: the owner has full access to an owner-managed resource", (await uma.requestPermissions({ subjectToken: alice.tokens.accessToken, audience: CLIENT_ID, permissions: ["alice-notes"] })).permissions.length === 1);

  const ticket = await rs.createTicket([{ resourceId: notes._id, scopes: ["read"] }]);
  const submitted = await rejects(uma.requestPermissions({ subjectToken: bob.tokens.accessToken, ticket }));
  ok("UMA: a denied ticket on an owner-managed resource submits an access request", submitted instanceof UmaDeniedError && submitted.reason === "request_submitted", submitted?.message);

  // ───────── UMA: RPT verification at the resource server ─────────
  const v = await rs.verifyRpt(bobRpt.token);
  ok("ResourceServer.verifyRpt validates the RPT's signature, issuer and audience", v.permissions[0]?.rsname === "invoice-1001" && v.claims.sub === bob.claims.sub);
  ok("…and the RPT can be introspected with the client's credentials", ((await client.introspect(bobRpt.token)) as { active: boolean; authorization?: unknown }).active === true);
  const forged = await rejects(rs.verifyRpt(tamper(bobRpt.token)));
  ok("…and a tampered RPT is rejected", forged instanceof TokenVerificationError);

  // ───────── UMA: the whole dance over HTTP ─────────
  const handler = rs.protect((req) => { const u = new URL(req.url); return { resource: u.pathname.slice(1), scope: u.searchParams.get("scope") ?? "view" }; },
    (_req, auth) => Response.json({ ok: true, user: auth.claims.sub, granted: auth.permissions.map((p) => `${p.rsname}:${p.scopes?.join("+")}`) }));
  const server = http.createServer(async (req, res) => {
    const r = await handler(new Request(`http://api.local${req.url}`, { headers: Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k, String(v)])) }));
    res.writeHead(r.status, Object.fromEntries(r.headers)); res.end(await r.text());
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const api = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  try {
    const raw = await fetch(`${api}/invoice-1001?scope=edit`);
    const ch = parseChallenge(raw.headers.get("www-authenticate"));
    ok("API without a token: 401 + UMA challenge with a ticket", raw.status === 401 && !!ch?.ticket && ch.asUri === ISSUER, raw.headers.get("www-authenticate") ?? "");

    const good = await uma.fetch(`${api}/invoice-1001?scope=edit`, { subjectToken: bob.tokens.accessToken });
    ok("uma.fetch: Bob edits an invoice (401 → ticket → RPT → 200)", good.status === 200 && (await good.json()).user === bob.claims.sub);
    const before = Date.now();
    const cached = await uma.fetch(`${api}/invoice-1001?scope=edit`, { subjectToken: bob.tokens.accessToken });
    ok("uma.fetch: second call reuses the cached RPT", cached.status === 200 && Date.now() - before < 1000);
    const view = await uma.fetch(`${api}/invoice-1002?scope=view`, { subjectToken: alice.tokens.accessToken });
    ok("uma.fetch: Alice may view", view.status === 200);
    const noEdit = await rejects(uma.fetch(`${api}/invoice-1002?scope=edit`, { subjectToken: alice.tokens.accessToken }));
    ok("uma.fetch: Alice may not edit → UmaDeniedError", noEdit instanceof UmaDeniedError && noEdit.reason === "not_authorized", noEdit?.message);
    const mine = await uma.fetch(`${api}/alice-notes?scope=write`, { subjectToken: alice.tokens.accessToken });
    ok("uma.fetch: the owner writes her own resource", mine.status === 200);
    const bobNotes = await rejects(uma.fetch(`${api}/alice-notes?scope=read`, { subjectToken: bob.tokens.accessToken }));
    ok("uma.fetch: Bob on Alice's notes → request submitted to the owner", bobNotes instanceof UmaDeniedError && bobNotes.reason === "request_submitted", bobNotes?.message);
    ok("API: unknown resource is a 404", (await fetch(`${api}/ghost?scope=view`)).status === 404);
  } finally { server.closeAllConnections(); server.close(); }

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
}
main().catch((e) => { console.error("CRASH", e); process.exit(2); });
