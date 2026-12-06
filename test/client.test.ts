import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SsoClient, AuthorizationError, SsoError, StateMismatchError, TokenError, TokenVerificationError } from "../src";
import { alice, CLIENT_ID, startFake, type Fake } from "./fake-provider";
import { REDIRECT, fullLogin, loginAt, makeClient, sha256 } from "./helpers";

let f: Fake;
beforeAll(async () => { f = await startFake(); });
afterAll(() => f.close());

/** A client whose token responses are rewritten, to simulate a malicious or buggy provider. */
function tampering(mutate: (idToken: string) => Promise<string>) {
  return makeClient(f, {
    fetch: async (u, init) => {
      const r = await fetch(u as string, init);
      if (!String(u).endsWith("/oauth2/token")) return r;
      const j = await r.json();
      if (j.id_token) j.id_token = await mutate(j.id_token);
      return new Response(JSON.stringify(j), { status: r.status, headers: { "content-type": "application/json" } });
    },
  });
}

describe("configuration & discovery", () => {
  it("requires issuer, clientId and redirectUri", () => {
    expect(() => new SsoClient({ issuer: "", clientId: "a", redirectUri: "b" })).toThrow(SsoError);
  });
  it("caches the discovery document", async () => {
    const c = makeClient(f);
    const before = f.calls.filter((x) => x.path.endsWith("openid-configuration")).length;
    await c.discovery(); await c.discovery();
    expect(f.calls.filter((x) => x.path.endsWith("openid-configuration")).length - before).toBe(1);
  });
  it("tolerates a trailing slash on the issuer", async () => {
    await expect(makeClient(f, { issuer: f.issuer + "/" }).discovery()).resolves.toMatchObject({ issuer: f.issuer });
  });
  it("rejects a discovery document whose issuer differs (mix-up protection)", async () => {
    const c = makeClient(f, { fetch: async (u, i) => { const r = await fetch(u as string, i); const j = await r.json(); return new Response(JSON.stringify({ ...j, issuer: "https://evil.example" })); } });
    await expect(c.discovery()).rejects.toMatchObject({ code: "issuer_mismatch" });
  });
  it("explains an unreachable server", async () => {
    await expect(new SsoClient({ issuer: "http://127.0.0.1:1/api/auth", clientId: "a", redirectUri: REDIRECT }).discovery()).rejects.toThrow();
  });
});

describe("createAuthorizationRequest", () => {
  it("builds a PKCE (S256) authorization-code request with state and nonce", async () => {
    const { url, transaction: tx } = await makeClient(f).createAuthorizationRequest({ returnTo: "/dash", prompt: "consent", loginHint: "a@b.c" });
    const q = new URL(url).searchParams;
    expect(url.startsWith(`${f.issuer}/oauth2/authorize?`)).toBe(true);
    expect(Object.fromEntries(q)).toMatchObject({ response_type: "code", client_id: CLIENT_ID, redirect_uri: REDIRECT, scope: "openid profile email", code_challenge_method: "S256", prompt: "consent", login_hint: "a@b.c" });
    expect(q.get("code_challenge")).toBe(sha256(tx.codeVerifier));
    expect(q.get("state")).toBe(tx.state); expect(q.get("nonce")).toBe(tx.nonce);
    expect(tx.codeVerifier.length).toBeGreaterThanOrEqual(43); // RFC 7636 minimum
    expect(tx.returnTo).toBe("/dash");
  });
  it("uses fresh randomness every time", async () => {
    const c = makeClient(f);
    const [a, b] = [await c.createAuthorizationRequest(), await c.createAuthorizationRequest()];
    expect(new Set([a.transaction.state, b.transaction.state, a.transaction.nonce, b.transaction.nonce, a.transaction.codeVerifier, b.transaction.codeVerifier]).size).toBe(6);
  });
  it("honours custom scopes", async () => {
    const { url } = await makeClient(f, { scopes: ["openid", "offline_access"] }).createAuthorizationRequest();
    expect(new URL(url).searchParams.get("scope")).toBe("openid offline_access");
  });
});

describe("handleCallback", () => {
  it("exchanges the code, verifies the ID token and loads UserInfo", async () => {
    const c = makeClient(f);
    const r = await fullLogin(f, c, alice);
    expect(r.claims).toMatchObject({ sub: alice.sub, email: alice.email, name: "Alice" });
    expect(r.tokens.accessToken).toBeTruthy(); expect(r.tokens.expiresAt).toBeGreaterThan(Date.now() / 1000);
    expect(r.userinfo).toMatchObject({ sub: alice.sub });
  });
  it("hands back returnTo", async () => {
    const c = makeClient(f); const l = await loginAt(f, c, alice, { returnTo: "/x" });
    expect((await c.handleCallback(l.params, l.transaction)).returnTo).toBe("/x");
  });
  it("accepts a URL, a query string or an object", async () => {
    const c = makeClient(f);
    for (const wrap of [(p: URLSearchParams) => new URL(`${REDIRECT}?${p}`), (p: URLSearchParams) => `${REDIRECT}?${p}`, (p: URLSearchParams) => Object.fromEntries(p)]) {
      const l = await loginAt(f, c, alice);
      await expect(c.handleCallback(wrap(l.params), l.transaction)).resolves.toBeTruthy();
    }
  });
  it("codes are single use", async () => {
    const c = makeClient(f); const l = await loginAt(f, c, alice);
    await c.handleCallback(l.params, l.transaction);
    await expect(c.handleCallback(l.params, l.transaction)).rejects.toMatchObject({ code: "invalid_grant" });
  });
  it("rejects a wrong state (CSRF)", async () => {
    const c = makeClient(f); const l = await loginAt(f, c, alice);
    await expect(c.handleCallback(new URLSearchParams({ code: l.code, state: "forged" }), l.transaction)).rejects.toBeInstanceOf(StateMismatchError);
    await expect(c.handleCallback(new URLSearchParams({ code: l.code }), l.transaction)).rejects.toBeInstanceOf(StateMismatchError);
  });
  it("rejects an expired login transaction", async () => {
    const c = makeClient(f); const l = await loginAt(f, c, alice);
    await expect(c.handleCallback(l.params, { ...l.transaction, createdAt: l.transaction.createdAt - 3600 })).rejects.toMatchObject({ code: "state_expired" });
  });
  it("surfaces provider errors", async () => {
    const c = makeClient(f); const l = await loginAt(f, c, alice);
    await expect(c.handleCallback(new URLSearchParams({ error: "access_denied", error_description: "User said no", state: l.transaction.state }), l.transaction)).rejects.toThrow(AuthorizationError);
  });
  it("requires a code and a matching issuer parameter", async () => {
    const c = makeClient(f); const l = await loginAt(f, c, alice);
    await expect(c.handleCallback(new URLSearchParams({ state: l.transaction.state }), l.transaction)).rejects.toMatchObject({ code: "missing_code" });
    await expect(c.handleCallback(new URLSearchParams({ ...Object.fromEntries(l.params), iss: "https://evil" }), l.transaction)).rejects.toMatchObject({ code: "issuer_mismatch" });
  });
  it("fails the login when the PKCE verifier is wrong", async () => {
    const c = makeClient(f); const l = await loginAt(f, c, alice);
    await expect(c.handleCallback(l.params, { ...l.transaction, codeVerifier: "x".repeat(50) })).rejects.toThrow(/PKCE/);
  });
});

describe("profile (ID token + UserInfo)", () => {
  it("merges UserInfo under the ID token claims, so name/email work even when the ID token omits them", async () => {
    const m = await startFake({ minimalIdToken: true });
    try {
      const r = await fullLogin(m, makeClient(m), alice);
      expect(r.claims.email).toBeUndefined();
      expect(r.profile).toMatchObject({ sub: alice.sub, name: "Alice", email: alice.email, realm_access: { roles: ["user", "manager"] } });
    } finally { await m.close(); }
  });
  it("the verified ID token wins when both carry a claim", async () => {
    const c = makeClient(f, { fetch: async (u, i) => { const r = await fetch(u as string, i); return String(u).endsWith("/userinfo") ? new Response(JSON.stringify({ sub: alice.sub, name: "Imposter", extra: 1 })) : r; } });
    const r = await fullLogin(f, c, alice);
    expect(r.profile.name).toBe("Alice"); expect(r.profile.extra).toBe(1);
  });
  it("works without UserInfo (profile = claims)", async () => {
    const c = makeClient(f); const l = await loginAt(f, c, alice);
    const r = await c.handleCallback(l.params, l.transaction, { fetchUserInfo: false });
    expect(r.userinfo).toBeUndefined(); expect(r.profile).toMatchObject({ sub: alice.sub, email: alice.email });
  });
});

describe("ID token verification", () => {
  const claims = (nonce: string) => ({ sub: alice.sub, nonce });
  const attempt = async (c: SsoClient) => { const l = await loginAt(f, c, alice); return c.handleCallback(l.params, l.transaction); };
  const nonceOf = (t: string) => JSON.parse(Buffer.from(t.split(".")[1]!, "base64url").toString()).nonce as string;

  it("rejects a token signed with an unknown key", async () => {
    await expect(attempt(tampering(async (t) => f.sign(claims(nonceOf(t)), { key: "evil" })))).rejects.toBeInstanceOf(TokenVerificationError);
  });
  it("rejects the wrong audience", async () => {
    await expect(attempt(tampering(async (t) => f.sign(claims(nonceOf(t)), { aud: "someone-else" })))).rejects.toThrow(/"aud"/);
  });
  it("rejects the wrong issuer", async () => {
    await expect(attempt(tampering(async (t) => f.sign(claims(nonceOf(t)), { iss: "https://evil.example" })))).rejects.toThrow(/"iss"/);
  });
  it("rejects an expired token", async () => {
    await expect(attempt(tampering(async (t) => f.sign(claims(nonceOf(t)), { iat: 1000, exp: 2000 })))).rejects.toThrow(/exp/);
  });
  it("rejects a replayed token with the wrong nonce", async () => {
    await expect(attempt(tampering(async () => f.sign(claims("another-nonce"))))).rejects.toMatchObject({ code: "nonce_mismatch" });
  });
  it("rejects a response with no ID token", async () => {
    await expect(attempt(tampering(async () => ""))).rejects.toMatchObject({ code: "missing_id_token" });
  });
  it("rejects a UserInfo subject that differs from the ID token", async () => {
    const c = makeClient(f, { fetch: async (u, i) => { const r = await fetch(u as string, i); return String(u).endsWith("/userinfo") ? new Response(JSON.stringify({ sub: "someone-else" })) : r; } });
    await expect(attempt(c)).rejects.toMatchObject({ code: "sub_mismatch" });
  });
  it("verifyJwt accepts good tokens, and caches the JWKS", async () => {
    const c = makeClient(f); const before = f.state.jwksRequests;
    for (let i = 0; i < 4; i++) await expect(c.verifyJwt(await f.sign({ sub: "x" }))).resolves.toMatchObject({ sub: "x" });
    expect(f.state.jwksRequests - before).toBeLessThanOrEqual(1);
    await expect(c.verifyJwt(await f.sign({ sub: "x" }, { aud: "other" }))).rejects.toBeInstanceOf(TokenVerificationError);
    await expect(c.verifyJwt(await f.sign({ sub: "x" }, { aud: "other" }), { audience: "other" })).resolves.toBeTruthy();
    await expect(c.verifyJwt("not-a-jwt")).rejects.toBeInstanceOf(TokenVerificationError);
  });
});

describe("client authentication", () => {
  it("basic (default) works, including secrets with special characters", async () => { await expect(fullLogin(f, makeClient(f), alice)).resolves.toBeTruthy(); });
  it("client_secret_post works", async () => { await expect(fullLogin(f, makeClient(f, { clientAuthMethod: "post" }), alice)).resolves.toBeTruthy(); });
  it("a wrong secret is rejected", async () => {
    const c = makeClient(f, { clientSecret: "wrong" });
    const l = await loginAt(f, c, alice);
    await expect(c.handleCallback(l.params, l.transaction)).rejects.toMatchObject({ code: "invalid_client" });
  });
  it("public clients authenticate with client_id + PKCE only", async () => {
    const p = await startFake({ publicClient: true });
    try { const c = makeClient(p, { clientSecret: undefined }); const l = await loginAt(p, c, alice); await expect(c.handleCallback(l.params, l.transaction)).resolves.toBeTruthy(); }
    finally { await p.close(); }
  });
});

describe("refresh, service tokens, revoke, introspect, logout", () => {
  it("refreshes and keeps the new refresh token", async () => {
    const c = makeClient(f); const r = await fullLogin(f, c, alice, { scope: "openid offline_access" });
    expect(r.tokens.refreshToken).toBeTruthy();
    const t = await c.refresh(r.tokens.refreshToken!);
    expect(t.accessToken).not.toBe(r.tokens.accessToken); expect(t.refreshToken).toBeTruthy(); expect(t.refreshToken).not.toBe(r.tokens.refreshToken);
    await expect(c.refresh(r.tokens.refreshToken!)).rejects.toBeInstanceOf(TokenError); // rotated: old one is dead
  });
  it("keeps the old refresh token when the provider doesn't rotate", async () => {
    f.state.rotateRefresh = false;
    try { const c = makeClient(f); const r = await fullLogin(f, c, alice, { scope: "openid offline_access" }); expect((await c.refresh(r.tokens.refreshToken!)).refreshToken).toBe(r.tokens.refreshToken); }
    finally { f.state.rotateRefresh = true; }
  });
  it("client credentials, and a cached service token", async () => {
    const c = makeClient(f);
    expect((await c.clientCredentials(["read"])).accessToken).toBeTruthy();
    const n = () => f.calls.filter((x) => x.path === "/oauth2/token").length, before = n();
    const [a, b] = [await c.serviceToken(["svc"]), await c.serviceToken(["svc"])];
    expect(a).toBe(b); expect(n() - before).toBe(1);
  });
  it("client credentials need a secret", async () => { await expect(makeClient(f, { clientSecret: undefined }).clientCredentials()).rejects.toMatchObject({ code: "invalid_config" }); });
  it("introspects and revokes", async () => {
    const c = makeClient(f); const r = await fullLogin(f, c, alice);
    expect((await c.introspect(r.tokens.accessToken)).active).toBe(true);
    await c.revoke(r.tokens.accessToken, "access_token");
    expect((await c.introspect(r.tokens.accessToken)).active).toBe(false);
  });
  it("builds an RP-initiated logout URL", async () => {
    const u = new URL((await makeClient(f).logoutUrl({ idTokenHint: "abc", state: "s1" }))!);
    expect(u.pathname.endsWith("/oauth2/end-session")).toBe(true);
    expect(Object.fromEntries(u.searchParams)).toEqual({ id_token_hint: "abc", client_id: CLIENT_ID, post_logout_redirect_uri: "http://127.0.0.1:4000/", state: "s1" });
  });
  it("returns null when the provider has no end-session endpoint", async () => {
    const c = makeClient(f, { fetch: async (u, i) => { const r = await fetch(u as string, i); if (!String(u).includes("openid-configuration")) return r; const j = await r.json(); delete j.end_session_endpoint; return new Response(JSON.stringify(j)); } });
    expect(await c.logoutUrl()).toBeNull();
  });
});
