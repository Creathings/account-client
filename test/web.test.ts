import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MemorySessionStore, createAuth, parseCookies, safeReturnTo, SsoError, type Auth, type AuthOptions } from "../src";
import { alice, startFake, type Fake, type FakeUser } from "./fake-provider";
import { makeClient, SECRET } from "./helpers";

const APP = "http://127.0.0.1:4000";
let f: Fake;
beforeAll(async () => { f = await startFake(); });
afterAll(() => f.close());

/** A tiny browser: keeps cookies and talks to the auth handler directly. */
function browser(auth: Auth) {
  const jar: Record<string, string> = {};
  const call = async (path: string) => {
    const req = new Request(APP + path, { headers: Object.keys(jar).length ? { cookie: Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ") } : {} });
    const res = (await auth.handler(req)) ?? new Response("not ours", { status: 404 });
    for (const c of res.headers.getSetCookie()) { const [kv] = c.split(";"); const [k, ...v] = kv!.split("="); if (/Max-Age=0/i.test(c)) delete jar[k!]; else jar[k!] = decodeURIComponent(v.join("=")); }
    return res;
  };
  /** Log in via the real redirect flow; returns the callback response. */
  async function signIn(user: FakeUser = alice, o: { returnTo?: string } = {}) {
    const login = await call(`/auth/login${o.returnTo ? `?returnTo=${encodeURIComponent(o.returnTo)}` : ""}`);
    const q = new URL(login.headers.get("location")!).searchParams;
    const code = f.issueCode(user, { nonce: q.get("nonce")!, challenge: q.get("code_challenge")!, redirectUri: q.get("redirect_uri")!, scope: q.get("scope")! });
    return call(`/auth/callback?code=${code}&state=${q.get("state")}`);
  }
  const cookieHeader = () => Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ");
  return { jar, call, signIn, cookieHeader };
}
const mk = (o: Partial<AuthOptions> = {}, client = makeClient(f)) => createAuth(client, { secret: SECRET, ...o });

describe("configuration", () => {
  it("requires a strong secret", () => { expect(() => createAuth(makeClient(f), { secret: "short" })).toThrow(SsoError); });
  it("shares the in-memory store between instances (Next.js bundles code more than once)", async () => {
    const a = new MemorySessionStore("t"), b = new MemorySessionStore("t");
    a.set("k", { id: "k" } as never, 60); expect((await b.get("k"))?.id).toBe("k");
  });
  it("memory store honours the ttl", async () => {
    const s = new MemorySessionStore("ttl"); s.set("k", { id: "k" } as never, -1); expect(await s.get("k")).toBeUndefined();
  });
});

describe("helpers", () => {
  it("parses cookies, decoding values", () => { expect(parseCookies("a=1; b=x%20y; bad")).toEqual({ a: "1", b: "x y" }); expect(parseCookies(null)).toEqual({}); });
  it("only allows same-site relative returnTo paths", () => {
    for (const ok of ["/", "/a/b?c=d"]) expect(safeReturnTo(ok)).toBe(ok);
    for (const bad of ["//evil.com", "/\\evil.com", "https://evil.com", "javascript:alert(1)", "", undefined, 5, "/a\r\nSet-Cookie: x=y"]) expect(safeReturnTo(bad)).toBeUndefined();
  });
});

describe("login", () => {
  it("redirects to the provider and sets a signed, HttpOnly transaction cookie", async () => {
    const b = browser(mk()); const r = await b.call("/auth/login");
    expect(r.status).toBe(307);
    expect(r.headers.get("location")!.startsWith(`${f.issuer}/oauth2/authorize?`)).toBe(true);
    const c = r.headers.getSetCookie()[0]!;
    expect(c).toMatch(/^sso_tx=/); expect(c).toMatch(/HttpOnly/); expect(c).toMatch(/SameSite=Lax/); expect(c).not.toMatch(/Secure/);
  });
  it("marks cookies Secure when the redirect URI is https", async () => {
    const r = await browser(mk({}, makeClient(f, { redirectUri: "https://app.example.com/auth/callback" }))).call("/auth/login");
    expect(r.headers.getSetCookie()[0]).toMatch(/Secure/);
  });
  it("drops unsafe returnTo values (open-redirect protection)", async () => {
    const b = browser(mk({ defaultReturnTo: "/home" }));
    for (const bad of ["https://evil.com", "//evil.com", "/\\evil.com"]) {
      const cb = await b.signIn(alice, { returnTo: bad });
      expect(cb.headers.get("location")).toBe(`${APP}/home`);
    }
  });
});

describe("callback & session", () => {
  it("logs in, creates a session cookie, and sends the user to returnTo", async () => {
    const auth = mk(); const b = browser(auth); const cb = await b.signIn(alice, { returnTo: "/dashboard" });
    expect(cb.status).toBe(307); expect(cb.headers.get("location")).toBe(`${APP}/dashboard`);
    const sid = cb.headers.getSetCookie().find((c) => c.startsWith("sid="))!;
    expect(sid).toMatch(/HttpOnly/); expect(sid).toMatch(/SameSite=Lax/);
    const s = await auth.getSession(b.cookieHeader());
    expect(s?.claims).toMatchObject({ sub: alice.sub, email: alice.email }); expect(s?.tokens.accessToken).toBeTruthy();
    expect(b.jar.sso_tx).toBeUndefined(); // the transaction cookie is cleared
  });
  it("uses defaultReturnTo when none was given", async () => {
    expect((await browser(mk({ defaultReturnTo: "/profile" })).signIn()).headers.get("location")).toBe(`${APP}/profile`);
  });
  it("getSession accepts a Request or a cookie header, and returns null without one", async () => {
    const auth = mk(); const b = browser(auth); await b.signIn();
    expect(await auth.getSession(new Request(APP, { headers: { cookie: b.cookieHeader() } }))).not.toBeNull();
    expect(await auth.getSession(null)).toBeNull(); expect(await auth.getSession("sid=unknown")).toBeNull();
  });
  it("GET /session reports identity and roles, but never tokens", async () => {
    const b = browser(mk()); await b.signIn();
    const j = await (await b.call("/auth/session")).json();
    expect(j).toMatchObject({ authenticated: true, user: { sub: alice.sub }, roles: { realm: ["user", "manager"] }, groups: ["/eng"] });
    expect(JSON.stringify(j)).not.toMatch(/access_?token|id_?token|refresh/i);
    expect(await (await browser(mk()).call("/auth/session")).json()).toEqual({ authenticated: false });
  });
  it("session.profile has name/email even if the ID token doesn't", async () => {
    const m = await startFake({ minimalIdToken: true });
    try {
      const auth = createAuth(makeClient(m), { secret: SECRET });
      const jar: Record<string, string> = {};
      const call = async (p: string) => { const r = (await auth.handler(new Request(APP + p, { headers: { cookie: Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ") } })))!; for (const c of r.headers.getSetCookie()) { const [kv] = c.split(";"); const [k, ...v] = kv!.split("="); jar[k!] = decodeURIComponent(v.join("=")); } return r; };
      const q = new URL((await call("/auth/login")).headers.get("location")!).searchParams;
      await call(`/auth/callback?code=${m.issueCode(alice, { nonce: q.get("nonce")!, challenge: q.get("code_challenge")!, redirectUri: q.get("redirect_uri")!, scope: q.get("scope")! })}&state=${q.get("state")}`);
      const s = (await auth.getSession(Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ")))!;
      expect(s.claims.email).toBeUndefined(); expect(s.profile).toMatchObject({ name: "Alice", email: alice.email });
      expect(await (await call("/auth/session")).json()).toMatchObject({ user: { name: "Alice", email: alice.email } });
    } finally { await m.close(); }
  });
  it("calls onLogin", async () => {
    let seen = ""; await browser(mk({ onLogin: (s) => { seen = s.claims.sub!; } })).signIn(); expect(seen).toBe(alice.sub);
  });
  it("sessions expire", async () => {
    const auth = mk({ sessionMaxAgeSec: 1 }); const b = browser(auth); await b.signIn();
    expect(await auth.getSession(b.cookieHeader())).not.toBeNull();
    await new Promise((r) => setTimeout(r, 1100));
    expect(await auth.getSession(b.cookieHeader())).toBeNull();
  });
});

describe("callback failures redirect home with ?error= and never create a session", () => {
  const err = (r: Response) => decodeURIComponent(new URL(r.headers.get("location")!).searchParams.get("error") ?? "");
  it("no transaction cookie", async () => {
    const r = await browser(mk()).call("/auth/callback?code=x&state=y");
    expect(r.status).toBe(307); expect(err(r)).toMatch(/expired/);
    expect(r.headers.getSetCookie().some((c) => c.startsWith("sid="))).toBe(false);
  });
  it("forged state", async () => {
    const b = browser(mk()); await b.call("/auth/login");
    expect(err(await b.call("/auth/callback?code=x&state=forged"))).toMatch(/expired|tampered/);
  });
  it("a tampered transaction cookie (bad signature)", async () => {
    const b = browser(mk()); await b.call("/auth/login");
    const [body] = b.jar.sso_tx!.split("."); b.jar.sso_tx = `${body}.AAAA`;
    expect(err(await b.call("/auth/callback?code=x&state=y"))).toMatch(/expired/);
  });
  it("a transaction cookie signed with a different secret", async () => {
    const other = browser(mk({ secret: "y".repeat(40) })); await other.call("/auth/login");
    const b = browser(mk()); b.jar.sso_tx = other.jar.sso_tx!;
    expect(err(await b.call("/auth/callback?code=x&state=y"))).toMatch(/expired/);
  });
  it("the provider reports an error", async () => {
    const b = browser(mk()); const login = await b.call("/auth/login");
    const state = new URL(login.headers.get("location")!).searchParams.get("state");
    expect(err(await b.call(`/auth/callback?error=access_denied&error_description=Nope&state=${state}`))).toBe("Nope");
  });
});

describe("logout", () => {
  it("ends the local session, revokes the refresh token, and goes to the provider's end-session endpoint", async () => {
    const auth = mk({ scopes: ["openid", "offline_access"] }); const b = browser(auth); await b.signIn();
    const sess = (await auth.getSession(b.cookieHeader()))!; expect(sess.tokens.refreshToken).toBeTruthy();
    const r = await b.call("/auth/logout");
    const loc = new URL(r.headers.get("location")!);
    expect(loc.pathname.endsWith("/oauth2/end-session")).toBe(true); expect(loc.searchParams.get("id_token_hint")).toBe(sess.tokens.idToken);
    expect(f.refreshTokens.has(sess.tokens.refreshToken!)).toBe(false);
    expect(await auth.getSession(b.cookieHeader())).toBeNull(); expect(b.jar.sid).toBeUndefined();
  });
  it("without a session it just goes home", async () => {
    const r = await browser(mk()).call("/auth/logout");
    expect(r.headers.get("location")).toBe(`${APP}/`);
  });
});

describe("token refresh", () => {
  let short: Fake;
  beforeAll(async () => { short = await startFake({ accessTokenTtl: 1 }); });
  afterAll(() => short.close());
  const setup = (opts: Partial<AuthOptions> = {}) => {
    const auth = createAuth(makeClient(short, { scopes: ["openid", "offline_access"] }), { secret: SECRET, ...opts });
    const b = { jar: "" as string };
    return {
      auth, login: async () => {
        const br = (() => { const jar: Record<string, string> = {}; return { jar, call: async (p: string) => { const res = (await auth.handler(new Request(APP + p, { headers: { cookie: Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ") } })))!; for (const c of res.headers.getSetCookie()) { const [kv] = c.split(";"); const [k, ...v] = kv!.split("="); jar[k!] = decodeURIComponent(v.join("=")); } return res; } }; })();
        const l = await br.call("/auth/login"); const q = new URL(l.headers.get("location")!).searchParams;
        const code = short.issueCode(alice, { nonce: q.get("nonce")!, challenge: q.get("code_challenge")!, redirectUri: q.get("redirect_uri")!, scope: q.get("scope")! });
        await br.call(`/auth/callback?code=${code}&state=${q.get("state")}`);
        b.jar = `sid=${br.jar.sid}`; return b.jar;
      }
    };
  };
  it("refreshes an expiring access token transparently", async () => {
    const { auth, login } = setup(); const cookie = await login();
    const before = (await auth.store.get(cookie.slice(4)))!.tokens.accessToken;
    const s = await auth.getSession(cookie);
    expect(s!.tokens.accessToken).not.toBe(before);
    expect(s!.tokens.idToken).toBeTruthy(); // the ID token (needed for logout) survives
  });
  it("concurrent requests trigger a single refresh", async () => {
    const { auth, login } = setup(); const cookie = await login();
    const n = () => short.calls.filter((c) => (c.body as Record<string, string>)?.grant_type === "refresh_token").length, before = n();
    await Promise.all([auth.getSession(cookie), auth.getSession(cookie), auth.getSession(cookie)]);
    expect(n() - before).toBe(1);
  });
  it("a refresh the provider rejects ends the session", async () => {
    const { auth, login } = setup(); const cookie = await login();
    short.refreshTokens.clear();
    expect(await auth.getSession(cookie)).toBeNull();
    expect(await auth.store.get(cookie.slice(4))).toBeUndefined();
  });
  it("accessToken() refuses an expired token it cannot refresh", async () => {
    const auth = mk();
    const fresh = { tokens: { accessToken: "a", tokenType: "Bearer", expiresAt: Math.floor(Date.now() / 1000) + 60 } } as never;
    const stale = { tokens: { accessToken: "a", tokenType: "Bearer", expiresAt: Math.floor(Date.now() / 1000) - 5 } } as never;
    expect(auth.accessToken(fresh)).toBe("a");
    expect(() => auth.accessToken(stale)).toThrowError(expect.objectContaining({ code: "token_expired" }));
  });
});

describe("routing", () => {
  it("returns null for paths that aren't ours, so frameworks can fall through", async () => {
    const auth = mk();
    for (const p of ["/", "/other", "/auth", "/auth/unknown", "/authx/login"]) expect(await auth.handler(new Request(APP + p))).toBeNull();
  });
  it("supports a custom base path and cookie names", async () => {
    const auth = mk({ basePath: "/api/sso", cookieName: "myapp_sid", txCookieName: "myapp_tx" });
    const r = await auth.handler(new Request(APP + "/api/sso/login"));
    expect(r!.headers.getSetCookie()[0]).toMatch(/^myapp_tx=/);
  });
});
