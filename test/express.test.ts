import express from "express";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ResourceServer, UmaClient, parseChallenge } from "../src";
import { createExpressAuth } from "../src/express";
import { alice, bob, CLIENT_ID, startFake, type Fake, type FakeUser } from "./fake-provider";
import { SECRET, makeClient } from "./helpers";

let f: Fake, server: Server, base: string, rs: ResourceServer, uma: UmaClient;
beforeAll(async () => {
  f = await startFake();
  const port = await new Promise<number>((resolve) => { const s = express().listen(0, "127.0.0.1", () => { resolve((s.address() as AddressInfo).port); s.close(); }); });
  const client = makeClient(f, { redirectUri: `http://127.0.0.1:${port}/auth/callback`, postLogoutRedirectUri: `http://127.0.0.1:${port}/` });
  const sso = createExpressAuth(client, { secret: SECRET, basePath: "/auth", defaultReturnTo: "/me" });
  rs = new ResourceServer(client, { realm: "demo", resourceCacheTtlMs: 0 });
  uma = new UmaClient(client);
  await rs.registerResource({ name: "report", scopes: ["view"] });
  f.grant(alice.sub, "report", ["view"]);

  const app = express();
  app.use(sso.routes);
  app.use(sso.session);
  app.get("/", (_q, r) => void r.send("public"));
  app.get("/me", sso.requireLogin(), (q, r) => void r.json({ sub: q.sso?.claims.sub }));
  app.get("/managers", sso.requireRole("manager"), (_q, r) => void r.json({ ok: true }));
  app.get("/editors", sso.requireRole({ client: CLIENT_ID, role: "editor" }), (_q, r) => void r.json({ ok: true }));
  app.get("/admins", sso.requireRole("admin", { client: "x", role: "y" }), (_q, r) => void r.json({ ok: true }));
  app.get("/api/:name", sso.umaProtect(rs, (q) => ({ resource: String(q.params.name), scope: "view" })), (q, r) => void r.json({ granted: q.uma?.permissions.map((p) => p.rsname) }));
  app.use(((err, _q, r, _n) => void r.status(500).json({ error: String(err) })) as express.ErrorRequestHandler);
  server = await new Promise<Server>((r) => { const s = app.listen(port, "127.0.0.1", () => r(s)); });
  base = `http://127.0.0.1:${port}`;
});
afterAll(async () => { server.closeAllConnections(); await new Promise((r) => server.close(r)); await f.close(); });

async function loginAs(user: FakeUser, returnTo?: string) {
  const jar: Record<string, string> = {};
  const hold = (r: Response) => r.headers.getSetCookie().forEach((c) => { const [kv] = c.split(";"); const [k, ...v] = kv!.split("="); if (/Max-Age=0/i.test(c)) delete jar[k!]; else jar[k!] = v.join("="); });
  const cookie = () => Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ");
  const login = await fetch(`${base}/auth/login${returnTo ? `?returnTo=${encodeURIComponent(returnTo)}` : ""}`, { redirect: "manual" }); hold(login);
  const q = new URL(login.headers.get("location")!).searchParams;
  const code = f.issueCode(user, { nonce: q.get("nonce")!, challenge: q.get("code_challenge")!, redirectUri: q.get("redirect_uri")!, scope: q.get("scope")! });
  const cb = await fetch(`${base}/auth/callback?code=${code}&state=${q.get("state")}`, { redirect: "manual", headers: { cookie: cookie() } }); hold(cb);
  return { cb, get: (p: string, h: Record<string, string> = {}) => fetch(base + p, { redirect: "manual", headers: { cookie: cookie(), ...h } }) };
}

describe("Express adapter", () => {
  it("mounts login/callback and lets other routes through", async () => {
    const { cb } = await loginAs(alice);
    expect(cb.status).toBe(307); expect(cb.headers.get("location")).toBe(`${base}/me`);
    expect(await (await fetch(base + "/")).text()).toBe("public");
    expect((await fetch(base + "/auth/nope")).status).toBe(404);
  });
  it("sets multiple cookies correctly (session + cleared transaction)", async () => {
    const { cb } = await loginAs(alice);
    const cookies = cb.headers.getSetCookie();
    expect(cookies.some((c) => c.startsWith("sid="))).toBe(true); expect(cookies.some((c) => c.startsWith("sso_tx=") && /Max-Age=0/.test(c))).toBe(true);
  });
  it("honours returnTo", async () => { expect((await loginAs(alice, "/managers")).cb.headers.get("location")).toBe(`${base}/managers`); });

  it("requireLogin: loads the session, redirects browsers, and answers APIs with 401", async () => {
    const u = await loginAs(alice);
    expect(await (await u.get("/me")).json()).toEqual({ sub: alice.sub });
    const anon = await fetch(base + "/me", { redirect: "manual" });
    expect(anon.status).toBe(302); expect(anon.headers.get("location")).toBe("/auth/login?returnTo=%2Fme");
    const api = await fetch(base + "/me", { redirect: "manual", headers: { accept: "application/json" } });
    expect(api.status).toBe(401);
  });
  it("requireRole: realm roles, client roles, and 403 otherwise", async () => {
    const a = await loginAs(alice), b = await loginAs(bob);
    expect((await a.get("/managers")).status).toBe(200); expect((await a.get("/editors")).status).toBe(200);
    expect((await b.get("/managers")).status).toBe(403); expect((await b.get("/editors")).status).toBe(403);
    expect((await a.get("/admins")).status).toBe(403);
    expect((await fetch(base + "/managers", { redirect: "manual" })).status).toBe(302);
  });
  it("umaProtect: challenge, then access with an RPT, with the resource taken from the route", async () => {
    const r = await fetch(base + "/api/report");
    expect(r.status).toBe(401); expect(parseChallenge(r.headers.get("www-authenticate"))?.ticket).toBeTruthy();
    const ok = await uma.fetch(`${base}/api/report`, { subjectToken: f.accessTokenFor(alice) });
    expect(ok.status).toBe(200); expect(await ok.json()).toEqual({ granted: ["report"] });
    expect((await fetch(base + "/api/ghost")).status).toBe(404);
  });
  it("logout clears the session and heads to the provider", async () => {
    const u = await loginAs(alice);
    const out = await u.get("/auth/logout");
    expect(out.status).toBe(307); expect(out.headers.get("location")).toContain("/oauth2/end-session");
    expect(out.headers.getSetCookie().some((c) => c.startsWith("sid=") && /Max-Age=0/.test(c))).toBe(true);
  });
});
