import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ProtectionApiError, ResourceServer, SsoError, UmaClient, UmaDeniedError, parseChallenge } from "../src";
import { alice, bob, CLIENT_ID, startFake, type Fake } from "./fake-provider";
import { makeClient } from "./helpers";

let f: Fake, rs: ResourceServer, uma: UmaClient, invoice: string, notes: string;
beforeAll(async () => {
  f = await startFake();
  const client = makeClient(f);
  rs = new ResourceServer(client, { realm: "shop", resourceCacheTtlMs: 0 });
  uma = new UmaClient(client);
  invoice = (await rs.registerResource({ name: "invoice-1", type: "invoice", scopes: ["view", "edit"] })).id;
  notes = (await rs.registerResource({ name: "alice-notes", scopes: ["read"], owner: alice.sub, ownerManagedAccess: true })).id;
  f.grant(alice.sub, "invoice-1", ["view", "edit"]);
  f.grant(bob.sub, "invoice-1", ["view"]);
});
afterAll(() => f.close());
const rptFor = (u: typeof alice, perms: string[]) => uma.requestPermissions({ subjectToken: f.accessTokenFor(u), audience: CLIENT_ID, permissions: perms }).then((r) => r.token);

describe("Protection API", () => {
  it("registers, reads, lists, updates and deletes resources", async () => {
    const { id } = await rs.registerResource({ name: "temp", type: "t", scopes: ["a"] });
    expect(await rs.getResource(id)).toMatchObject({ _id: id, name: "temp", resource_scopes: ["a"] });
    expect((await rs.listResources({ type: "t" })).map((r) => r._id)).toContain(id);
    expect((await rs.findByName("temp"))?._id).toBe(id);
    expect(await rs.findByName("nope")).toBeUndefined();
    await rs.updateResource(id, { name: "temp", scopes: ["a", "b"] });
    expect((await rs.getResource(id)).resource_scopes).toEqual(["a", "b"]);
    await rs.deleteResource(id);
    await expect(rs.getResource(id)).rejects.toBeInstanceOf(ProtectionApiError);
  });
  it("authenticates with the client's own credentials", async () => {
    await rs.listResources();
    expect(f.calls.filter((c) => c.path.startsWith("/uma/")).every((c) => String(c.headers.authorization).startsWith("Basic "))).toBe(true);
  });
  it("surfaces API errors with their status", async () => {
    await expect(rs.registerResource({ name: "" })).rejects.toMatchObject({ status: 400 });
  });
  it("needs a confidential client", async () => {
    await expect(new ResourceServer(makeClient(f, { clientSecret: undefined })).listResources()).rejects.toMatchObject({ code: "invalid_config" });
  });
  it("creates permission tickets", async () => {
    expect(await rs.createTicket([{ resourceId: invoice, scopes: ["view"] }])).toBeTruthy();
    await expect(rs.createTicket([{ resourceId: "missing" }])).rejects.toBeInstanceOf(ProtectionApiError);
  });
});

describe("verifyRpt", () => {
  it("accepts a real RPT and exposes its permissions", async () => {
    const a = await rs.verifyRpt(await rptFor(alice, ["invoice-1#view,edit"]));
    expect(a.permissions[0]).toMatchObject({ rsname: "invoice-1", scopes: ["view", "edit"] });
  });
  it("rejects tokens for another audience, with a bad signature, or expired", async () => {
    await expect(rs.verifyRpt(await f.sign({ authorization: { permissions: [] } }, { aud: "other-rs" }))).rejects.toMatchObject({ code: "invalid_token" });
    await expect(rs.verifyRpt(await f.sign({ authorization: { permissions: [] } }, { key: "evil" }))).rejects.toMatchObject({ code: "invalid_token" });
    await expect(rs.verifyRpt(await f.sign({ authorization: { permissions: [] } }, { iat: 1000, exp: 2000 }))).rejects.toMatchObject({ code: "invalid_token" });
  });
});

describe("authorize", () => {
  it("no token → 401 with a UMA challenge carrying a ticket", async () => {
    const r = await rs.authorize(undefined, { resource: "invoice-1", scope: "view" });
    expect(r).toMatchObject({ ok: false, status: 401, error: "permission_required" });
    const ch = parseChallenge((r as { challenge: string }).challenge)!;
    expect(ch).toMatchObject({ realm: "shop", asUri: f.issuer }); expect(ch.ticket).toBeTruthy();
  });
  it("a valid RPT that grants the scope is allowed", async () => {
    const r = await rs.authorize(`Bearer ${await rptFor(alice, ["invoice-1#edit"])}`, { resource: "invoice-1", scope: "edit" });
    expect(r.ok).toBe(true);
  });
  it("accepts the resource by id as well as by name", async () => {
    expect((await rs.authorize(`Bearer ${await rptFor(alice, ["invoice-1#view"])}`, { resource: invoice, scope: "view" })).ok).toBe(true);
  });
  it("an RPT lacking the scope is challenged again", async () => {
    const r = await rs.authorize(`Bearer ${await rptFor(bob, ["invoice-1#view"])}`, { resource: "invoice-1", scope: "edit" });
    expect(r).toMatchObject({ ok: false, status: 401 });
  });
  it("an RPT for a different resource is not enough", async () => {
    f.grant(alice.sub, "alice-notes", ["read"]);
    const r = await rs.authorize(`Bearer ${await rptFor(alice, ["alice-notes#read"])}`, { resource: "invoice-1", scope: "view" });
    expect(r.ok).toBe(false);
  });
  it("garbage and forged tokens are challenged, never trusted", async () => {
    for (const t of ["garbage", await f.sign({ authorization: { permissions: [{ rsid: invoice, rsname: "invoice-1", scopes: ["view", "edit"] }] } }, { key: "evil" })])
      expect(await rs.authorize(`Bearer ${t}`, { resource: "invoice-1", scope: "view" })).toMatchObject({ ok: false, status: 401 });
  });
  it("unknown resource → 404, unknown scope → 400", async () => {
    expect(await rs.authorize(undefined, { resource: "nope", scope: "view" })).toMatchObject({ ok: false, status: 404 });
    expect(await rs.authorize(undefined, { resource: "invoice-1", scope: "fly" })).toMatchObject({ ok: false, status: 400 });
  });
  it("without a scope, any permission on the resource suffices", async () => {
    expect((await rs.authorize(`Bearer ${await rptFor(bob, ["invoice-1#view"])}`, { resource: "invoice-1" })).ok).toBe(true);
  });
});

describe("protect (Fetch API wrapper)", () => {
  const mk = () => rs.protect((req) => ({ resource: new URL(req.url).searchParams.get("r")!, scope: "view" }), (_req, uma) => Response.json({ granted: uma.permissions.map((p) => p.rsname) }));
  it("runs the handler for permitted requests", async () => {
    const handler = mk();
    const res = await handler(new Request("http://x/?r=invoice-1", { headers: { authorization: `Bearer ${await rptFor(alice, ["invoice-1#view"])}` } }));
    expect(res.status).toBe(200); expect(await res.json()).toEqual({ granted: ["invoice-1"] });
  });
  it("answers 401 + WWW-Authenticate otherwise, and 404 for unknown resources", async () => {
    const handler = mk();
    const res = await handler(new Request("http://x/?r=invoice-1"));
    expect(res.status).toBe(401); expect(parseChallenge(res.headers.get("www-authenticate"))?.ticket).toBeTruthy();
    expect((await handler(new Request("http://x/?r=ghost"))).status).toBe(404);
  });
  it("passes extra arguments (e.g. Next.js route params) through", async () => {
    const h = rs.protect({ resource: "invoice-1", scope: "view" }, (_r, _u, ctx: { params: string }) => Response.json(ctx));
    const res = await h(new Request("http://x/", { headers: { authorization: `Bearer ${await rptFor(alice, ["invoice-1#view"])}` } }), { params: "p1" });
    expect(await res.json()).toEqual({ params: "p1" });
  });
});

describe("end to end over HTTP: UmaClient.fetch ⇄ a protected API", () => {
  let server: http.Server, base: string, hits = 0;
  beforeAll(async () => {
    const h = rs.protect((req) => ({ resource: new URL(req.url, "http://x").pathname.slice(1), scope: "view" }), (_r, uma) => { hits++; return Response.json({ ok: true, for: uma.claims.sub }); });
    server = http.createServer(async (req, res) => {
      const r = await h(new Request(`http://x${req.url}`, { headers: Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k, String(v)])) }));
      res.writeHead(r.status, Object.fromEntries(r.headers)); res.end(await r.text());
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); }));

  it("401 → ticket → RPT → retry succeeds, transparently", async () => {
    const res = await uma.fetch(`${base}/invoice-1`, { subjectToken: f.accessTokenFor(alice) });
    expect(res.status).toBe(200); expect(await res.json()).toEqual({ ok: true, for: alice.sub });
  });
  it("caches the RPT, so the second call needs no new token", async () => {
    const t = f.accessTokenFor(alice); const tokenCalls = () => f.calls.filter((c) => c.path === "/oauth2/token").length;
    await uma.fetch(`${base}/invoice-1`, { subjectToken: t });
    const before = tokenCalls();
    const res = await uma.fetch(`${base}/invoice-1`, { subjectToken: t });
    expect(res.status).toBe(200); expect(tokenCalls()).toBe(before);
  });
  it("cache: false always renegotiates", async () => {
    const nocache = new UmaClient(makeClient(f), { cache: false }); const t = f.accessTokenFor(alice);
    await nocache.fetch(`${base}/invoice-1`, { subjectToken: t });
    const before = f.calls.filter((c) => c.path === "/oauth2/token").length;
    await nocache.fetch(`${base}/invoice-1`, { subjectToken: t });
    expect(f.calls.filter((c) => c.path === "/oauth2/token").length - before).toBe(1);
  });
  it("the cache is per user", async () => {
    const res = await uma.fetch(`${base}/invoice-1`, { subjectToken: f.accessTokenFor(bob) });
    expect((await res.json()).for).toBe(bob.sub);
  });
  it("throws UmaDeniedError when the SSO server refuses", async () => {
    const stranger = { ...bob, sub: "u-stranger" };
    await expect(uma.fetch(`${base}/invoice-1`, { subjectToken: f.accessTokenFor(stranger) })).rejects.toBeInstanceOf(UmaDeniedError);
  });
  it("passes non-UMA failures through untouched", async () => {
    const res = await uma.fetch(`${base}/missing-resource`, { subjectToken: f.accessTokenFor(alice) });
    expect(res.status).toBe(404);
  });
});
