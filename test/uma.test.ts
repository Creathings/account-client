import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SsoError, UmaClient, UmaDeniedError, formatPermission, parseChallenge, UMA_GRANT } from "../src";
import { alice, bob, CLIENT_ID, startFake, type Fake } from "./fake-provider";
import { makeClient } from "./helpers";

let f: Fake, uma: UmaClient, rsId: string;
beforeAll(async () => {
  f = await startFake();
  uma = new UmaClient(makeClient(f));
  const r = await f.resources.set("r1", { _id: "r1", name: "invoice-1", type: "invoice", resource_scopes: ["view", "edit", "delete"] }).get("r1")!;
  rsId = r._id;
  f.resources.set("r2", { _id: "r2", name: "notes", resource_scopes: ["read"] });
  f.grant(alice.sub, "invoice-1", ["view", "edit"]);
  f.grant(alice.sub, "notes", ["read"]);
});
afterAll(() => f.close());
const sub = (u = alice) => f.accessTokenFor(u);

describe("helpers", () => {
  it("formats permissions in Keycloak's resource#scope syntax", () => {
    expect(formatPermission("a")).toBe("a");
    expect(formatPermission({ resource: "a" })).toBe("a");
    expect(formatPermission({ resource: "a", scopes: ["x", "y"] })).toBe("a#x,y");
  });
  it("parses UMA challenges", () => {
    expect(parseChallenge('UMA realm="shop", as_uri="https://sso/api/auth", ticket="abc.def"')).toEqual({ realm: "shop", asUri: "https://sso/api/auth", ticket: "abc.def" });
    expect(parseChallenge('uma ticket="t"')?.ticket).toBe("t");
    expect(parseChallenge('Bearer realm="x"')).toBeNull();
    expect(parseChallenge(null)).toBeNull();
    expect(parseChallenge("")).toBeNull();
  });
  it("exposes the grant type URN", () => { expect(UMA_GRANT).toBe("urn:ietf:params:oauth:grant-type:uma-ticket"); });
});

describe("requestPermissions", () => {
  it("returns an RPT with the granted permissions", async () => {
    const rpt = await uma.requestPermissions({ subjectToken: sub(), audience: CLIENT_ID, permissions: ["invoice-1#view"] });
    expect(rpt.token.split(".")).toHaveLength(3);
    expect(rpt.permissions).toEqual([{ rsid: rsId, rsname: "invoice-1", scopes: ["view"] }]);
    expect(rpt.expiresAt).toBeGreaterThan(Date.now() / 1000);
  });
  it("sends the right request", async () => {
    await uma.requestPermissions({ subjectToken: sub(), audience: "billing", permissions: [{ resource: "invoice-1", scopes: ["view", "edit"] }, "notes"] });
    const last = f.calls.filter((c) => c.path === "/oauth2/token").at(-1)!.body as Record<string, string>;
    expect(last).toMatchObject({ grant_type: UMA_GRANT, audience: "billing", permission: "invoice-1#view,edit notes" });
  });
  it("grants only what policies allow (partial grant)", async () => {
    const rpt = await uma.requestPermissions({ subjectToken: sub(), audience: CLIENT_ID, permissions: ["invoice-1#view,edit,delete"] });
    expect(rpt.permissions[0]!.scopes).toEqual(["view", "edit"]);
  });
  it("evaluates everything when no permission is named", async () => {
    const rpt = await uma.requestPermissions({ subjectToken: sub(), audience: CLIENT_ID });
    expect(rpt.permissions.map((p) => p.rsname).sort()).toEqual(["invoice-1", "notes"]);
  });
  it("throws UmaDeniedError(not_authorized) when nothing is granted", async () => {
    const e = await uma.requestPermissions({ subjectToken: sub(bob), audience: CLIENT_ID, permissions: ["invoice-1#view"] }).catch((x) => x);
    expect(e).toBeInstanceOf(UmaDeniedError); expect(e.reason).toBe("not_authorized"); expect(e.status).toBe(403);
  });
  it("reports when an access request was submitted to the owner", async () => {
    f.state.umaDenial = "request_submitted";
    try { await expect(uma.requestPermissions({ subjectToken: sub(bob), audience: CLIENT_ID, permissions: ["notes#read"] })).rejects.toMatchObject({ reason: "request_submitted" }); }
    finally { f.state.umaDenial = "not_authorized"; }
  });
  it("needs an audience or a ticket", async () => {
    await expect(uma.requestPermissions({ subjectToken: sub() })).rejects.toBeInstanceOf(SsoError);
  });
  it("other token errors are not mistaken for denials", async () => {
    await expect(uma.requestPermissions({ subjectToken: "bogus", audience: CLIENT_ID })).rejects.toMatchObject({ code: "invalid_grant" });
  });
});

describe("decide / list", () => {
  it("decide: true when permitted, false when denied", async () => {
    expect(await uma.decide({ subjectToken: sub(), audience: CLIENT_ID, permissions: ["invoice-1#view"] })).toBe(true);
    expect(await uma.decide({ subjectToken: sub(bob), audience: CLIENT_ID, permissions: ["invoice-1#view"] })).toBe(false);
    expect(await uma.decide({ subjectToken: sub(), audience: CLIENT_ID, permissions: ["invoice-1#delete"] })).toBe(false);
  });
  it("list: the permitted scopes, or [] when denied", async () => {
    expect(await uma.list({ subjectToken: sub(), audience: CLIENT_ID, permissions: ["invoice-1"] })).toEqual([{ rsid: rsId, rsname: "invoice-1", scopes: ["view", "edit"] }]);
    expect(await uma.list({ subjectToken: sub(bob), audience: CLIENT_ID })).toEqual([]);
  });
});
