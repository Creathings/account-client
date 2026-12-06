import { describe, expect, it } from "vitest";
import { allClientRoles, clientRoles, groups, hasAllRoles, hasAnyRole, hasClientRole, hasRealmRole, inGroup, realmRoles } from "../src";

const claims = { realm_access: { roles: ["user", "manager"] }, resource_access: { app1: { roles: ["editor", "viewer"] }, app2: { roles: ["admin"] } }, groups: ["/eng", "/eng/backend"] };

describe("claim helpers", () => {
  it("reads realm and client roles", () => {
    expect(realmRoles(claims)).toEqual(["user", "manager"]);
    expect(clientRoles(claims, "app1")).toEqual(["editor", "viewer"]);
    expect(clientRoles(claims, "nope")).toEqual([]);
    expect(allClientRoles(claims)).toEqual({ app1: ["editor", "viewer"], app2: ["admin"] });
  });
  it("is safe on missing claims", () => {
    expect(realmRoles({})).toEqual([]); expect(allClientRoles({})).toEqual({}); expect(groups({})).toEqual([]);
    expect(hasAnyRole({}, "x")).toBe(false);
  });
  it("returns copies, so callers can't mutate the token's claims", () => { realmRoles(claims).push("hacker"); expect(claims.realm_access.roles).toEqual(["user", "manager"]); });
  it("checks membership", () => {
    expect(hasRealmRole(claims, "manager")).toBe(true); expect(hasRealmRole(claims, "admin")).toBe(false);
    expect(hasClientRole(claims, "app2", "admin")).toBe(true); expect(hasClientRole(claims, "app1", "admin")).toBe(false);
    expect(inGroup(claims, "/eng/backend")).toBe(true); expect(inGroup(claims, "/sales")).toBe(false);
  });
  it("any / all with mixed realm and client roles", () => {
    expect(hasAnyRole(claims, "admin", { client: "app1", role: "editor" })).toBe(true);
    expect(hasAnyRole(claims, "admin", { client: "app1", role: "root" })).toBe(false);
    expect(hasAllRoles(claims, "manager", { client: "app2", role: "admin" })).toBe(true);
    expect(hasAllRoles(claims, "manager", "admin")).toBe(false);
  });
});
