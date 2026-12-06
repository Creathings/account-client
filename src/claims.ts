import type { SsoClaims } from "./types";

type C = Pick<SsoClaims, "realm_access" | "resource_access" | "groups"> | Record<string, unknown>;

/** Realm-wide roles (`realm_access.roles`). */
export const realmRoles = (c: C): string[] => ((c as SsoClaims).realm_access?.roles ?? []).slice();

/** Roles defined by one client (`resource_access[clientId].roles`). */
export const clientRoles = (c: C, clientId: string): string[] => ((c as SsoClaims).resource_access?.[clientId]?.roles ?? []).slice();

/** Every client role the user holds, keyed by client id. */
export const allClientRoles = (c: C): Record<string, string[]> =>
  Object.fromEntries(Object.entries((c as SsoClaims).resource_access ?? {}).map(([k, v]) => [k, v.roles ?? []]));

/** Group paths such as `/engineering/backend`. */
export const groups = (c: C): string[] => (Array.isArray((c as SsoClaims).groups) ? ((c as SsoClaims).groups as string[]).slice() : []);

export const hasRealmRole = (c: C, role: string): boolean => realmRoles(c).includes(role);
export const hasClientRole = (c: C, clientId: string, role: string): boolean => clientRoles(c, clientId).includes(role);
export const inGroup = (c: C, path: string): boolean => groups(c).includes(path);

/** True if the user holds at least one of the roles. A string is a realm role; `{ client, role }` is a client role. */
export type RoleSpec = string | { client: string; role: string };
export function hasAnyRole(c: C, ...roles: RoleSpec[]): boolean {
  return roles.some((r) => (typeof r === "string" ? hasRealmRole(c, r) : hasClientRole(c, r.client, r.role)));
}
export function hasAllRoles(c: C, ...roles: RoleSpec[]): boolean {
  return roles.every((r) => hasAnyRole(c, r));
}
