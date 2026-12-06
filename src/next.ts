import { cookies } from "next/headers";
import { notFound, redirect } from "next/navigation";
import type { SsoClient } from "./client";
import { hasAnyRole, type RoleSpec } from "./claims";
import { createAuth, type AuthOptions, type Session } from "./web";

/**
 * Next.js (App Router) integration.
 *
 * ```ts
 * // lib/sso.ts
 * export const sso = createNextAuth(client, { secret: process.env.SESSION_SECRET!, basePath: "/api/auth" });
 * // app/api/auth/[...sso]/route.ts
 * export const { GET, POST } = sso.handlers;
 * // any server component / route handler
 * const session = await sso.requireSession("/dashboard");
 * ```
 */
export function createNextAuth(client: SsoClient, options: AuthOptions) {
  const core = createAuth(client, options);
  const handle = async (req: Request) => (await core.handler(req)) ?? new Response("Not found", { status: 404 });

  async function getSession(): Promise<Session | null> {
    return core.getSession((await cookies()).toString());
  }

  /** Returns the session, or redirects to the login page (and back to `returnTo` afterwards). */
  async function requireSession(returnTo?: string): Promise<Session> {
    const s = await getSession();
    if (!s) redirect(`${core.loginPath}${returnTo ? `?returnTo=${encodeURIComponent(returnTo)}` : ""}`);
    return s;
  }

  /** Like requireSession, and also requires one of the roles (a string = realm role). Others get `forbidden` or a 404. */
  async function requireRole(roles: RoleSpec | RoleSpec[], opts: { returnTo?: string; forbidden?: string } = {}): Promise<Session> {
    const s = await requireSession(opts.returnTo);
    if (!hasAnyRole(s.claims, ...(Array.isArray(roles) ? roles : [roles]))) { if (opts.forbidden) redirect(opts.forbidden); notFound(); }
    return s;
  }

  return { core, handlers: { GET: handle, POST: handle }, getSession, requireSession, requireRole, accessToken: core.accessToken };
}

export type { Session } from "./web";
