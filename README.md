# @creathings/account-client

Client library for the SSO server. It gives your app:

- **Login** with OpenID Connect (authorization code + PKCE), with full verification of the ID token
- **Sessions, refresh and logout** (including logout at the SSO server), for any runtime that speaks `Request`/`Response`
- **Roles and groups** from claims, including per-client roles
- **UMA 2.0**, both sides: ask for permissions as an app, or enforce them as a resource server
- **Adapters** for Next.js (App Router), Express, and NestJS

TypeScript, ESM + CJS, one dependency (`jose`), Node 18.17+. It is plain OIDC underneath, so most of it works with any
standards-compliant provider; the UMA parts and role claims target this SSO server.

```bash
npm install @creathings/account-client        # or: npm install ../@creathings/account-client
```

## Register the client first

In the SSO admin console create a client whose **redirect URI** is where you'll mount the callback
(for local development choose *Native / local development* and use `http://127.0.0.1:PORT/...`). Copy the client ID and secret.
For UMA, also tick **Allow the UMA grant**, and enable **Authorization** on a confidential client that acts as a resource server.

## Next.js (App Router)

```ts
// lib/sso.ts
import { SsoClient } from "@creathings/account-client";
import { createNextAuth } from "@creathings/account-client/next";

export const client = new SsoClient({
  issuer: process.env.OIDC_ISSUER!,            // e.g. https://sso.example.com/api/auth
  clientId: process.env.OIDC_CLIENT_ID!,
  clientSecret: process.env.OIDC_CLIENT_SECRET!,   // omit for public clients
  redirectUri: `${process.env.APP_URL}/api/auth/callback`,
  postLogoutRedirectUri: `${process.env.APP_URL}/`,
});

export const sso = createNextAuth(client, {
  secret: process.env.SESSION_SECRET!,         // ≥ 32 chars: openssl rand -base64 32
  basePath: "/api/auth",
  defaultReturnTo: "/dashboard",
});
```

```ts
// app/api/auth/[...sso]/route.ts      → /api/auth/login, /callback, /logout, /session
import { sso } from "@/lib/sso";
export const { GET, POST } = sso.handlers;
```

```tsx
// any server component
const session = await sso.requireSession("/dashboard");   // redirects to login if needed
const admin   = await sso.requireRole("manager");          // realm role; or { client: "my-app", role: "editor" }
<p>Hello {session.profile.name}</p>
```

Link to `/api/auth/login` (optionally `?returnTo=/somewhere`) and `/api/auth/logout`.

## Express

```ts
import { createExpressAuth } from "@creathings/account-client/express";

const sso = createExpressAuth(client, { secret, basePath: "/auth", defaultReturnTo: "/me" });
app.use(sso.routes);    // /auth/login, /auth/callback, /auth/logout, /auth/session
app.use(sso.session);   // req.sso is the session or null (typed)

app.get("/me", sso.requireLogin(), (req, res) => res.json(req.sso!.profile));
app.get("/admin", sso.requireRole("admin"), handler);
```

## NestJS

Install NestJS alongside the client library:

```bash
npm install @creathings/account-client @nestjs/common
```

Register the module with your OIDC client and session options. The module provides `/auth/login`, `/auth/callback`, `/auth/logout`, and `/auth/session` routes.

```ts
// app.module.ts
import { Module } from "@nestjs/common";
import { SsoModule } from "@creathings/account-client/nest";

@Module({
  imports: [SsoModule.forRoot({
    client: {
      issuer: process.env.OIDC_ISSUER!,
      clientId: process.env.OIDC_CLIENT_ID!,
      clientSecret: process.env.OIDC_CLIENT_SECRET!,
      redirectUri: `${process.env.APP_URL}/auth/callback`,
      postLogoutRedirectUri: `${process.env.APP_URL}/`,
    },
    auth: {
      secret: process.env.SESSION_SECRET!,
      defaultReturnTo: "/dashboard",
    },
  })],
})
export class AppModule {}
```

Protect controllers with the auth guard and access the session with `@SsoSession()` or the user profile with `@SsoUser()`:

```ts
import { Controller, Get, UseGuards } from "@nestjs/common";
import { SsoAuthGuard, SsoSession, SsoUser, type Session } from "@creathings/account-client/nest";

@Controller("account")
@UseGuards(SsoAuthGuard)
export class AccountController {
  @Get()
  account(@SsoSession() session: Session, @SsoUser() user: Session["profile"]) {
    return { id: session.id, name: user.name, email: user.email };
  }
}
```

Use `@RequireRoles()` with `SsoRoleGuard` for role-based access. Strings are realm roles; `{ client, role }` targets a client role.

```ts
import { Controller, Get, UseGuards } from "@nestjs/common";
import { RequireRoles, SsoRoleGuard } from "@creathings/account-client/nest";

@Controller("admin")
@UseGuards(SsoRoleGuard)
export class AdminController {
  @Get()
  @RequireRoles("admin", { client: "my-app", role: "editor" })
  list() { return { ok: true }; }
}
```

For configuration supplied by another Nest provider, use `SsoModule.forRootAsync({ imports, inject, useFactory })`. The factory returns the same `{ client, auth, resourceServer? }` object accepted by `forRoot()`.

UMA-protected handlers use `@UmaProtect()` and `SsoUmaGuard`. The request's `uma` property contains the granted permissions and verified claims.

```ts
import { Controller, Get, Req, UseGuards } from "@nestjs/common";
import { SsoUmaGuard, UmaProtect } from "@creathings/account-client/nest";
import type { Request } from "express";

@Controller("invoices")
@UseGuards(SsoUmaGuard)
export class InvoiceController {
  @Get(":id")
  @UmaProtect((request) => ({ resource: request.params.id, scope: "view" }))
  invoice(@Req() request: Request & { uma?: { permissions: unknown[]; claims: unknown } }) {
    return request.uma;
  }
}
```

`SsoAuthGuard` returns `401` for unauthenticated requests, `SsoRoleGuard` returns `401` or `403`, and `SsoUmaGuard` preserves the UMA `WWW-Authenticate` challenge when access is denied. The NestJS adapter uses the existing `createAuth` session store; pass `auth.store` for a shared production store.

## Any other framework (Hono, Bun, Workers, …)

`createAuth(client, options)` works on the Fetch API: `auth.handler(request)` returns a `Response` for `/login`, `/callback`,
`/logout`, `/session` under `basePath` (or `null`, so you can fall through), and `auth.getSession(request)` reads the session.

## The low-level API

If you want to own sessions and cookies, use `SsoClient` directly:

```ts
const { url, transaction } = await client.createAuthorizationRequest({ returnTo: "/x" });
// store `transaction` (signed cookie / server session), redirect the user to `url` …
const { tokens, claims, profile, userinfo } = await client.handleCallback(callbackUrl, transaction);
```

`handleCallback` checks `state`, exchanges the code with the PKCE verifier, and verifies the ID token's signature,
issuer, audience, expiry and nonce. Other methods: `refresh`, `revoke`, `introspect`, `userInfo`, `clientCredentials`,
`serviceToken` (cached), `verifyJwt`, `logoutUrl`.

> **`claims` vs `profile`.** This SSO server keeps `name` and `email` out of the ID token and serves them from UserInfo.
> `profile` merges UserInfo underneath the verified ID-token claims, so `profile.name` and `profile.email` always work,
> and the token wins on conflicts. Use `profile` for display, roles and groups.

## Roles and groups

```ts
import { hasRealmRole, hasClientRole, hasAnyRole, clientRoles, groups, inGroup } from "@creathings/account-client";

hasRealmRole(session.profile, "manager");
hasClientRole(session.profile, "my-app", "editor");
hasAnyRole(session.profile, "admin", { client: "my-app", role: "editor" });   // string = realm role
```

Roles are read from the token at sign-in, so a role change takes effect after the user signs in again.

## UMA 2.0

UMA lets your app ask the SSO server *"may this user do X to resource Y?"*, with resources, policies and owner-managed
sharing configured centrally.

### As the resource server (the API that protects things)

```ts
import { ResourceServer } from "@creathings/account-client";
export const rs = new ResourceServer(client, { realm: "my-api" });     // confidential client, authorization enabled

await rs.registerResource({ name: "invoice-1001", type: "invoice", scopes: ["view", "edit"] });
await rs.registerResource({ name: "alice-notes", scopes: ["read"], owner: "alice@acme.com", ownerManagedAccess: true });

// Fetch-API route handler (Next.js, Hono, Bun, …). Responds 401 + a permission ticket when access isn't proven.
export const GET = rs.protect(
  async (req, ctx: { params: Promise<{ name: string }> }) => ({ resource: (await ctx.params).name, scope: "view" }),
  (req, uma, ctx) => Response.json({ for: uma.claims.sub, granted: uma.permissions }),
);

// Express:  app.get("/api/:name", sso.umaProtect(rs, (req) => ({ resource: req.params.name, scope: "view" })), handler);
// Anything else: const r = await rs.authorize(req.headers.authorization, { resource, scope });  // → ok | status + challenge
```

The RPT is verified locally (signature via JWKS, issuer, audience = your client id, expiry), with no call to the SSO server per request.
The Protection API methods are `registerResource`, `listResources`, `getResource`, `updateResource`, `deleteResource`,
`findByName`, `createTicket`.

### As the requesting app (the one that calls such an API)

```ts
import { UmaClient, UmaDeniedError } from "@creathings/account-client";
const uma = new UmaClient(client);                       // this client needs "Allow the UMA grant"
const token = sso.accessToken(session);                  // the user's access token

// 1. the easy way: a fetch() that handles 401 → ticket → RPT → retry, and caches the RPT
try {
  const res = await uma.fetch("https://api.example.com/invoice-1001?scope=edit", { subjectToken: token });
} catch (e) {
  if (e instanceof UmaDeniedError && e.reason === "request_submitted") { /* the owner was asked to approve */ }
}

// 2. or ask directly
const rpt = await uma.requestPermissions({ subjectToken: token, audience: "api-client-id", permissions: ["invoice-1001#view,edit"] });
await uma.decide({ subjectToken: token, audience, permissions: ["invoice-1001#edit"] });   // true / false
await uma.list({ subjectToken: token, audience });                                          // what is permitted
```

A partly permitted request returns a token for the permitted scopes only; nothing permitted throws `UmaDeniedError`
(`reason: "not_authorized"`, or `"request_submitted"` when a ticket for an owner-managed resource sent a request to its owner).

## Service accounts

```ts
const token = await client.serviceToken(["read:invoices"]);   // client-credentials, cached until shortly before expiry
```
The client needs the client-credentials grant, and the scopes must be allowed at the SSO server.

## Sessions in production

`createAuth` keeps sessions in memory by default (`MemorySessionStore`): fine for development and one server instance. For
anything else pass your own store:

```ts
const store: SessionStore = {
  get: async (id) => JSON.parse((await redis.get(`sess:${id}`)) ?? "null") ?? undefined,
  set: async (id, s, ttl) => void (await redis.set(`sess:${id}`, JSON.stringify(s), "EX", ttl)),
  delete: async (id) => void (await redis.del(`sess:${id}`)),
};
createNextAuth(client, { secret, store });
```

Sessions hold tokens, so encrypt the store at rest if it leaves your process.

## Errors

All thrown on purpose and extend `SsoError` (`.code`, `.status`): `AuthorizationError` (provider redirected with an error),
`StateMismatchError`, `TokenError` (token endpoint refused), `TokenVerificationError`, `UmaDeniedError` (`.reason`),
`ProtectionApiError`. The login handler turns them into a redirect to `errorRedirect?error=…`.

## Security notes

- PKCE (S256), `state` and `nonce` on every login; the transaction cookie is HMAC-signed and expires in 10 minutes.
- `returnTo` accepts only same-site relative paths, which prevents open redirects.
- Discovery's `issuer` must equal your configured issuer; callbacks carrying a different `iss` are rejected.
- Session cookies are `HttpOnly; SameSite=Lax` (and `Secure` when the redirect URI is https). Session ids are 256-bit random.
- `decode()` does **not** verify: only use it for tokens you verify elsewhere.
- Keep the client secret on the server. Never ship it to a browser.

## Development

```bash
npm install
npm run typecheck && npm test         # ~116 tests against an in-process fake provider
npm run build                          # dist/ (ESM + CJS + .d.ts)
npm run test:live                      # drives a real SSO server, see the header of test/live.ts
```
