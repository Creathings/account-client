import type { JWTPayload } from "jose";
import type { SsoClient } from "./client";
import { ProtectionApiError, SsoError, TokenVerificationError } from "./errors";
import type { Permission, ResourceDescriptor, ResourceInput } from "./types";

export interface UmaAuthorization { permissions: Permission[]; claims: JWTPayload }
export type Need = { resource: string; scope?: string };
export type AuthorizeResult =
  | ({ ok: true } & UmaAuthorization)
  | { ok: false; status: 400 | 401 | 404; error: string; /** Value for the `WWW-Authenticate` header (401 only). */ challenge?: string };

interface UmaConfig { resource_registration_endpoint: string; permission_endpoint: string }

/**
 * The **resource server** side of UMA. Register what you protect, then enforce it:
 * no token → `401` + a permission ticket; a valid RPT that grants the scope → proceed.
 * Needs a confidential client with authorization services enabled at the SSO server.
 */
export class ResourceServer {
  #config?: Promise<UmaConfig>;
  #cache?: { at: number; list: ResourceDescriptor[] };

  constructor(readonly client: SsoClient, readonly options: { realm?: string; resourceCacheTtlMs?: number } = {}) {}

  /* ───────────── Protection API ───────────── */

  async #cfg(): Promise<UmaConfig> {
    if (!this.client.isConfidential) throw new SsoError("A resource server needs a client secret", "invalid_config");
    return (this.#config ??= this.client.fetch(`${this.client.options.issuer}/.well-known/uma2-configuration`)
      .then(async (r) => {
        if (r.ok) return (await r.json()) as UmaConfig;
        const base = this.client.options.issuer;
        return { resource_registration_endpoint: `${base}/uma/resource_set`, permission_endpoint: `${base}/uma/permission` };
      })
      .catch((e) => { this.#config = undefined; throw e; }));
  }

  async #call(url: string, init: { method?: string; body?: unknown } = {}): Promise<Response> {
    const r = await this.client.fetch(url, {
      method: init.method ?? "GET",
      headers: { ...this.client.clientAuth(), ...(init.body !== undefined && { "content-type": "application/json" }) },
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
    });
    if (!r.ok) {
      const j = (await r.json().catch(() => ({}))) as { error?: string; error_description?: string; message?: string };
      throw new ProtectionApiError(j.error_description ?? j.message ?? j.error ?? `Protection API returned ${r.status}`, j.error ?? "protection_api_error", r.status);
    }
    return r;
  }

  #body(i: Partial<ResourceInput>) {
    return { name: i.name, displayName: i.displayName, type: i.type, uris: i.uris, resource_scopes: i.scopes, owner: i.owner, ownerManagedAccess: i.ownerManagedAccess };
  }

  async registerResource(input: ResourceInput): Promise<{ id: string }> {
    const c = await this.#cfg();
    const r = await this.#call(c.resource_registration_endpoint, { method: "POST", body: this.#body(input) });
    this.#cache = undefined;
    return { id: ((await r.json()) as { _id: string })._id };
  }

  async listResources(filter: { name?: string; exactName?: boolean; type?: string; owner?: string; uri?: string } = {}): Promise<ResourceDescriptor[]> {
    const c = await this.#cfg();
    const q = new URLSearchParams({ deep: "true", ...Object.fromEntries(Object.entries(filter).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)])) });
    return (await (await this.#call(`${c.resource_registration_endpoint}?${q}`)).json()) as ResourceDescriptor[];
  }

  async getResource(id: string): Promise<ResourceDescriptor> {
    const c = await this.#cfg();
    return (await (await this.#call(`${c.resource_registration_endpoint}/${encodeURIComponent(id)}`)).json()) as ResourceDescriptor;
  }

  async updateResource(id: string, input: ResourceInput): Promise<void> {
    const c = await this.#cfg();
    await this.#call(`${c.resource_registration_endpoint}/${encodeURIComponent(id)}`, { method: "PUT", body: this.#body(input) });
    this.#cache = undefined;
  }

  async deleteResource(id: string): Promise<void> {
    const c = await this.#cfg();
    await this.#call(`${c.resource_registration_endpoint}/${encodeURIComponent(id)}`, { method: "DELETE" });
    this.#cache = undefined;
  }

  async findByName(name: string): Promise<ResourceDescriptor | undefined> {
    return (await this.listResources({ name, exactName: true }))[0];
  }

  /** A permission ticket: hand it to the client in a `401` challenge so it can ask the SSO server for access. */
  async createTicket(perms: { resourceId: string; scopes?: string[] }[]): Promise<string> {
    const c = await this.#cfg();
    const r = await this.#call(c.permission_endpoint, { method: "POST", body: perms.map((p) => ({ resource_id: p.resourceId, resource_scopes: p.scopes ?? [] })) });
    return ((await r.json()) as { ticket: string }).ticket;
  }

  /* ───────────── Enforcement ───────────── */

  /** Verify an RPT locally (signature via JWKS, issuer, audience = this client, expiry) and return what it grants. */
  async verifyRpt(token: string): Promise<UmaAuthorization> {
    const claims = await this.client.verifyJwt<JWTPayload & { authorization?: { permissions?: Permission[] } }>(token, { audience: this.client.options.clientId });
    return { claims, permissions: claims.authorization?.permissions ?? [] };
  }

  async #resolve(nameOrId: string): Promise<ResourceDescriptor | undefined> {
    const ttl = this.options.resourceCacheTtlMs ?? 15_000;
    const look = (l: ResourceDescriptor[]) => l.find((r) => r._id === nameOrId) ?? l.find((r) => r.name === nameOrId);
    if (this.#cache && Date.now() - this.#cache.at < ttl) { const hit = look(this.#cache.list); if (hit) return hit; }
    this.#cache = { at: Date.now(), list: await this.listResources() };
    return look(this.#cache.list);
  }

  /**
   * Framework-agnostic enforcement. Pass the request's `Authorization` header and what is needed.
   * On `ok: false` with status 401, send `challenge` as the `WWW-Authenticate` header.
   */
  async authorize(authorization: string | null | undefined, need: Need): Promise<AuthorizeResult> {
    const resource = await this.#resolve(need.resource);
    if (!resource) return { ok: false, status: 404, error: "unknown_resource" };
    if (need.scope && !resource.resource_scopes.includes(need.scope)) return { ok: false, status: 400, error: "unknown_scope" };

    const token = /^Bearer\s+(.+)$/i.exec(authorization ?? "")?.[1];
    if (token) {
      try {
        const auth = await this.verifyRpt(token);
        if (auth.permissions.some((p) => p.rsid === resource._id && (!need.scope || p.scopes?.includes(need.scope)))) return { ok: true, ...auth };
      } catch (e) {
        if (!(e instanceof TokenVerificationError)) throw e; // invalid / expired / foreign token → just challenge again
      }
    }
    const ticket = await this.createTicket([{ resourceId: resource._id, scopes: need.scope ? [need.scope] : [] }]);
    return { ok: false, status: 401, error: "permission_required", challenge: `UMA realm="${this.options.realm ?? this.client.options.clientId}", as_uri="${this.client.options.issuer}", ticket="${ticket}"` };
  }

  /**
   * Wrap a Fetch-API route handler (Next.js route handlers, Hono, Bun, Workers…) so it only runs for permitted requests.
   * `need` may be a function of the request, e.g. to take the resource name from the URL.
   */
  protect<A extends unknown[]>(
    need: Need | ((req: Request, ...rest: A) => Need | Promise<Need>),
    handler: (req: Request, uma: UmaAuthorization, ...rest: A) => Response | Promise<Response>,
  ): (req: Request, ...rest: A) => Promise<Response> {
    return async (req, ...rest) => {
      const n = typeof need === "function" ? await need(req, ...rest) : need;
      const r = await this.authorize(req.headers.get("authorization"), n);
      if (r.ok) return handler(req, { permissions: r.permissions, claims: r.claims }, ...rest);
      return new Response(JSON.stringify({ error: r.error }), { status: r.status, headers: { "content-type": "application/json", ...(r.challenge && { "www-authenticate": r.challenge }) } });
    };
  }
}
