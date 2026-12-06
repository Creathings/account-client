import { createHash } from "node:crypto";
import type { SsoClient } from "./client";
import { SsoError, TokenError, UmaDeniedError } from "./errors";
import type { Permission } from "./types";

export const UMA_GRANT = "urn:ietf:params:oauth:grant-type:uma-ticket";

/** `"invoice-1001"`, `"invoice-1001#view,edit"` or `{ resource, scopes }`. */
export type PermissionRequest = string | { resource: string; scopes?: string[] };

export function formatPermission(p: PermissionRequest): string {
  if (typeof p === "string") return p;
  return p.scopes?.length ? `${p.resource}#${p.scopes.join(",")}` : p.resource;
}

/** Parse `WWW-Authenticate: UMA realm="…", as_uri="…", ticket="…"`. Returns null for other schemes. */
export function parseChallenge(header: string | null | undefined): { realm?: string; asUri?: string; ticket?: string } | null {
  const m = /^\s*UMA\s+(.*)$/is.exec(header ?? "");
  if (!m) return null;
  const out: Record<string, string> = {};
  for (const [, k, v] of m[1]!.matchAll(/(\w+)="([^"]*)"/g)) out[k!] = v!;
  return { realm: out.realm, asUri: out.as_uri, ticket: out.ticket };
}

/** A Requesting Party Token: a JWT whose `authorization.permissions` lists what was granted. */
export interface Rpt {
  token: string;
  permissions: Permission[];
  /** Epoch seconds. */
  expiresAt?: number;
}

export interface UmaRequest {
  /** The user's access token (proves who is asking). */
  subjectToken: string;
  /** Either an `audience` (+ optional permissions) … */
  audience?: string;
  permissions?: PermissionRequest[];
  /** … or a `ticket` taken from a resource server's 401 challenge. */
  ticket?: string;
}

/**
 * The **requesting party** side of UMA: exchange a user's access token (and optionally a ticket) for a token that
 * carries permissions, or have the library do the whole 401 → ticket → RPT → retry dance for you with {@link fetch}.
 * The client must have the UMA grant enabled at the SSO server.
 */
export class UmaClient {
  #cache = new Map<string, Rpt>();
  constructor(readonly client: SsoClient, readonly options: { cache?: boolean } = {}) {}

  #params(r: UmaRequest, responseMode?: "decision" | "permissions"): Record<string, string> {
    const p: Record<string, string> = { grant_type: UMA_GRANT, subject_token: r.subjectToken };
    if (r.ticket) p.ticket = r.ticket;
    else {
      if (!r.audience) throw new SsoError("Pass an audience (the resource server's client id) or a ticket", "invalid_request");
      p.audience = r.audience;
      if (r.permissions?.length) p.permission = r.permissions.map(formatPermission).join(" ");
    }
    if (responseMode) p.response_mode = responseMode;
    return p;
  }

  async #call(r: UmaRequest, mode?: "decision" | "permissions"): Promise<unknown> {
    try {
      return await this.client.tokenEndpoint(this.#params(r, mode));
    } catch (e) {
      if (e instanceof TokenError && e.code === "access_denied") throw new UmaDeniedError(e.message, e.message, e.status);
      throw e;
    }
  }

  /** Get an RPT. Throws {@link UmaDeniedError}: `reason === "request_submitted"` means the owner was asked to approve. */
  async requestPermissions(r: UmaRequest): Promise<Rpt> {
    const raw = (await this.#call(r)) as { access_token?: string };
    if (!raw.access_token) throw new TokenError("No RPT in the response", "invalid_response");
    const claims = this.client.decode<{ exp?: number; authorization?: { permissions?: Permission[] } }>(raw.access_token);
    return { token: raw.access_token, permissions: claims.authorization?.permissions ?? [], expiresAt: claims.exp };
  }

  /** Yes/no without issuing a token. */
  async decide(r: UmaRequest): Promise<boolean> {
    try { return ((await this.#call(r, "decision")) as { result?: boolean }).result === true; }
    catch (e) { if (e instanceof UmaDeniedError) return false; throw e; }
  }

  /** The granted permissions, without issuing a token. Empty when nothing is granted. */
  async list(r: UmaRequest): Promise<Permission[]> {
    try { return (await this.#call(r, "permissions")) as Permission[]; }
    catch (e) { if (e instanceof UmaDeniedError) return []; throw e; }
  }

  /**
   * `fetch` for UMA-protected APIs. On a `401` with a UMA challenge it obtains an RPT for the ticket and retries once.
   * RPTs are cached per user and URL until they expire. Request bodies must be strings/buffers so they can be replayed.
   * Throws {@link UmaDeniedError} if the SSO server refuses.
   */
  async fetch(input: string | URL, o: { subjectToken: string; init?: RequestInit }): Promise<Response> {
    const url = String(input);
    const key = `${createHash("sha256").update(o.subjectToken).digest("hex").slice(0, 16)}|${o.init?.method ?? "GET"}|${url}`;
    const withAuth = (token?: string): RequestInit => ({ ...o.init, headers: { ...(o.init?.headers as Record<string, string>), ...(token && { authorization: `Bearer ${token}` }) } });

    const cached = this.options.cache === false ? undefined : this.#cache.get(key);
    const stillGood = cached && (cached.expiresAt ?? Infinity) - 10 > Date.now() / 1000;
    const first = await this.client.fetch(url, withAuth(stillGood ? cached.token : undefined));
    if (first.status !== 401) return first;

    const ch = parseChallenge(first.headers.get("www-authenticate"));
    if (!ch?.ticket) return first;
    const rpt = await this.requestPermissions({ subjectToken: o.subjectToken, ticket: ch.ticket });
    if (this.options.cache !== false) this.#cache.set(key, rpt);
    return this.client.fetch(url, withAuth(rpt.token));
  }

  clearCache() { this.#cache.clear(); }
}
