import { createRemoteJWKSet, decodeJwt, jwtVerify, type JWTPayload } from "jose";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { AuthorizationError, SsoError, StateMismatchError, TokenError, TokenVerificationError } from "./errors";
import type { AuthTransaction, Discovery, LoginResult, SsoClaims, TokenSet } from "./types";

export interface SsoClientOptions {
  /** The OIDC issuer, e.g. `https://sso.example.com/api/auth`. */
  issuer: string;
  clientId: string;
  /** Omit for public clients (SPAs / native apps): PKCE alone protects the flow. */
  clientSecret?: string;
  /** Must exactly match a redirect URI registered for this client. */
  redirectUri: string;
  /** Registered post-logout redirect URI (optional). */
  postLogoutRedirectUri?: string;
  /** Default: `openid profile email`. Add `offline_access` to receive a refresh token. */
  scopes?: string[];
  /** How a confidential client authenticates at the token endpoint. Default `basic`. */
  clientAuthMethod?: "basic" | "post";
  /** Allowed clock difference when checking token times, in seconds. Default 30. */
  clockToleranceSec?: number;
  /** How long to cache the discovery document. Default 1 hour. */
  discoveryTtlMs?: number;
  /** Bring your own fetch (proxies, retries, tests). */
  fetch?: typeof fetch;
}

const form = (v: string) => encodeURIComponent(v).replace(/%20/g, "+");
const rand = (bytes: number) => randomBytes(bytes).toString("base64url");
const safeEqual = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const now = () => Math.floor(Date.now() / 1000);

export class SsoClient {
  readonly options: Required<Pick<SsoClientOptions, "issuer" | "clientId" | "redirectUri">> & SsoClientOptions;
  readonly #fetch: typeof fetch;
  #disc?: { at: number; value: Promise<Discovery> };
  #jwks?: { uri: string; set: ReturnType<typeof createRemoteJWKSet> };
  #service = new Map<string, TokenSet>();

  constructor(options: SsoClientOptions) {
    if (!options.issuer || !options.clientId || !options.redirectUri) throw new SsoError("issuer, clientId and redirectUri are required", "invalid_config");
    this.options = { ...options, issuer: options.issuer.replace(/\/$/, "") };
    this.#fetch = options.fetch ?? ((...a) => fetch(...a));
  }

  get isConfidential() { return !!this.options.clientSecret; }
  get scopes() { return this.options.scopes ?? ["openid", "profile", "email"]; }
  fetch(input: string | URL | Request, init?: RequestInit) { return this.#fetch(input as never, init); }

  /** The provider's discovery document (cached; the `issuer` inside it must match your configuration). */
  discovery(): Promise<Discovery> {
    const ttl = this.options.discoveryTtlMs ?? 3_600_000;
    if (this.#disc && Date.now() - this.#disc.at < ttl) return this.#disc.value;
    const value = this.#fetch(`${this.options.issuer}/.well-known/openid-configuration`, { headers: { accept: "application/json" } })
      .then(async (r) => {
        if (!r.ok) throw new SsoError(`Discovery failed (${r.status}). Is the SSO server running at ${this.options.issuer}?`, "discovery_failed", r.status);
        const d = (await r.json()) as Discovery;
        if (d.issuer?.replace(/\/$/, "") !== this.options.issuer) throw new SsoError(`Discovery issuer mismatch: expected ${this.options.issuer}, got ${d.issuer}`, "issuer_mismatch");
        return d;
      })
      .catch((e) => { this.#disc = undefined; throw e; });
    this.#disc = { at: Date.now(), value };
    return value;
  }

  /** Headers/body fields that authenticate this client at back-channel endpoints. */
  clientAuth(body?: URLSearchParams): Record<string, string> {
    const { clientId, clientSecret, clientAuthMethod } = this.options;
    if (!clientSecret) { body?.set("client_id", clientId); return {}; }
    if (clientAuthMethod === "post") { body?.set("client_id", clientId); body?.set("client_secret", clientSecret); return {}; }
    return { authorization: "Basic " + Buffer.from(`${form(clientId)}:${form(clientSecret)}`).toString("base64") };
  }

  /* ───────────── Login ───────────── */

  /**
   * Step 1: build the URL to send the user to. Keep `transaction` (signed cookie / server session) and pass it
   * back to {@link handleCallback}.
   */
  async createAuthorizationRequest(opts: { returnTo?: string; scopes?: string[]; prompt?: string; loginHint?: string; extraParams?: Record<string, string> } = {}) {
    const d = await this.discovery();
    const transaction: AuthTransaction = { state: rand(32), nonce: rand(32), codeVerifier: rand(48), returnTo: opts.returnTo, createdAt: now() };
    const url = new URL(d.authorization_endpoint);
    const p = new URLSearchParams({
      response_type: "code",
      client_id: this.options.clientId,
      redirect_uri: this.options.redirectUri,
      scope: (opts.scopes ?? this.scopes).join(" "),
      state: transaction.state,
      nonce: transaction.nonce,
      code_challenge: createHash("sha256").update(transaction.codeVerifier).digest("base64url"),
      code_challenge_method: "S256",
      ...(opts.prompt && { prompt: opts.prompt }),
      ...(opts.loginHint && { login_hint: opts.loginHint }),
      ...opts.extraParams,
    });
    url.search = p.toString();
    return { url: url.toString(), transaction };
  }

  /**
   * Step 2: handle the redirect back. Validates `state`, exchanges the code (with the PKCE verifier), and verifies the
   * ID token's signature, issuer, audience, expiry and nonce.
   */
  async handleCallback(params: URLSearchParams | Record<string, string | undefined> | string | URL, tx: AuthTransaction, opts: { maxTransactionAgeSec?: number; fetchUserInfo?: boolean } = {}): Promise<LoginResult> {
    const q = params instanceof URL ? params.searchParams : typeof params === "string" ? new URLSearchParams(params.replace(/^[^?]*\?/, "")) : params instanceof URLSearchParams ? params : new URLSearchParams(Object.entries(params).filter((e): e is [string, string] => e[1] != null));
    if (q.get("error")) throw new AuthorizationError(q.get("error_description") ?? q.get("error")!, q.get("error")!);
    if (!tx || !q.get("state") || !safeEqual(tx.state, q.get("state")!)) throw new StateMismatchError("Login expired or was tampered with. Please try again.", "state_mismatch");
    if (now() - tx.createdAt > (opts.maxTransactionAgeSec ?? 600)) throw new StateMismatchError("Login expired. Please try again.", "state_expired");
    const iss = q.get("iss");
    if (iss && iss.replace(/\/$/, "") !== this.options.issuer) throw new TokenVerificationError("Authorization response came from a different issuer", "issuer_mismatch");
    const code = q.get("code");
    if (!code) throw new AuthorizationError("The authorization response had no code", "missing_code");

    const tokens = await this.#tokenRequest({ grant_type: "authorization_code", code, redirect_uri: this.options.redirectUri, code_verifier: tx.codeVerifier });
    if (!tokens.idToken) throw new TokenVerificationError("The provider returned no ID token (is the openid scope requested?)", "missing_id_token");
    const claims = await this.verifyIdToken(tokens.idToken, { nonce: tx.nonce });

    let userinfo: Record<string, unknown> | undefined;
    if (opts.fetchUserInfo !== false) {
      userinfo = await this.userInfo(tokens.accessToken).catch(() => undefined);
      if (userinfo?.sub && userinfo.sub !== claims.sub) throw new TokenVerificationError("UserInfo subject doesn't match the ID token", "sub_mismatch");
    }
    return { tokens, claims, userinfo, profile: { ...userinfo, ...claims } as SsoClaims, returnTo: tx.returnTo };
  }

  /* ───────────── Tokens ───────────── */

  /** Verify a JWT from this provider (signature via JWKS, issuer, expiry, audience). Used for ID tokens and RPTs. */
  async verifyJwt<T extends JWTPayload = JWTPayload>(token: string, opts: { audience?: string | string[] } = {}): Promise<T> {
    const d = await this.discovery();
    if (this.#jwks?.uri !== d.jwks_uri) this.#jwks = { uri: d.jwks_uri, set: createRemoteJWKSet(new URL(d.jwks_uri), { cooldownDuration: 10_000 }) };
    try {
      const { payload } = await jwtVerify(token, this.#jwks.set, { issuer: this.options.issuer, audience: opts.audience ?? this.options.clientId, clockTolerance: this.options.clockToleranceSec ?? 30 });
      return payload as T;
    } catch (e) {
      throw new TokenVerificationError(`Token verification failed: ${(e as Error).message}`, "invalid_token", undefined, { cause: e });
    }
  }

  async verifyIdToken(idToken: string, opts: { nonce?: string } = {}): Promise<SsoClaims> {
    const claims = await this.verifyJwt<SsoClaims>(idToken);
    if (opts.nonce !== undefined && (typeof claims.nonce !== "string" || !safeEqual(claims.nonce, opts.nonce))) throw new TokenVerificationError("ID token nonce doesn't match", "nonce_mismatch");
    return claims;
  }

  /** Decode a JWT **without verifying it**. Only for reading claims you will verify elsewhere. */
  decode<T extends JWTPayload = JWTPayload>(token: string): T { return decodeJwt(token) as T; }

  async userInfo(accessToken: string): Promise<Record<string, unknown>> {
    const d = await this.discovery();
    if (!d.userinfo_endpoint) throw new SsoError("The provider has no userinfo endpoint", "no_userinfo");
    const r = await this.#fetch(d.userinfo_endpoint, { headers: { authorization: `Bearer ${accessToken}` } });
    if (!r.ok) throw new TokenError(`UserInfo failed (${r.status})`, "userinfo_failed", r.status);
    return (await r.json()) as Record<string, unknown>;
  }

  /** Use a refresh token. The returned set keeps the old refresh token if the provider doesn't rotate it. */
  async refresh(refreshToken: string): Promise<TokenSet> {
    const t = await this.#tokenRequest({ grant_type: "refresh_token", refresh_token: refreshToken });
    return { ...t, refreshToken: t.refreshToken ?? refreshToken };
  }

  /** Machine-to-machine token (client credentials grant). Confidential clients only. */
  async clientCredentials(scopes?: string[]): Promise<TokenSet> {
    if (!this.isConfidential) throw new SsoError("client_credentials needs a client secret", "invalid_config");
    return this.#tokenRequest({ grant_type: "client_credentials", ...(scopes?.length && { scope: scopes.join(" ") }) });
  }

  /** Like {@link clientCredentials} but cached until shortly before it expires. */
  async serviceToken(scopes?: string[]): Promise<string> {
    const key = (scopes ?? []).join(" ");
    const hit = this.#service.get(key);
    if (hit && (hit.expiresAt ?? 0) - 30 > now()) return hit.accessToken;
    const t = await this.clientCredentials(scopes);
    this.#service.set(key, t);
    return t.accessToken;
  }

  async revoke(token: string, hint?: "access_token" | "refresh_token"): Promise<void> {
    const d = await this.discovery();
    if (!d.revocation_endpoint) throw new SsoError("The provider has no revocation endpoint", "no_revocation");
    const body = new URLSearchParams({ token, ...(hint && { token_type_hint: hint }) });
    const r = await this.#fetch(d.revocation_endpoint, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", ...this.clientAuth(body) }, body });
    if (!r.ok) throw new TokenError(`Revocation failed (${r.status})`, "revocation_failed", r.status);
  }

  /** RFC 7662 introspection. */
  async introspect(token: string, hint?: "access_token" | "refresh_token"): Promise<{ active: boolean;[k: string]: unknown }> {
    const d = await this.discovery();
    if (!d.introspection_endpoint) throw new SsoError("The provider has no introspection endpoint", "no_introspection");
    const body = new URLSearchParams({ token, ...(hint && { token_type_hint: hint }) });
    const r = await this.#fetch(d.introspection_endpoint, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", ...this.clientAuth(body) }, body });
    if (!r.ok) throw new TokenError(`Introspection failed (${r.status})`, "introspection_failed", r.status);
    return (await r.json()) as { active: boolean };
  }

  /** URL that ends the session at the provider (RP-initiated logout). `null` if the provider has no such endpoint. */
  async logoutUrl(opts: { idTokenHint?: string; postLogoutRedirectUri?: string; state?: string } = {}): Promise<string | null> {
    const d = await this.discovery();
    if (!d.end_session_endpoint) return null;
    const url = new URL(d.end_session_endpoint);
    const redirect = opts.postLogoutRedirectUri ?? this.options.postLogoutRedirectUri;
    if (opts.idTokenHint) url.searchParams.set("id_token_hint", opts.idTokenHint);
    url.searchParams.set("client_id", this.options.clientId);
    if (redirect) url.searchParams.set("post_logout_redirect_uri", redirect);
    if (opts.state) url.searchParams.set("state", opts.state);
    return url.toString();
  }

  /* ───────────── internals ───────────── */

  /** POST to the token endpoint with client authentication; returns a normalised {@link TokenSet}. */
  async #tokenRequest(params: Record<string, string>): Promise<TokenSet> {
    const raw = await this.tokenEndpoint(params);
    if (!raw.access_token) throw new TokenError("The token response had no access_token", "invalid_response");
    return {
      accessToken: String(raw.access_token), tokenType: String(raw.token_type ?? "Bearer"),
      expiresAt: typeof raw.expires_in === "number" ? now() + raw.expires_in : undefined,
      refreshToken: raw.refresh_token as string | undefined, idToken: raw.id_token as string | undefined, scope: raw.scope as string | undefined,
    };
  }

  /** Low-level: POST form params to the token endpoint and return the raw JSON (throws {@link TokenError} on OAuth errors). */
  async tokenEndpoint(params: Record<string, string>): Promise<Record<string, unknown>> {
    const d = await this.discovery();
    const body = new URLSearchParams(params);
    const r = await this.#fetch(d.token_endpoint, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json", ...this.clientAuth(body) }, body });
    const json = (await r.json().catch(() => ({}))) as Record<string, unknown>;
    if (!r.ok) throw new TokenError(String(json.error_description ?? json.error ?? `Token endpoint returned ${r.status}`), String(json.error ?? "token_error"), r.status);
    return json;
  }
}
