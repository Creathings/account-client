import type { JWTPayload } from "jose";

export interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  userinfo_endpoint?: string;
  end_session_endpoint?: string;
  revocation_endpoint?: string;
  introspection_endpoint?: string;
  [key: string]: unknown;
}

export interface TokenSet {
  accessToken: string;
  tokenType: string;
  /** Epoch seconds. */
  expiresAt?: number;
  refreshToken?: string;
  idToken?: string;
  scope?: string;
}

/** Claims in the ID token. Role and group claims follow the SSO server's default mappers. */
export interface SsoClaims extends JWTPayload {
  name?: string;
  email?: string;
  email_verified?: boolean;
  picture?: string;
  realm_access?: { roles?: string[] };
  resource_access?: Record<string, { roles?: string[] }>;
  groups?: string[];
  [claim: string]: unknown;
}

/** What must survive the round trip to the provider. Store it in a short-lived signed cookie. */
export interface AuthTransaction {
  state: string;
  nonce: string;
  codeVerifier: string;
  returnTo?: string;
  createdAt: number;
}

export interface LoginResult {
  tokens: TokenSet;
  /** Verified ID token claims. Some providers (including this SSO server) keep `name` and `email` out of the ID token. */
  claims: SsoClaims;
  userinfo?: Record<string, unknown>;
  /**
   * The user's identity: UserInfo merged underneath the verified ID token claims, so `profile.name` and `profile.email`
   * work whichever of the two carries them. The ID token wins on any conflict. Prefer this for display and lookups.
   */
  profile: SsoClaims;
  returnTo?: string;
}

export interface Permission {
  rsid: string;
  rsname: string;
  scopes?: string[];
}

export interface ResourceInput {
  name: string;
  displayName?: string;
  type?: string;
  uris?: string[];
  scopes?: string[];
  /** User id or email of the owner. */
  owner?: string;
  /** Let the owner share the resource and approve access requests. */
  ownerManagedAccess?: boolean;
}

export interface ResourceDescriptor {
  _id: string;
  name: string;
  displayName?: string;
  type?: string;
  uris?: string[];
  resource_scopes: string[];
  owner?: { id: string };
  ownerManagedAccess?: boolean;
}
