/** Base class for everything this library throws on purpose. `code` is a stable machine-readable string. */
export class SsoError extends Error {
  constructor(message: string, readonly code: string, readonly status?: number, options?: { cause?: unknown }) {
    super(message, options);
    this.name = new.target.name;
  }
}
/** The provider redirected back with `?error=…` (user denied consent, bad request, …). */
export class AuthorizationError extends SsoError {}
/** The token endpoint (or another back-channel endpoint) answered with an OAuth error. */
export class TokenError extends SsoError {}
/** `state` or the login transaction didn't match: possible CSRF, or the login simply expired. */
export class StateMismatchError extends SsoError {}
/** An ID token or access/permission token failed verification (signature, issuer, audience, expiry, nonce…). */
export class TokenVerificationError extends SsoError {}
/** UMA: the authorization server refused the request. `reason` is `request_submitted` or `not_authorized`. */
export class UmaDeniedError extends SsoError {
  constructor(message: string, readonly reason: "request_submitted" | "not_authorized" | (string & {}), status = 403) {
    super(message, "access_denied", status);
  }
}
/** The UMA Protection API answered with an error. */
export class ProtectionApiError extends SsoError {}
