import { createHash } from "node:crypto";
import { SsoClient, type AuthTransaction, type LoginResult } from "../src";
import { CLIENT_ID, CLIENT_SECRET, type Fake, type FakeUser } from "./fake-provider";

export const REDIRECT = "http://127.0.0.1:4000/auth/callback";
export const SECRET = "x".repeat(40);

export const makeClient = (f: Fake, o: Partial<ConstructorParameters<typeof SsoClient>[0]> = {}) =>
  new SsoClient({ issuer: f.issuer, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, redirectUri: REDIRECT, postLogoutRedirectUri: "http://127.0.0.1:4000/", ...o });

/** Run the library's login start, "sign in" at the fake provider, and return the callback params. */
export async function loginAt(f: Fake, client: SsoClient, user: FakeUser, o: { scope?: string; returnTo?: string } = {}) {
  const { url, transaction } = await client.createAuthorizationRequest({ returnTo: o.returnTo, scopes: o.scope?.split(" ") });
  const q = new URL(url).searchParams;
  const code = f.issueCode(user, { nonce: q.get("nonce")!, challenge: q.get("code_challenge")!, redirectUri: REDIRECT, scope: q.get("scope")! });
  return { url, transaction, params: new URLSearchParams({ code, state: q.get("state")! }), code };
}

export async function fullLogin(f: Fake, client: SsoClient, user: FakeUser, o: { scope?: string } = {}): Promise<LoginResult & { transaction: AuthTransaction }> {
  const l = await loginAt(f, client, user, o);
  return { ...(await client.handleCallback(l.params, l.transaction)), transaction: l.transaction };
}
export const sha256 = (s: string) => createHash("sha256").update(s).digest("base64url");
