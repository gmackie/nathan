/**
 * A stand-in Nathan child for the kit's tests, shaped like a real one: discovery, an EdDSA JWKS, a
 * token endpoint that checks client credentials, the exact redirect URI, the code and the PKCE
 * verifier, ID tokens that carry the subject but no email (as Nathan's do) and a bearer UserInfo
 * endpoint with the email and profile claims.
 */
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

export async function startIssuer({ clientId = "app-client", clientSecret = "app-secret-0123456789abcdef", advertisedIssuer, discoveryOverrides = {} } = {}) {
  const { publicKey, privateKey } = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "EdDSA", use: "sig" };
  const codes = new Map(), accessTokens = new Map();
  const tokenRequests = [];
  let issuer;
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, issuer);
    const json = (status, body) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(body)); };
    if (url.pathname === "/api/auth/.well-known/openid-configuration") return json(200, {
      issuer: advertisedIssuer ?? issuer, authorization_endpoint: issuer + "/oauth2/authorize", token_endpoint: issuer + "/oauth2/token",
      userinfo_endpoint: issuer + "/oauth2/userinfo", jwks_uri: issuer + "/jwks",
      code_challenge_methods_supported: ["S256"], id_token_signing_alg_values_supported: ["EdDSA"], response_types_supported: ["code"],
      ...discoveryOverrides
    });
    if (url.pathname === "/api/auth/jwks") return json(200, { keys: [jwk] });
    if (url.pathname === "/api/auth/oauth2/userinfo") {
      const claims = accessTokens.get((req.headers.authorization ?? "").replace(/^Bearer /, ""));
      if (!claims) return json(401, { error: "invalid_token" });
      const { sub, userinfoSub, email, email_verified, name } = claims;
      return json(200, { sub: userinfoSub ?? sub, email, email_verified, name });
    }
    if (url.pathname === "/api/auth/oauth2/token" && req.method === "POST") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const form = new URLSearchParams(raw);
      tokenRequests.push(form);
      const basic = req.headers.authorization?.startsWith("Basic ") ? Buffer.from(req.headers.authorization.slice(6), "base64").toString() : null;
      const [id, secret] = basic ? basic.split(":").map(decodeURIComponent) : [form.get("client_id"), form.get("client_secret")];
      if (id !== clientId || secret !== clientSecret) return json(401, { error: "invalid_client" });
      const pending = codes.get(form.get("code"));
      codes.delete(form.get("code"));
      if (!pending || form.get("grant_type") !== "authorization_code") return json(400, { error: "invalid_grant" });
      if (form.get("redirect_uri") !== pending.redirectUri) return json(400, { error: "invalid_grant", error_description: "redirect_uri" });
      const challenge = createHash("sha256").update(form.get("code_verifier") ?? "").digest("base64url");
      if (challenge !== pending.codeChallenge) return json(400, { error: "invalid_grant", error_description: "pkce" });
      const { omitIdToken, iss, nonce: nonceOverride, sub } = pending.claims;
      const nonce = nonceOverride === undefined ? pending.nonce : nonceOverride;
      const body = { access_token: "at-" + Math.random().toString(36).slice(2), token_type: "Bearer", expires_in: 300 };
      accessTokens.set(body.access_token, pending.claims);
      // Like Nathan: the ID token carries the subject, not the email or profile.
      if (!omitIdToken) body.id_token = await new SignJWT({ sub, ...(nonce ? { nonce } : {}) })
        .setProtectedHeader({ alg: "EdDSA", kid: "k1" }).setIssuer(iss ?? issuer).setAudience(pending.audience ?? clientId)
        .setIssuedAt().setExpirationTime("5m").sign(privateKey);
      return json(200, body);
    }
    json(404, { error: "not_found" });
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  issuer = "http://127.0.0.1:" + server.address().port + "/api/auth";
  return {
    get issuer() { return issuer; }, clientId, clientSecret, tokenRequests,
    /** Registers a one-time code for the authorization URL Better Auth built, as if the user consented. */
    issueCode(authorizationUrl, claims, { audience } = {}) {
      const url = new URL(authorizationUrl);
      if (url.origin + url.pathname !== issuer + "/oauth2/authorize") throw Error("authorization URL is not this issuer's: " + authorizationUrl);
      const code = "code-" + Math.random().toString(36).slice(2);
      codes.set(code, { claims, nonce: url.searchParams.get("nonce"), codeChallenge: url.searchParams.get("code_challenge"),
        redirectUri: url.searchParams.get("redirect_uri"), audience });
      return code;
    },
    async mintIdToken(claims) {
      return new SignJWT(claims).setProtectedHeader({ alg: "EdDSA", kid: "k1" }).setIssuer(issuer).setAudience(clientId)
        .setIssuedAt().setExpirationTime("5m").sign(privateKey);
    },
    close: () => new Promise(resolve => server.close(resolve))
  };
}
