/**
 * A stand-in Nathan child for the kit's tests, shaped like a real one: discovery, an EdDSA JWKS, a
 * token endpoint that checks client credentials, the exact redirect URI, the code and the PKCE
 * verifier, ID tokens that carry the subject but no email (as Nathan's do) and a bearer UserInfo
 * endpoint with the email and profile claims.
 */
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

export async function startIssuer({ clientId = "app-client", clientSecret = "app-secret-0123456789abcdef", advertisedIssuer, discoveryOverrides = {},
  resource, roles = [], directory } = {}) {
  const { publicKey, privateKey } = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "EdDSA", use: "sig" };
  const codes = new Map(), accessTokens = new Map(), directoryTokens = new Set();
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
    if (url.pathname === "/directory/v1/principal") {
      if (!directory || !directoryTokens.has((req.headers.authorization ?? "").replace(/^Bearer /, ""))) return json(401, { error: "invalid_token" });
      if (directory.fail) return json(503, { error: "unavailable" });
      const subject = url.searchParams.get("subject");
      const principal = directory.principals?.[subject];
      if (!principal) return json(404, { error: "unknown_subject" });
      return json(200, { subject, active: true, ...principal, observedAt: new Date().toISOString(), maxAgeSeconds: 30 });
    }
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
      if (form.get("grant_type") === "client_credentials") {
        if (!directory || id !== directory.clientId || secret !== directory.clientSecret || form.get("scope") !== "nathan:directory.read" ||
            form.get("resource") !== new URL(issuer).origin + "/directory") return json(401, { error: "invalid_client" });
        const value = "dt-" + Math.random().toString(36).slice(2);
        directoryTokens.add(value);
        return json(200, { access_token: value, token_type: "Bearer", expires_in: 300 });
      }

      if (!basic || form.has("client_secret") || id !== clientId || secret !== clientSecret) return json(401, { error: "invalid_client" });
      const pending = codes.get(form.get("code"));
      codes.delete(form.get("code"));
      if (!pending || form.get("grant_type") !== "authorization_code") return json(400, { error: "invalid_grant" });
      if (form.get("redirect_uri") !== pending.redirectUri) return json(400, { error: "invalid_grant", error_description: "redirect_uri" });
      const challenge = createHash("sha256").update(form.get("code_verifier") ?? "").digest("base64url");
      if (challenge !== pending.codeChallenge) return json(400, { error: "invalid_grant", error_description: "pkce" });
      const { omitIdToken, iss, nonce: nonceOverride, sub } = pending.claims;
      const nonce = nonceOverride === undefined ? pending.nonce : nonceOverride;
      const body = { access_token: "at-" + Math.random().toString(36).slice(2), token_type: "Bearer", expires_in: 300 };
      // Like Nathan: a request for a resource bound to the app gets an at+jwt with that app's roles.
      if (resource && pending.resource === resource && form.get("resource") === resource)
        body.access_token = await new SignJWT({ sub, principal_kind: "user", client_id: clientId, scope: "openid email profile",
          ...(roles.length ? { roles } : {}) }).setProtectedHeader({ alg: "EdDSA", kid: "k1", typ: "at+jwt" }).setIssuer(issuer)
          .setAudience([resource, issuer + "/oauth2/userinfo"]).setIssuedAt().setExpirationTime("15m").setJti(String(Math.random())).sign(privateKey);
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
        redirectUri: url.searchParams.get("redirect_uri"), audience, resource: url.searchParams.get("resource") });
      return code;
    },
    async mintIdToken(claims) {
      return new SignJWT(claims).setProtectedHeader({ alg: "EdDSA", kid: "k1" }).setIssuer(issuer).setAudience(clientId)
        .setIssuedAt().setExpirationTime("5m").sign(privateKey);
    },
    close: () => new Promise(resolve => server.close(resolve))
  };
}
