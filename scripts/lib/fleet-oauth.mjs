import { createHash, randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { once } from "node:events";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { createLocalJWKSet, jwtVerify } from "jose";

const random = () => randomBytes(32).toString("base64url");
const hash = (value, format) => createHash("sha256").update(value).digest(format);
const scopes = ["nathan:read", "nathan:admin"];
const clientId = "nathan-mcp";

const requireMatch = (value) => {
  if (!value) throw Error("OAuth validation failed");
};

export async function discoverAdmin(issuer, fetchImpl = fetch) {
  const origin = new URL(issuer).origin;
  requireMatch(issuer === origin + "/api/auth" && origin.startsWith("https://"));
  const resource = origin + "/admin/mcp";

  const get = async (url) => {
    const response = await fetchImpl(url, { redirect: "error", signal: AbortSignal.timeout(10000) });
    requireMatch(response.ok);

    return response.json();
  };

  const [metadata, server] = await Promise.all([
    get(origin + "/.well-known/oauth-protected-resource/admin/mcp"),
    get(origin + "/.well-known/oauth-authorization-server/api/auth")
  ]);

  requireMatch(
    metadata.resource === resource &&
      metadata.authorization_servers?.length === 1 &&
      metadata.authorization_servers[0] === issuer &&
      scopes.every((scope) => metadata.scopes_supported?.includes(scope)) &&
      server.issuer === issuer &&
      server.authorization_endpoint === issuer + "/oauth2/authorize" &&
      server.token_endpoint === issuer + "/oauth2/token" &&
      server.code_challenge_methods_supported?.includes("S256") &&
      server.authorization_response_iss_parameter_supported === true &&
      server.jwks_uri === issuer + "/jwks"
  );

  return { issuer, origin, resource, scopes, jwks: server.jwks_uri };
}

function openLocal(url) {
  const child = spawn(process.platform === "darwin" ? "open" : "xdg-open", [url], { stdio: "ignore" });

  return once(child, "exit").then(([code]) => requireMatch(code === 0));
}

const headers = { "Cache-Control": "no-store", "Referrer-Policy": "origin", "X-Content-Type-Options": "nosniff" };

// Open only a one-use loopback entry point. No OAuth request, code, approval URL or
// enrollment proof in arguments, tool results, logs, or the retained progress record.
async function loopback(open) {
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = "http://127.0.0.1:" + server.address().port;
  const path = "/" + random();
  let used = false;

  const close = () => {
    server.close();
    server.closeAllConnections();
  };

  return {
    base,
    close,
    async start(entry, callback) {
      server.on("request", (req, res) => {
        if (req.method === "GET" && req.headers.host === base.slice(7)) {
          if (!used && req.url === path) {
            used = true;
            res.writeHead(entry.html ? 200 : 302, { ...headers, ...entry.headers });

            if (!callback) res.once("finish", () => server.close());
            res.end(entry.html);

            return;
          }

          if (
            used &&
            callback &&
            req.url?.startsWith("/callback?") &&
            callback(new URLSearchParams(req.url.slice(10)))
          ) {
            res.writeHead(200, { ...headers, "Content-Type": "text/plain" });
            res.end("Return to your MCP client to check the result.");

            return;
          }
        }

        res.writeHead(404, headers);
        res.end();
      });
      await open(base + path);
    }
  };
}

export async function openApproval(issuer, approvalUrl, open = openLocal, signal) {
  const prefix = new URL(issuer).origin + "/approve/oauth-client/";
  requireMatch(approvalUrl.startsWith(prefix) && /^[a-zA-Z0-9_-]{43}$/.test(approvalUrl.slice(prefix.length)));
  const listener = await loopback(open);
  const timer = setTimeout(listener.close, 60000);
  timer.unref();
  signal?.addEventListener("abort", listener.close, { once: true });

  try {
    signal?.throwIfAborted();
    await listener.start({ headers: { Location: approvalUrl } });
  } catch (error) {
    listener.close();
    throw error;
  }
}

export async function authorize(issuer, { arm, open = openLocal, fetchImpl = fetch, signal } = {}) {
  const { origin, resource, jwks } = await discoverAdmin(issuer, fetchImpl);
  const listener = await loopback(open);

  const verifier = random(),
    state = random(),
    challenge = hash(verifier, "base64url");

  const redirect = listener.base + "/callback";

  const query = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirect,
    resource,
    scope: scopes.join(" "),
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
    prompt: "consent"
  });

  const deadline = AbortSignal.timeout(300000);
  const stop = signal ? AbortSignal.any([deadline, signal]) : deadline;

  try {
    let entry = { headers: { Location: issuer + "/oauth2/authorize?" + query } };

    if (arm) {
      const proof = random();
      await arm(hash(["fleet-owner-v1", proof, challenge, state, redirect].join("|"), "hex"));
      const nonce = random();
      entry = {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy":
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action " +
            origin +
            "; script-src 'nonce-" +
            nonce +
            "'"
        },
        html:
          '<form method="post" action="' +
          origin +
          '/security/fleet/start"><input type="hidden" name="proof" value="' +
          proof +
          '"><input type="hidden" name="query" value="' +
          query.toString().replaceAll("&", "&amp;") +
          '"></form><script nonce="' +
          nonce +
          '">document.forms[0].submit()</script>'
      };
    }

    stop.throwIfAborted();
    const callback = Promise.withResolvers();
    let received = false;
    const abort = () => callback.reject(Error("Authorization stopped"));
    stop.addEventListener("abort", abort, { once: true });

    const launch = listener.start(entry, (params) => {
      if (received || params.getAll("state").length !== 1 || params.get("state") !== state) return false;
      received = true;
      callback.resolve(params);

      return true;
    });

    const [params] = await Promise.all([callback.promise, launch]);
    stop.removeEventListener("abort", abort);
    requireMatch(
      !params.has("error") &&
        params.getAll("iss").length === 1 &&
        params.get("iss") === issuer &&
        params.getAll("code").length === 1 &&
        params.get("code")
    );

    const token = await fetchImpl(issuer + "/oauth2/token", {
      method: "POST",
      redirect: "error",
      signal: stop,
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: clientId,
        redirect_uri: redirect,
        code: params.get("code"),
        code_verifier: verifier,
        resource
      }).toString()
    });

    requireMatch(token.ok);
    const { access_token } = await token.json();
    const keys = await fetchImpl(jwks, { redirect: "error", signal: stop });
    requireMatch(keys.ok);

    const { payload } = await jwtVerify(access_token, createLocalJWKSet(await keys.json()), {
      issuer,
      audience: resource,
      algorithms: ["RS256", "ES256", "EdDSA"],
      requiredClaims: ["sub", "sid", "exp"]
    });

    requireMatch(
      payload.aud === resource &&
        payload.client_id === clientId &&
        !payload.cnf &&
        scopes.every((scope) => payload.scope?.split(" ").includes(scope))
    );
    stop.throwIfAborted();
    const client = new Client({ name: "nathan-fleet", version: "1" });

    try {
      await client.connect(
        new StreamableHTTPClientTransport(new URL(resource), {
          requestInit: { headers: { Authorization: "Bearer " + access_token } },
          fetch: (input, init) => fetchImpl(input, { ...init, redirect: "error" })
        })
      );
      const advertised = (await client.listTools()).tools;
      const tools = advertised.map((tool) => tool.name);
      requireMatch(
        advertised.find((tool) => tool.name === "nathan_client_register")?.inputSchema.properties
          ?.requirePasskeyApproval?.type === "boolean"
      );

      const call = async (name, args = {}) => {
        signal?.throwIfAborted();
        requireMatch(tools.includes(name) && payload.exp > Date.now() / 1000);
        const response = await client.callTool({ name, arguments: args });
        requireMatch(!response.isError);

        return JSON.parse(response.content[0].text);
      };

      const status = await call("nathan_status");
      requireMatch(status.issuer === issuer && status.resource === resource);
      stop.throwIfAborted();

      return { call, tools, expires: payload.exp, subject: payload.sub, close: () => client.close() };
    } catch (error) {
      await client.close();
      throw error;
    }
  } finally {
    listener.close();
  }
}
