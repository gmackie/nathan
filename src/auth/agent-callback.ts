/**
 * NATH-59: GET /oauth/agent-callback, where the nathan-mcp client's browser sign-in lands when the
 * agent has no local listener. It tells the person to copy the address back to the agent. The code
 * in the address is single-use and redeemable only with the agent's PKCE verifier. The page has no
 * script, loads nothing, echoes no query value and is never cached or sent as a referrer.
 */
export function agentCallbackPage(request: Request) {
  if (request.method !== "GET" && request.method !== "HEAD") return new Response(null, { status: 405, headers: { Allow: "GET, HEAD" } });
  const params = new URL(request.url).searchParams;
  const error = params.get("error");
  const ok = !error && Boolean(params.get("code")) && Boolean(params.get("state"));
  const title = ok ? "Signed in. Give this address to your agent" : "Sign-in was not completed";
  const body = ok
    ? "<p>Copy the <strong>whole address</strong> from your browser's address bar and give it to the agent that sent you here. " +
      "The code in it works once, only for that agent, and only for a few minutes.</p>" +
      "<p><strong>Paste it only into an agent you started yourself.</strong> Anyone you give it to could act as an administrator with your sign-in.</p>" +
      "<p>You can close this tab afterwards.</p>"
    : "<p>" + (error === "access_denied" ? "You declined the request." : "The authorization did not return a code.") +
      " Ask the agent for a new sign-in link if you still want to continue.</p>";
  const html = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">" +
    "<title>" + title + "</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem;color:#1f2328}" +
    "@media (prefers-color-scheme:dark){body{background:#0d1117;color:#e6edf3}}</style></head><body><h1>" + title + "</h1>" + body + "</body></html>";
  return new Response(request.method === "HEAD" ? null : html, { status: ok ? 200 : 400, headers: {
    "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
  } });
}
